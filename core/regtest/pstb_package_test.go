//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

// PSTB package relay (one sweep plus one fee-paying child) across several
// DogeGo nodes over real P2P. Case ids (PKG-xx) are listed in the test names
// and log lines:
//
//	PKG-01 sweep alone is rejected with the standalone reason
//	PKG-02 createpstbcpfp options (fee rules, fee_rate, max_fee, no broadcast), as Core
//	PKG-03 submitpackage one koinu below the package threshold: package-fee-too-low, nothing stored
//	PKG-04 submitpackage at the exact threshold: success, "package" summary, relay to other nodes
//	PKG-05 the same package again: already known, no change
//	PKG-06 getblocktemplate lists the child with the parent in "depends". The threshold package
//	       is below the default -blockmintxfee (0.01 DOGE/kB), but the sweep spends 110 old DOGE:
//	       Core 0.14 puts it in the priority area (-blockprioritysize 27000) and its child as the
//	       last priority tx (miner.cpp:574-654), so both are selected, parent first
//	PKG-07 explicit block with both: parent before child, all mempools cleared
//	PKG-10 P2P parent first: the sweep waits in the low-fee cache, the child completes the package
//	PKG-11 P2P child one koinu below the threshold: rejected, peer keeps a zero ban score
//	PKG-12 P2P getdata for the parent of an announced child is served
//	PKG-13 disconnect drops the cached sweep of that peer
//	PKG-14 P2P child first: the node fetches the parent with getdata and takes both
//	PKG-15 relay of both to a third node (no RPC submit there)
//	PKG-20 a Go miner (AuxPoW) mines both in one block, parent first
//	PKG-21 reorg that disconnects both: both return to every mempool
//	PKG-22 parent-only confirmation: the child stays and is mined later
//	PKG-23 reorg that makes the commitment immature: both leave the mempool;
//	       accepted again after maturity
//	PKG-24 restart with the persisted mempool keeps both
//	PKG-25 package relay racing a block that confirms both

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dogego/chain"
	"dogego/node"
	"dogego/wire"
)

// pkgSetup is one PSTB sweep (one output to the migration address, fee 1
// koinu) built on node n with its commitment confirmed at height 131.
type pkgSetup struct {
	fx     *pstbFixture
	pub    *wire.Tx
	raw    string
	parent *wire.Tx
	lowRaw string // a low-priority sweep (newPkgSetupOpts withLow)
}

const pkgPaid = 110*coin + 999999

func newPkgSetup(t *testing.T, n *Node) *pkgSetup {
	t.Helper()
	return newPkgSetupOpts(t, n, false)
}

// newPkgSetupOpts is newPkgSetup; withLow also publishes the record of a
// low-priority sweep (pstb_sweep_alone_test.go) in the same block and
// signs it (s.lowRaw).
func newPkgSetupOpts(t *testing.T, n *Node, withLow bool) *pkgSetup {
	t.Helper()
	var fx *pstbFixture
	var lowFund *wire.Tx
	if withLow {
		fx, lowFund = newPSTBFixtureWithLowCoin(t, n)
	} else {
		fx = newPSTBFixture(t, n)
	}
	payments := map[string]any{fx.migAddr: 110.00999999}
	rec := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, payments)
	var low *lowPrioritySweep
	if withLow {
		low = newLowPrioritySweep(t, n, fx, lowFund)
	}
	toHeight(t, n, 130, fx.miner.Address)
	pub := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	block := []*wire.Tx{pub}
	if low != nil {
		block = append(block, low.pub)
	}
	mineOK(t, n, block, BlockOptions{})
	anchor := getAnchor(t, n, TxIDHex(pub), rec)["anchor"]
	toHeight(t, n, 140, fx.destAddr)
	sweep := mustSweep(t, n, fx.sweepInputs, payments, fx.sweepWIFs, anchor, nil)
	s := &pkgSetup{fx: fx, pub: pub, raw: sweep["hex"].(string)}
	if low != nil {
		s.lowRaw = low.sweep(t, n)
	}
	s.parent = decodeTx(t, s.raw)
	if len(s.parent.Vout) != 1 || s.parent.Vout[0].Value != pkgPaid {
		t.Fatal("sweep fixture: want one output")
	}
	return s
}

// cpfpResult holds the keys of Core's createpstbcpfp result
// (src/wallet/pstbcpfp.cpp); DOGE amounts are numbers.
type cpfpResult struct {
	Hex         string   `json:"hex"`
	Package     []string `json:"package"`
	ParentFee   float64  `json:"parent_fee"`
	ChildFee    int64    `json:"child_fee_koinu"`
	PackageFee  int64    `json:"package_fee_koinu"`
	PackageSize int64    `json:"package_vsize"`
	FeeRate     float64  `json:"package_koinu_per_kvb"`
	Required    float64  `json:"required_fee"`
	TotalCost   float64  `json:"total_migration_cost"`
	NodeAccepts bool     `json:"node_accepts"`
	Submit      string   `json:"submit"`
}

func (s *pkgSetup) child(t *testing.T, n *Node, fee int64) cpfpResult {
	t.Helper()
	var r cpfpResult
	n.Call(&r, "createpstbcpfp", s.raw, 0, fee)
	if len(r.Package) != 2 || r.Package[0] != s.raw || r.ChildFee != fee {
		t.Fatalf("createpstbcpfp: %+v", r)
	}
	return r
}

func submitPackageRPC(t *testing.T, n *Node, pkg ...string) map[string]any {
	t.Helper()
	var res map[string]any
	n.Call(&res, "submitpackage", pkg)
	return res
}

func pkgSummary(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	s, ok := res["package"].(map[string]any)
	if !ok {
		t.Fatalf("no package summary: %v", res)
	}
	return s
}

func koinuOf(v any) int64 { return int64(v.(float64)*1e8 + 0.5) }

// expectAbsent waits a bounded time and checks the txids never appear.
func expectAbsent(t *testing.T, d time.Duration, n *Node, txids ...string) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		for _, id := range txids {
			if inMempool(t, n, id) {
				t.Fatalf("node%d has %s", n.Index, id)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// pkgRelayWait bounds a wait for a package that must cross a P2P hop. The
// sender announces transactions on a Poisson timer, as Core does
// (PoissonNextSend with INVENTORY_BROADCAST_INTERVAL = 5 s to an inbound
// peer, half that to an outbound one). One inbound hop therefore takes more
// than 15 s in about 5% of runs (e^-3). Traced runs of
// TestPSTBPackageImmatureReorgAndRestart measured 10-14 s often and once 24 s,
// with the announcement queued and nothing lost. 60 s matches waitCoreRelay
// in contrib/dip. The wait polls and returns as soon as the tx is there.
const pkgRelayWait = 60 * time.Second

func waitBoth(t *testing.T, f *Framework, want bool, parent, child string, nodes ...*Node) {
	t.Helper()
	if !want {
		for _, n := range nodes {
			waitMempool(t, f, n, parent, false)
			waitMempool(t, f, n, child, false)
		}
		return
	}
	for _, n := range nodes {
		for _, id := range []string{parent, child} {
			f.WaitFor(fmt.Sprintf("node%d mempool has %s = true", n.Index, id), pkgRelayWait, func() bool {
				return inMempool(t, n, id)
			})
		}
	}
}

// blockOrder returns the index of each txid in block h (-1 when absent).
func blockOrder(t *testing.T, n *Node, h int64, ids ...string) []int {
	t.Helper()
	out := make([]int, len(ids))
	txs := blockAt(t, n, h).Tx
	for i, id := range ids {
		out[i] = -1
		for j, tx := range txs {
			if tx == id {
				out[i] = j
			}
		}
	}
	return out
}

func logHas(t *testing.T, n *Node, s string) bool {
	t.Helper()
	for _, path := range []string{n.logPath, filepath.Join(n.ChainDir(), "debug.log")} {
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), s) {
			return true
		}
	}
	return false
}

func banscore(t *testing.T, n *Node, addr string) (float64, bool) {
	t.Helper()
	var peers []map[string]any
	n.Call(&peers, "getpeerinfo")
	for _, p := range peers {
		if p["addr"] == addr {
			s, _ := p["banscore"].(float64)
			return s, true
		}
	}
	return 0, false
}

// rawPeer is a scripted P2P peer: it sends tx messages and answers getdata
// for the transactions it was given. It never uses a new message type.
type rawPeer struct {
	t     *testing.T
	conn  net.Conn
	magic [4]byte
	wmu   sync.Mutex
	mu    sync.Mutex
	serve map[[32]byte][]byte
	asked map[[32]byte]int
	txs   map[[32]byte][]byte
	done  chan struct{}
}

func dialRawPeer(t *testing.T, n *Node) *rawPeer {
	t.Helper()
	conn, err := net.DialTimeout("tcp", n.P2PAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	p := regtestParams()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := node.Handshake(ctx, conn, p, "/pkgtest:1/", p.NodeNetwork|chain.ServiceWitness); err != nil {
		t.Fatalf("raw peer handshake: %v", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	rp := &rawPeer{t: t, conn: conn, magic: p.Magic, serve: map[[32]byte][]byte{}, asked: map[[32]byte]int{}, txs: map[[32]byte][]byte{}, done: make(chan struct{})}
	go rp.loop()
	t.Cleanup(rp.close)
	return rp
}

func (p *rawPeer) addr() string { return p.conn.LocalAddr().String() }

func (p *rawPeer) write(cmd string, pl []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return wire.WriteMessage(p.conn, p.magic, cmd, pl)
}

func (p *rawPeer) loop() {
	defer close(p.done)
	for {
		cmd, pl, err := wire.ReadMessage(p.conn, p.magic)
		if err != nil {
			return
		}
		switch cmd {
		case "ping":
			_ = p.write("pong", pl)
		case "getdata":
			inv, err := wire.DecodeInvPayload(pl)
			if err != nil {
				continue
			}
			for _, e := range inv {
				if e.Type&^wire.InvWitnessFlag != wire.InvTypeTx {
					continue
				}
				p.mu.Lock()
				p.asked[e.Hash]++
				raw := p.serve[e.Hash]
				p.mu.Unlock()
				if raw != nil {
					_ = p.write("tx", raw)
				}
			}
		case "tx":
			if tx, err := wire.DeserializeTx(pl); err == nil {
				p.mu.Lock()
				p.txs[tx.TxHash()] = pl
				p.mu.Unlock()
			}
		}
	}
}

func (p *rawPeer) offer(tx *wire.Tx) {
	raw, err := tx.Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	p.mu.Lock()
	p.serve[tx.TxHash()] = raw
	p.mu.Unlock()
}

func (p *rawPeer) sendTx(tx *wire.Tx) {
	p.t.Helper()
	raw, err := tx.Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	if err := p.write("tx", raw); err != nil {
		p.t.Fatal(err)
	}
}

func (p *rawPeer) getData(tx *wire.Tx) {
	p.t.Helper()
	pl, err := wire.EncodeGetData([]wire.InvEntry{{Type: wire.InvTypeWitnessTx, Hash: tx.TxHash()}})
	if err != nil {
		p.t.Fatal(err)
	}
	if err := p.write("getdata", pl); err != nil {
		p.t.Fatal(err)
	}
}

func (p *rawPeer) received(h [32]byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.txs[h] != nil
}

func (p *rawPeer) askedFor(h [32]byte) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked[h]
}

func (p *rawPeer) close() {
	_ = p.conn.Close()
	<-p.done
}

// lowFeeSigner is a wallet node whose own floor is half the default. It only
// builds children below the default threshold; every check of those children
// runs on nodes with the default policy.
func lowFeeSigner(f *Framework) *Node {
	return f.AddNode(NodeOptions{ExtraArgs: []string{"-p2mrheight=117", "-pstbcommitheight=118", fmt.Sprintf("-pstbheight=%d", pstbH), "-acceptnonstdtxn=false"}, Conf: map[string]any{"minrelaytxfee": 50000}})
}

// thresholdChildren returns children at the default-policy threshold of
// checker and one koinu below it. Both are signed on signer.
func thresholdChildren(t *testing.T, s *pkgSetup, signer, checker *Node) (at, below cpfpResult, required int64) {
	t.Helper()
	// Learn the checker's required fee from a cheap probe (rejected, not stored).
	// The signer's floor is half the default: twice its child minimum passes
	// the checker's child floor and stays below the package threshold.
	// With Core's options the probe pays the signer's own package floor
	// (fee_rate = its -minrelaytxfee, 0.0005 DOGE/kB): about half the
	// checker's threshold and above the checker's child floor.
	var min cpfpResult
	signer.Call(&min, "createpstbcpfp", s.raw, 0, 0, map[string]any{"fee_rate": json.Number("0.0005")})
	probe := s.child(t, signer, min.ChildFee)
	res := submitPackageRPC(t, checker, probe.Package...)
	if res["package_msg"] != "package-fee-too-low" {
		t.Fatalf("probe: %v", res)
	}
	required = koinuOf(pkgSummary(t, res)["required_fee"])
	parentFee := koinuOf(pkgSummary(t, res)["parent_fee"])
	at = s.child(t, signer, required-parentFee)
	below = s.child(t, signer, required-parentFee-1)
	if at.PackageFee != required || below.PackageFee != required-1 || at.PackageSize != below.PackageSize {
		t.Fatalf("threshold children: at %+v below %+v required %d", at, below, required)
	}
	return at, below, required
}

func TestPSTBPackageThreshold(t *testing.T) {
	f := New(t)
	w := lowFeeSigner(f)
	w.Start()
	b := pstbNode(f)
	b.Start()
	c := pstbNode(f)
	c.Start()
	s := newPkgSetupOpts(t, w, true)
	relayBlocks(t, w, b)
	relayBlocks(t, w, c)
	f.ConnectNodes(b, c)
	pid := TxIDHex(s.parent)

	// PKG-01: the sweep alone over P2P (Core fLimitFree = true) is refused
	// by every node and stored by none. Core's sendrawtransaction
	// (fLimitFree = false) admits this high-priority sweep, so the RPC
	// refusal is checked with a low-priority sweep: code -26,
	// "insufficient priority".
	expectP2PSweepAloneRejected(t, s.parent, "PKG-01 sweep alone", w, b, c)
	expectRPCInsufficientPriority(t, s.lowRaw, "PKG-01 low-priority sweep alone", b, c)
	if len(w.RawMempool()) != 0 || len(b.RawMempool()) != 0 || len(c.RawMempool()) != 0 {
		t.Fatal("PKG-01 a mempool is not empty")
	}

	// PKG-02
	if err := w.RPC.Call(nil, "createpstbcpfp", s.raw, 0, 0); err == nil {
		t.Fatal("PKG-02 zero fee without target_feerate accepted")
	}
	if err := w.RPC.Call(nil, "createpstbcpfp", s.raw, 0, 1); err == nil {
		t.Fatal("PKG-02 child fee below its own floor accepted")
	}
	var tgt cpfpResult
	w.Call(&tgt, "createpstbcpfp", s.raw, 0, 0, map[string]any{"fee_rate": json.Number("0.02")})
	if tgt.FeeRate < 2_000_000 || tgt.PackageFee < koinuOf(tgt.Required) || !tgt.NodeAccepts || tgt.Submit != "submitpackage with package" || koinuOf(tgt.TotalCost) != tgt.PackageFee {
		t.Fatalf("PKG-02 fee_rate: %+v", tgt)
	}
	if err := w.RPC.Call(nil, "createpstbcpfp", s.raw, 0, 0, map[string]any{"fee_rate": json.Number("0.02"), "max_fee": json.Number(fmt.Sprintf("%.8f", float64(tgt.ChildFee-1)/1e8))}); err == nil {
		t.Fatal("PKG-02 max_fee ignored")
	}
	if err := w.RPC.Call(nil, "createpstbcpfp", s.raw, 0, 0, map[string]any{"target_feerate": 2_000_000}); err == nil || !strings.Contains(err.Error(), "Unknown option: target_feerate") {
		t.Fatalf("PKG-02 unknown option: %v", err)
	}
	if len(w.RawMempool()) != 0 {
		t.Fatal("PKG-02 createpstbcpfp broadcast")
	}

	// PKG-03
	at, below, required := thresholdChildren(t, s, w, b)
	res := submitPackageRPC(t, b, below.Package...)
	if res["package_msg"] != "package-fee-too-low" || res["accepted"] != false || len(b.RawMempool()) != 0 {
		t.Fatalf("PKG-03 threshold-1: %v", res)
	}
	t.Logf("PKG-03 package %d vB, required %d koinu: %d koinu rejected", at.PackageSize, required, below.PackageFee)

	// PKG-04
	res = submitPackageRPC(t, b, at.Package...)
	sum := pkgSummary(t, res)
	if res["package_msg"] != "success" || res["accepted"] != true || koinuOf(sum["package_fee"]) != required || koinuOf(sum["required_fee"]) != required ||
		sum["parent_txid"] != pid || int64(sum["package_size"].(float64)) != at.PackageSize {
		t.Fatalf("PKG-04 threshold: %v", res)
	}
	cid := TxIDHex(decodeTx(t, at.Hex))
	waitBoth(t, f, true, pid, cid, b, c)
	t.Logf("PKG-04 accepted at exactly %d koinu; node%d got both over P2P", required, c.Index)

	// PKG-05
	res = submitPackageRPC(t, b, at.Package...)
	rows := res["tx-results"].(map[string]any)
	for _, r := range rows {
		if r.(map[string]any)["already_known"] != true {
			t.Fatalf("PKG-05 %v", res)
		}
	}
	if res["package_msg"] != "success" || len(b.RawMempool()) != 2 {
		t.Fatalf("PKG-05 %v", res)
	}

	// PKG-06
	var tmpl struct {
		Transactions []struct {
			TxID    string `json:"txid"`
			Hash    string `json:"hash"`
			Depends []int  `json:"depends"`
		} `json:"transactions"`
	}
	c.Call(&tmpl, "getblocktemplate", map[string]any{"rules": []string{"segwit"}})
	// Core BlockAssembler::addPriorityTxs (miner.cpp:574-654): the
	// high-priority sweep is taken first; the child (priority 0, its input
	// is unconfirmed) is added before the !AllowFree break (miner.cpp:636).
	// Nothing else is in the mempool.
	if len(tmpl.Transactions) != 2 || tmpl.Transactions[0].TxID != pid || len(tmpl.Transactions[0].Depends) != 0 ||
		tmpl.Transactions[1].TxID != cid || len(tmpl.Transactions[1].Depends) != 1 || tmpl.Transactions[1].Depends[0] != 1 {
		t.Fatalf("PKG-06 template: want the sweep then the child with depends [1] (Core priority area), got %+v", tmpl.Transactions)
	}
	t.Log("PKG-06 the high-priority sweep and its child fill the priority area, parent first, child depends [1] (as Core 0.14)")

	// PKG-07
	mineOK(t, c, []*wire.Tx{s.parent, decodeTx(t, at.Hex)}, BlockOptions{})
	f.SyncBlocks(b, c)
	if o := blockOrder(t, b, 141, pid, cid); o[0] < 1 || o[1] != o[0]+1 {
		t.Fatalf("PKG-07 order %v", o)
	}
	waitBoth(t, f, false, pid, cid, b, c)
}

func TestPSTBPackageP2PParentFirst(t *testing.T) {
	f := New(t)
	w := lowFeeSigner(f)
	w.Start()
	b := pstbNode(f)
	b.Start()
	c := pstbNode(f)
	c.Start()
	s := newPkgSetup(t, w)
	relayBlocks(t, w, b)
	relayBlocks(t, w, c)
	f.ConnectNodes(b, c)
	at, below, _ := thresholdChildren(t, s, w, b)
	pid := TxIDHex(s.parent)
	child, low := decodeTx(t, at.Hex), decodeTx(t, below.Hex)
	cid := TxIDHex(child)

	p := dialRawPeer(t, b)
	p.offer(s.parent)
	// PKG-10 (first half): the sweep alone is kept in the low-fee cache only.
	p.sendTx(s.parent)
	f.WaitFor("sweep cached", 15*time.Second, func() bool { return logHas(t, b, "PSTB sweep "+pid+" below the fee floor kept") })
	expectAbsent(t, time.Second, b, pid)

	// PKG-11
	p.sendTx(low)
	f.WaitFor("package rejected", 15*time.Second, func() bool {
		return logHas(t, b, "PSTB package "+pid+" from cache rejected: package-fee-too-low")
	})
	expectAbsent(t, 2*time.Second, b, pid, TxIDHex(low))
	if score, ok := banscore(t, b, p.addr()); !ok || score != 0 {
		t.Fatalf("PKG-11 peer score %v connected %v", score, ok)
	}

	// PKG-10 (second half)
	p.sendTx(child)
	waitBoth(t, f, true, pid, cid, b)
	t.Log("PKG-10 parent first: package accepted from the cache")

	// PKG-12
	p.getData(s.parent)
	f.WaitFor("parent served", 15*time.Second, func() bool { return p.received(s.parent.TxHash()) })

	// PKG-15
	waitBoth(t, f, true, pid, cid, c)
	if score, _ := banscore(t, b, p.addr()); score != 0 {
		t.Fatalf("peer score %v", score)
	}
}

func TestPSTBPackageP2PChildFirst(t *testing.T) {
	f := New(t)
	w := lowFeeSigner(f)
	w.Start()
	b := pstbNode(f)
	b.Start()
	c := pstbNode(f)
	c.Start()
	s := newPkgSetup(t, w)
	relayBlocks(t, w, b)
	relayBlocks(t, w, c)
	f.ConnectNodes(b, c)
	at, _, _ := thresholdChildren(t, s, w, b)
	pid := TxIDHex(s.parent)
	child := decodeTx(t, at.Hex)
	cid := TxIDHex(child)

	// PKG-13: peer 1 leaves a cached sweep, then disconnects.
	p1 := dialRawPeer(t, b)
	p1.sendTx(s.parent)
	f.WaitFor("sweep cached", 15*time.Second, func() bool { return logHas(t, b, "PSTB sweep "+pid+" below the fee floor kept") })
	addr1 := p1.addr()
	p1.close()
	f.WaitFor("peer 1 gone", 15*time.Second, func() bool { _, ok := banscore(t, b, addr1); return !ok })

	// Peer 2 sends only the child and does not serve the parent yet. With
	// the cache dropped the child can only wait as an orphan.
	p2 := dialRawPeer(t, b)
	p2.sendTx(child)
	f.WaitFor("parent requested", 15*time.Second, func() bool { return p2.askedFor(s.parent.TxHash()) > 0 })
	expectAbsent(t, 2*time.Second, b, pid, cid)
	t.Log("PKG-13 cached sweep removed on disconnect")

	// PKG-14: the parent arrives; the orphan child completes the package.
	p2.sendTx(s.parent)
	waitBoth(t, f, true, pid, cid, b)
	// PKG-15
	waitBoth(t, f, true, pid, cid, c)
	if score, ok := banscore(t, b, p2.addr()); !ok || score != 0 {
		t.Fatalf("peer 2 score %v connected %v", score, ok)
	}
	t.Log("PKG-14 child first: package accepted; relayed to a third node")
}

// high-fee package: mined by the default template (0.1 DOGE child).
func TestPSTBPackageMiningAndReorg(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	b := pstbNode(f)
	b.Start()
	m := pstbNode(f)
	m.Start()
	x := pstbNode(f)
	x.Start()
	s := newPkgSetup(t, a)
	for _, n := range []*Node{b, m, x} {
		relayBlocks(t, a, n)
	}
	f.ConnectNodes(a, b)
	f.ConnectNodes(b, m)
	r := s.child(t, a, coin/10)
	pid, cid := TxIDHex(s.parent), TxIDHex(decodeTx(t, r.Hex))
	if res := submitPackageRPC(t, a, r.Package...); res["package_msg"] != "success" {
		t.Fatal(res)
	}
	waitBoth(t, f, true, pid, cid, b, m)

	// PKG-06 (high fee): template order and depends.
	var tmpl struct {
		Transactions []struct {
			TxID    string `json:"txid"`
			Depends []int  `json:"depends"`
		} `json:"transactions"`
	}
	m.Call(&tmpl, "getblocktemplate", map[string]any{"rules": []string{"segwit"}})
	pi, ci := -1, -1
	for i, tx := range tmpl.Transactions {
		switch tx.TxID {
		case pid:
			pi = i
		case cid:
			ci = i
		}
	}
	if pi < 0 || ci != pi+1 || len(tmpl.Transactions[ci].Depends) != 1 || tmpl.Transactions[ci].Depends[0] != pi+1 {
		t.Fatalf("template %+v", tmpl.Transactions)
	}

	// PKG-20
	m.GenerateAuxPow(1, s.fx.destAddr)
	f.SyncBlocks(a, b, m)
	if o := blockOrder(t, a, 141, pid, cid); o[0] < 1 || o[1] != o[0]+1 {
		t.Fatalf("PKG-20 order %v", o)
	}
	waitBoth(t, f, false, pid, cid, a, b, m)

	// PKG-21: x's longer branch from 140 does not have the pair.
	x.Generate(2, s.fx.destAddr)
	// Like TestPSTBReorg, every node learns the branch from x directly:
	// relaying a reorg through a reorganizing node is timing-dependent.
	f.ConnectNodes(x, a)
	f.ConnectNodes(x, b)
	f.ConnectNodes(x, m)
	f.SyncBlocks(a, b, m, x)
	if a.BlockCount() != 142 {
		t.Fatalf("height %d", a.BlockCount())
	}
	waitBoth(t, f, true, pid, cid, a, b, m)
	t.Log("PKG-21 reorg: the below-floor sweep and its child are back in every mempool")

	// PKG-22: a block with the parent only; the child stays and is mined next.
	mineOK(t, x, []*wire.Tx{s.parent}, BlockOptions{})
	f.SyncBlocks(a, b, m, x)
	waitMempool(t, f, a, pid, false)
	waitMempool(t, f, m, pid, false)
	if !inMempool(t, a, cid) || !inMempool(t, m, cid) {
		t.Fatal("PKG-22 child dropped after parent-only confirmation")
	}
	m.Generate(1, s.fx.destAddr)
	f.SyncBlocks(a, b, m, x)
	if !inBlock(t, a, 144, cid) {
		t.Fatal("PKG-22 child not mined")
	}
}

func TestPSTBPackageImmatureReorgAndRestart(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	x := pstbNode(f)
	x.Start()
	fx := newPSTBFixture(t, a)
	payments := map[string]any{fx.migAddr: 110.00999999}
	rec := createRecord(t, a, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, payments)
	toHeight(t, a, 130, fx.miner.Address)
	relayBlocks(t, a, x) // x stays at 130
	pub := publishRecord(t, a, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, a, []*wire.Tx{pub}, BlockOptions{}) // 131
	anchor := getAnchor(t, a, TxIDHex(pub), rec)["anchor"]
	toHeight(t, a, 140, fx.destAddr)
	sweep := mustSweep(t, a, fx.sweepInputs, payments, fx.sweepWIFs, anchor, nil)
	s := &pkgSetup{fx: fx, pub: pub, raw: sweep["hex"].(string)}
	s.parent = decodeTx(t, s.raw)
	r := s.child(t, a, coin/10)
	pid, cid := TxIDHex(s.parent), TxIDHex(decodeTx(t, r.Hex))
	if res := submitPackageRPC(t, a, r.Package...); res["package_msg"] != "success" {
		t.Fatal(res)
	}
	a.Generate(1, fx.destAddr) // 141 with both
	if !inBlock(t, a, 141, pid) || !inBlock(t, a, 141, cid) {
		t.Fatal("pair not mined")
	}

	// PKG-23: x confirms the commitment at 135 and grows to 143. On that
	// branch the sweep needs height 145.
	toHeight(t, x, 134, fx.destAddr)
	mineOK(t, x, []*wire.Tx{pub}, BlockOptions{}) // 135
	toHeight(t, x, 143, fx.destAddr)
	f.ConnectNodes(x, a)
	f.SyncBlocks(a, x)
	time.Sleep(2 * time.Second)
	if inMempool(t, a, pid) || inMempool(t, a, cid) {
		t.Fatal("PKG-23 immature sweep kept after reorg")
	}
	if res := submitPackageRPC(t, a, r.Package...); res["accepted"] != false || len(a.RawMempool()) != 0 {
		t.Fatalf("PKG-23 immature package accepted: %v", res)
	}
	x.Generate(1, fx.destAddr) // 144: the next block is 145
	f.SyncBlocks(a, x)
	if res := submitPackageRPC(t, a, r.Package...); res["package_msg"] != "success" {
		t.Fatalf("PKG-23 mature package: %v", res)
	}
	waitBoth(t, f, true, pid, cid, a, x)
	t.Log("PKG-23 immature after reorg: dropped, then accepted at maturity")

	// PKG-24
	a.Restart()
	waitBoth(t, f, true, pid, cid, a)
	if _, err := a.SendRawTransaction(s.raw); err != nil && !strings.Contains(err.Error(), "already") {
		t.Fatalf("PKG-24 parent after restart: %v", err)
	}
	t.Log("PKG-24 restart kept both from the saved mempool")
}

func TestPSTBPackageRelayRacesBlock(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	b := pstbNode(f)
	b.Start()
	m := pstbNode(f)
	m.Start()
	s := newPkgSetup(t, a)
	for _, n := range []*Node{b, m} {
		relayBlocks(t, a, n)
	}
	f.ConnectNodes(a, b)
	f.ConnectNodes(b, m)
	r := s.child(t, a, coin/10)
	child := decodeTx(t, r.Hex)
	pid, cid := TxIDHex(s.parent), TxIDHex(child)
	raw, _, err := BuildBlock(m, []*wire.Tx{s.parent, child}, BlockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// PKG-25: the block from m and the package from a race through b.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var res map[string]any
		_ = a.RPC.Call(&res, "submitpackage", r.Package)
	}()
	go func() {
		defer wg.Done()
		if reason, err := SubmitBlock(m, raw); err != nil || reason != "" {
			t.Errorf("block: %q %v", reason, err)
		}
	}()
	wg.Wait()
	f.SyncBlocks(a, b, m)
	if !inBlock(t, a, 141, pid) || !inBlock(t, a, 141, cid) {
		t.Fatal("PKG-25 pair not in the block")
	}
	for _, n := range []*Node{a, b, m} {
		waitMempool(t, f, n, pid, false)
		waitMempool(t, f, n, cid, false)
	}
	expectAbsent(t, 2*time.Second, b, pid, cid)
	t.Log("PKG-25 race: all nodes at the block, no package left in any mempool")
}
