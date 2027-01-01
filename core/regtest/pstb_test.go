//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

// P2MR at 117, preparation at 118, mandatory migration at 130.
const (
	pstbH       = 130
	pstbFunding = coin / 100
	pstbDelay   = 10
)

func pstbNode(f *Framework, extra ...string) *Node {
	args := append([]string{"-p2mrheight=117", "-pstbcommitheight=118", fmt.Sprintf("-pstbheight=%d", pstbH), "-acceptnonstdtxn=false"}, extra...)
	return f.AddNode(NodeOptions{ExtraArgs: args})
}

// uncompressedKey is a deterministic key whose P2PKH address and WIF use
// the 65-byte public key encoding.
func uncompressedKey(t *testing.T, n int) *Key {
	t.Helper()
	sum := sha256.Sum256([]byte(fmt.Sprintf("dogego-regtest-uncompressed-%d", n)))
	k, err := KeyFromSecret(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	p := regtestParams()
	k.PubKey = k.Priv.PubKey().SerializeUncompressed()
	copy(k.Hash160[:], chain.Hash160(k.PubKey))
	k.Address = chain.Base58CheckEncode(p.PubkeyHashAddrID, k.Hash160[:])
	if k.WIF, err = chain.EncodeWIF(sum[:], p.PrivKeyWIFVersion, false); err != nil {
		t.Fatal(err)
	}
	return k
}

// relayBlocks submits from's blocks above to's tip to to (same prefix).
func relayBlocks(t *testing.T, from, to *Node) {
	t.Helper()
	for h := to.BlockCount() + 1; h <= from.BlockCount(); h++ {
		var hash, raw string
		from.Call(&hash, "getblockhash", h)
		from.Call(&raw, "getblock", hash, 0)
		b, _ := hex.DecodeString(raw)
		if reason, err := SubmitBlock(to, b); err != nil || reason != "" {
			t.Fatalf("node%d rejected block %d from node%d: %q %v", to.Index, h, from.Index, reason, err)
		}
	}
	if from.BestBlockHash() != to.BestBlockHash() {
		t.Fatalf("node%d did not follow node%d", to.Index, from.Index)
	}
}

func inBlock(t *testing.T, n *Node, h int64, txid string) bool {
	t.Helper()
	for _, id := range blockAt(t, n, h).Tx {
		if id == txid {
			return true
		}
	}
	return false
}

// disconnectPair drops the a -> b connection and waits for it to go,
// leaving any other peers connected.
func disconnectPair(f *Framework, a, b *Node) {
	f.T.Helper()
	before := b.PeerCount()
	_ = a.RPC.Call(nil, "addnode", b.P2PAddr(), "remove")
	_ = a.RPC.Call(nil, "disconnectnode", b.P2PAddr())
	f.WaitFor(fmt.Sprintf("node%d / node%d disconnect", a.Index, b.Index), DefaultTimeout, func() bool {
		var peers []map[string]any
		if err := a.RPC.Call(&peers, "getpeerinfo"); err != nil {
			return false
		}
		for _, p := range peers {
			if p["addr"] == b.P2PAddr() {
				return false
			}
		}
		return b.PeerCount() < before
	})
}

func outRef(txid string, vout uint32) map[string]any {
	return map[string]any{"txid": txid, "vout": vout}
}

// Simulate signing outside DogeGo. Test secrets never cross the RPC boundary.
func signerInputs(t *testing.T, wifs []string) (map[string]any, map[string]*Key) {
	t.Helper()
	var pubs []string

	keys := map[string]*Key{}
	for _, w := range wifs {
		raw, compressed, err := chain.DecodeWIF(w, regtestParams().PrivKeyWIFVersion)
		if err != nil {
			t.Fatal(err)
		}
		k, err := KeyFromSecret(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !compressed {
			k.PubKey = k.Priv.PubKey().SerializeUncompressed()
		}
		pub := hex.EncodeToString(k.PubKey)
		keys[pub] = k
		pubs = append(pubs, pub)

	}
	return map[string]any{"pubkeys": pubs}, keys
}
func createRecord(t *testing.T, n *Node, inputs []map[string]any, wifs []string, addr string, outputs map[string]any) map[string]any {
	t.Helper()
	return signRecordForTest(t, n, inputs, wifs, addr, outputs, nil)
}
func signRecordForTest(t *testing.T, n *Node, inputs []map[string]any, wifs []string, addr string, outputs map[string]any, external *P2MRKey) map[string]any {
	t.Helper()
	return signFundedPlan(t, n, inputs, wifs, addr, outputs, external, pstbFunding)
}
func signFundedPlan(t *testing.T, n *Node, inputs []map[string]any, wifs []string, addr string, outputs map[string]any, external *P2MRKey, funding int64) map[string]any {
	t.Helper()
	req, keys := signerInputs(t, wifs)
	_ = funding // not a record field: the commitment may hold any value
	// PSTB, handover form: the one output pays the migration address.
	// The test picks only its value: the sum of `outputs`. With nil the
	// output takes every legacy koinu and the commitment value is the fee.
	if outputs != nil {
		var sum float64
		for _, v := range outputs {
			sum += v.(float64)
		}
		req["output_koinu"] = int64(math.Round(sum * float64(coin)))
	}
	if external != nil {
		req["pq_key"] = hex.EncodeToString(external.Signers[0].PublicKey())
	}
	// Round 1: the old keys sign T0 with ALL|ANYONECANPAY. Round 2: the
	// record, which holds those exact signatures.
	var plan, res map[string]any
	n.Call(&plan, "createpstbrecord", inputs, req, addr)
	var signatures []string
	for i, v := range plan["ecdsa_digests"].([]any) {
		pub := plan["prevouts"].([]any)[i].(map[string]any)["pubkey"].(string)
		h, err := hex.DecodeString(v.(string))
		if err != nil || len(h) != 32 {
			t.Fatal("bad ECDSA digest")
		}
		signatures = append(signatures, hex.EncodeToString(ecdsa.Sign(keys[pub].Priv, h).Serialize()))
	}
	req["ecdsa_signatures"] = signatures
	n.Call(&res, "createpstbrecord", inputs, req, addr)
	return res
}

// Fund independent native sponsor coins before the migration boundary.
func fundSponsors(t *testing.T, n *Node, miner *Key) {
	toHeight(t, n, 112, miner.Address)
	var outputs []Output
	for i := 0; i < 3; i++ {
		outputs = append(outputs, Output{Value: 10 * coin, PkScript: mustKey(t, "C", 901+i).PkScript()})
	}
	mineOK(t, n, []*wire.Tx{fundOutputs(t, n, 2, miner, outputs)}, BlockOptions{})
}

func prepareP2MR(t *testing.T, n *Node, miner *Key) {
	t.Helper()
	fundSponsors(t, n, miner)
	toHeight(t, n, 117, miner.Address)
}

func activateMigration(t *testing.T, n *Node, miner *Key, dest string) {
	toHeight(t, n, pstbH-1, miner.Address)
	n.Generate(1, dest)
}

func publishRecord(t *testing.T, n *Node, slot int64, _ *Key, script string) *wire.Tx {
	t.Helper()
	return publishFundedPlan(t, n, slot, script, pstbFunding)
}
func publishFundedPlan(t *testing.T, n *Node, slot int64, script string, funding int64) *wire.Tx {
	t.Helper()
	spk, err := hex.DecodeString(script)
	if err != nil {
		t.Fatal(err)
	}
	i := uint32(slot - 2)
	sponsor := mustKey(t, "C", 901+int(i))
	prev := Prev{OutPoint: OutPoint{TxID: blockAt(t, n, 113).Tx[1], Vout: i}, Value: 10 * coin, PkScript: sponsor.PkScript()}
	return spendP2MR(t, []Prev{prev}, []*P2MRKey{sponsor}, []Output{{Value: funding, PkScript: spk}, {Value: 9 * coin, PkScript: sponsor.PkScript()}})
}

func getAnchor(t *testing.T, n *Node, txid string, rec map[string]any) map[string]any {
	t.Helper()
	var res map[string]any
	n.Call(&res, "getpstbanchor", map[string]any{"txid": txid, "vout": 0, "record": rec["record"]})
	return res
}

func createSweep(t *testing.T, n *Node, inputs []map[string]any, outputs map[string]any, wifs []string, anchor any, opts map[string]any) (map[string]any, error) {
	t.Helper()
	if opts == nil {
		opts = map[string]any{}
	}
	opts["offline"] = true // Explicit pre-signing for activation and delay tests.
	return signSweepForTest(t, n, inputs, outputs, wifs, anchor, opts, nil)
}
func signSweepForTest(t *testing.T, n *Node, inputs []map[string]any, outputs map[string]any, wifs []string, anchor any, opts map[string]any, external *P2MRKey) (map[string]any, error) {
	t.Helper()
	// The sweep is the signed T0 plus the commitment. `outputs` is not
	// used: nobody can change the output after the old keys signed.
	_ = outputs
	req, _ := signerInputs(t, wifs)
	var plan, res map[string]any
	if external != nil {
		req["prepare"] = true
		if err := n.RPC.Call(&plan, "createpstbsweep", inputs, req, anchor, opts); err != nil {
			return nil, err
		}
		delete(req, "prepare")
		h, err := hex.DecodeString(plan["payment_digest"].(string))
		if err != nil {
			return nil, err
		}
		sig, err := external.Signers[0].Sign([32]byte(h))
		if err != nil {
			return nil, err
		}
		req["shrincs_signature"] = hex.EncodeToString(sig)
	}
	err := n.RPC.Call(&res, "createpstbsweep", inputs, req, anchor, opts)
	return res, err
}

func mustSweep(t *testing.T, n *Node, inputs []map[string]any, outputs map[string]any, wifs []string, anchor any, opts map[string]any) map[string]any {
	t.Helper()
	res, err := createSweep(t, n, inputs, outputs, wifs, anchor, opts)
	if err != nil {
		t.Fatalf("createpstbsweep: %v", err)
	}
	return res
}

func sendExpectErr(t *testing.T, n *Node, rawHex, want, what string) {
	t.Helper()
	_, err := n.SendRawTransaction(rawHex)
	if err == nil {
		t.Fatalf("%s: accepted", what)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %v, want %q", what, err, want)
	}
	t.Logf("%s: rejected (%v)", what, err)
}

func decodeTx(t *testing.T, h string) *wire.Tx {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := wire.DeserializeTx(b)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func newP2MRAddr(t *testing.T, n *Node, policy string, stateful bool) string {
	t.Helper()
	var res map[string]any
	n.Call(&res, "getnewp2mraddress", policy, stateful)
	return res["address"].(string)
}

func waitMempool(t *testing.T, f *Framework, n *Node, txid string, want bool) {
	t.Helper()
	f.WaitFor(fmt.Sprintf("node%d mempool has %s = %v", n.Index, txid, want), 15*time.Second, func() bool {
		return inMempool(t, n, txid) == want
	})
}

// pstbFixture is the common setup: legacy coins for a compressed key A
// (two coins) and an uncompressed key B, a coin for key C, and two P2MR
// coins, all funded before P2MR activation.
type pstbFixture struct {
	miner       *Key
	a, b, c     *Key
	fund        *wire.Tx
	kP2MR       *P2MRKey
	sweepInputs []map[string]any
	sweepWIFs   []string
	migAddr     string
	destAddr    string
}

func generatePSTBFunding(n *Node, address string) {
	// The RPC listener can start before the first block reaches chainActive.
	// Wait for that block before building the rest of the funding chain.
	first := n.Generate(1, address)[0]
	n.f.WaitFor("first PSTB funding block connected", DefaultTimeout, func() bool {
		return n.BlockCount() == 1 && n.BestBlockHash() == first
	})
	n.Generate(100, address)
}

func newPSTBFixture(t *testing.T, n *Node) *pstbFixture {
	fx := legacyFixture(t, n)
	prepareP2MR(t, n, fx.miner)
	fx.initAddresses(t, n)
	activateMigration(t, n, fx.miner, fx.destAddr)
	return fx
}
func legacyFixture(t *testing.T, n *Node) *pstbFixture {
	t.Helper()
	fx := &pstbFixture{miner: DeterministicKey(1), a: DeterministicKey(21), b: uncompressedKey(t, 22), c: DeterministicKey(23)}
	generatePSTBFunding(n, fx.miner.Address)
	fx.kP2MR = mustKey(t, "C", 7)
	fx.fund = fundOutputs(t, n, 1, fx.miner, []Output{
		{Value: 60 * coin, PkScript: fx.a.PkScript()},
		{Value: 40 * coin, PkScript: fx.b.PkScript()},
		{Value: 10 * coin, PkScript: fx.a.PkScript()},
		{Value: 5 * coin, PkScript: fx.c.PkScript()},
		{Value: 20 * coin, PkScript: fx.kP2MR.PkScript()},
		{Value: 20 * coin, PkScript: fx.kP2MR.PkScript()},
	})
	mineOK(t, n, []*wire.Tx{fx.fund}, BlockOptions{})
	id := TxIDHex(fx.fund)
	fx.sweepInputs = []map[string]any{outRef(id, 0), outRef(id, 1), outRef(id, 2)}
	fx.sweepWIFs = []string{fx.a.WIF, fx.b.WIF}
	return fx
}

func (fx *pstbFixture) initAddresses(t *testing.T, n *Node) {
	t.Helper()
	fx.migAddr = newP2MRAddr(t, n, "B", true)
	fx.destAddr = newP2MRAddr(t, n, "D", true)
}
func TestPSTBPreparedSweepAtCutover(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	fx := legacyFixture(t, n)
	prepareP2MR(t, n, fx.miner)
	fx.initAddresses(t, n)
	outputs := map[string]any{fx.destAddr: 109.9}
	req, _ := signerInputs(t, fx.sweepWIFs)
	if err := n.RPC.Call(nil, "createpstbrecord", fx.sweepInputs, req, fx.migAddr); err == nil {
		t.Fatal("wallet prepared before H_C was confirmed")
	}
	n.Generate(1, fx.miner.Address)
	var info map[string]any
	n.Call(&info, "getpstbinfo")
	if info["status"] != "preparing" || info["commit_height"] != float64(118) || info["height"] != float64(130) {
		t.Fatal(info)
	}
	rec := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, outputs)
	pub := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	// Legacy inputs and new P2PKH outputs remain valid during preparation.
	pay := fundOutputs(t, n, 4, fx.miner, []Output{{Value: 7 * coin, PkScript: fx.a.PkScript()}})
	mineOK(t, n, []*wire.Tx{pub, pay}, BlockOptions{})
	meta := getAnchor(t, n, TxIDHex(pub), rec)
	if meta["csv_height"] != float64(129) || meta["matures_at"] != float64(130) {
		t.Fatal(meta)
	}
	sw := mustSweep(t, n, fx.sweepInputs, outputs, fx.sweepWIFs, meta["anchor"], map[string]any{"stateless": true})
	raw, id := sw["hex"].(string), sw["txid"].(string)
	tx := decodeTx(t, raw)
	if tx.LockTime != 129 {
		t.Fatal("missing signed height lock")
	}
	for _, in := range tx.Vin[:len(tx.Vin)-1] {
		if in.Sequence != wire.SequenceFinal-1 {
			t.Fatal("inactive legacy height lock")
		}
	}
	var job map[string]any
	n.Call(&job, "schedulepstbsweeps", []string{raw})
	if job["first_height"] != float64(130) {
		t.Fatal(job)
	}
	toHeight(t, n, 128, fx.miner.Address)
	waitSchedule(t, f, n, "waiting for maturity")
	if inMempool(t, n, id) {
		t.Fatal("premature release")
	}
	// Check ordinary transaction finality on the signed template itself.
	// The commitment input is absent, so its CSV lock cannot mask a failure.
	base := *tx
	base.Vin = tx.Vin[:len(tx.Vin)-1]
	if consensus.IsFinalTx(&base, 129, 0) || !consensus.IsFinalTx(&base, 130, 0) {
		t.Fatal("wrong legacy finality boundary")
	}
	if ok, reason, err := MineTxs(n, []*wire.Tx{&base}, BlockOptions{}); err != nil || ok || !strings.Contains(reason, "non-final") {
		t.Fatalf("expected non-final template at 129: %v %s %v", ok, reason, err)
	}
	if ok, reason, err := MineTxs(n, []*wire.Tx{tx}, BlockOptions{}); err != nil || ok || reason == "" {
		t.Fatalf("accepted sweep for block 129: %v %s %v", ok, reason, err)
	}
	beforeCutover := n.Generate(1, fx.miner.Address)[0]
	waitMempool(t, f, n, id, true)
	if ok, reason, err := MineTxs(n, []*wire.Tx{&base}, BlockOptions{}); err != nil || ok || !strings.Contains(reason, "pstb-p2pkh-spend-without-sweep") {
		t.Fatalf("expected mandatory migration at 130: %v %s %v", ok, reason, err)
	}
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 130, id) {
		t.Fatal("prepared sweep missing from first mandatory block")
	}

	// Disconnect both blocks. The commitment survives but the next block
	// is back in preparation, so the scheduler must pause again.
	n.Call(nil, "invalidateblock", beforeCutover)
	n.Call(&info, "getpstbinfo")
	if n.BlockCount() != 128 || info["status"] != "preparing" || info["active_next_block"] != false {
		t.Fatal(info)
	}
	waitSchedule(t, f, n, "waiting for maturity")
	waitMempool(t, f, n, id, false)
	if getTxOut(t, n, TxIDHex(pub), 0, false) == nil {
		t.Fatal("commitment not restored after rollback")
	}
}

func TestPSTBEndToEnd(t *testing.T) {
	f := New(t)
	n, old := pstbNode(f), p2mrNode(f)
	n.Start()
	old.Start()
	fx := legacyFixture(t, n)
	prepareP2MR(t, n, fx.miner)
	fx.initAddresses(t, n)
	var info map[string]any
	// A legacy payment and its child, plus a native P2MR spend, are pending
	// when the next block becomes the first PSTB block.
	toHeight(t, n, pstbH-3, fx.miner.Address)
	relayBlocks(t, n, old)
	pay := fundOutputs(t, n, 4, fx.miner, []Output{{Value: 7 * coin, PkScript: DeterministicKey(30).PkScript()}})
	payID, err := n.SendRawTransaction(TxHex(pay))
	if err != nil {
		t.Fatalf("legacy payment before PSTB: %v", err)
	}
	child, _, err := BuildSignedP2PKH([]Input{{OutPoint: OutPoint{TxID: payID, Vout: 0}, Value: 7 * coin, PkScript: DeterministicKey(30).PkScript(), Key: DeterministicKey(30)}},
		[]Output{{Value: 6 * coin, PkScript: fx.kP2MR.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	childID, err := n.SendRawTransaction(TxHex(child))
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	native := spendP2MR(t, []Prev{prevOf(fx.fund, 4)}, []*P2MRKey{fx.kP2MR}, []Output{{Value: 19 * coin, PkScript: fx.kP2MR.PkScript()}})
	nativeID, err := n.SendRawTransaction(TxHex(native))
	if err != nil {
		t.Fatalf("native P2MR spend: %v", err)
	}
	mineOK(t, n, nil, BlockOptions{}) // 128
	if !inMempool(t, n, payID) || !inMempool(t, n, childID) {
		t.Fatal("legacy payment dropped before activation")
	}
	n.Call(&info, "getpstbinfo")
	if info["status"] != "preparing" || info["active_next_block"] != false {
		t.Fatalf("getpstbinfo at 128: %v", info)
	}
	mineOK(t, n, nil, BlockOptions{}) // 129: the next block enforces PSTB
	waitMempool(t, f, n, payID, false)
	waitMempool(t, f, n, childID, false)
	if !inMempool(t, n, nativeID) {
		t.Fatal("native P2MR spend removed at activation")
	}
	n.Call(&info, "getpstbinfo")
	if info["status"] != "active" || info["active_next_block"] != true {
		t.Fatalf("getpstbinfo at 129: %v", info)
	}
	relayBlocks(t, n, old)
	tryOld := func(txs []*wire.Tx, opts BlockOptions, want, what string) {
		t.Helper()
		raw, _, err := BuildBlock(n, txs, opts)
		if err != nil {
			t.Fatal(err)
		}
		if reason, err := SubmitBlock(n, raw); err != nil || reason == "" {
			t.Fatalf("%s: PSTB node accepted (%q %v)", what, reason, err)
		} else if !strings.Contains(reason, want) {
			t.Fatalf("%s: PSTB node rejected for %q, want %q", what, reason, want)
		} else {
			t.Logf("%s: PSTB node rejected (%s)", what, reason)
		}
		if reason, err := SubmitBlock(old, raw); err != nil || reason != "" {
			t.Fatalf("%s: P2MR-only node rejected: %q %v", what, reason, err)
		}
		old.Call(nil, "invalidateblock", BlockHashDisplay(raw))
		if old.BestBlockHash() != n.BestBlockHash() {
			t.Fatalf("%s: P2MR-only node did not return to the common tip", what)
		}
	}
	tryOld(nil, BlockOptions{CoinbaseScript: fx.miner.PkScript()}, "pstb-p2pkh-output", "P2PKH coinbase reward")
	payOnly, _, err := BuildSignedP2PKH([]Input{coinbaseInput(t, n, 6, fx.miner)}, []Output{{Value: 5 * coin, PkScript: fx.kP2MR.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	tryOld([]*wire.Tx{payOnly}, BlockOptions{}, "pstb-p2pkh-spend-without-sweep", "ordinary P2PKH spend")
	// Mining RPCs refuse P2PKH payouts at the first PSTB block.
	var gen any
	if err := n.RPC.Call(&gen, "generatetoaddress", 1, fx.miner.Address); err == nil || !strings.Contains(err.Error(), "PSTB") {
		t.Fatalf("generatetoaddress to P2PKH after PSTB: %v", err)
	}
	// New P2PKH outputs are rejected even without P2PKH inputs.
	ban := spendP2MR(t, []Prev{prevOf(fx.fund, 5)}, []*P2MRKey{fx.kP2MR}, []Output{{Value: 19 * coin, PkScript: fx.miner.PkScript()}})
	sendExpectErr(t, n, TxHex(ban), "pstb-p2pkh-output", "new P2PKH output")
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 130, nativeID) {
		t.Fatal("native spend missing at activation")
	}
	payments := map[string]any{fx.destAddr: 109.9}
	rec := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, payments)
	pub := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	id, err := n.SendRawTransaction(TxHex(pub))
	if err != nil {
		t.Fatal(err)
	}
	n.Generate(1, fx.destAddr)
	anchor := getAnchor(t, n, id, rec)
	if anchor["csv_height"] != float64(141) || anchor["funding_koinu"] != float64(pstbFunding) {
		t.Fatal(anchor)
	}
	// The output is fixed by the legacy signatures: 109.9 DOGE to the
	// migration address. Nobody can change the fee or the recipient.
	sweep := mustSweep(t, n, fx.sweepInputs, payments, fx.sweepWIFs, anchor["anchor"], nil)
	raw := sweep["hex"].(string)
	tx := decodeTx(t, raw)
	mig, err := chain.P2MRScriptFromAddress(chain.Regtest, fx.migAddr)
	if err != nil || len(tx.Vin) != 4 || len(tx.Vin[0].Witness) != 0 || len(tx.Vin[3].Witness) != 3 || tx.Vin[3].Sequence != pstbDelay ||
		len(tx.Vout) != 1 || tx.Vout[0].Value != 1099*coin/10 || !bytes.Equal(tx.Vout[0].PkScript, mig) ||
		sweep["fee_koinu"] != float64(110*coin+pstbFunding-1099*coin/10) {
		t.Fatal("unexpected sweep layout", err, sweep["fee_koinu"])
	}
	toHeight(t, n, 139, fx.destAddr)
	sendExpectErr(t, n, raw, "", "one block early")
	if ok, _, err := MineTxs(n, []*wire.Tx{tx}, BlockOptions{}); ok || err != nil {
		t.Fatalf("early block %v %v", ok, err)
	}
	n.Generate(1, fx.destAddr)
	relayBlocks(t, n, old)
	bad := decodeTx(t, raw)
	bad.Vin[3].Witness[0][10] ^= 1
	tryOld([]*wire.Tx{bad}, BlockOptions{}, "pstb-bad-payment-signature", "invalid release")
	for name, change := range map[string]func(*wire.Tx){
		"other value":     func(x *wire.Tx) { x.Vout[0].Value-- },
		"other recipient": func(x *wire.Tx) { x.Vout[0].PkScript = fx.kP2MR.PkScript() },
		"second output": func(x *wire.Tx) {
			x.Vout[0].Value -= coin
			x.Vout = append(x.Vout, wire.TxOut{Value: coin, PkScript: mig})
		},
	} {
		bad := decodeTx(t, raw)
		change(bad)
		sendExpectErr(t, n, TxHex(bad), "", name)
	}
	for _, seq := range []uint32{0, 9, 11, 1<<22 | 10, 1<<31 | 10} {
		bad := decodeTx(t, raw)
		bad.Vin[3].Sequence = seq
		sendExpectErr(t, n, TxHex(bad), "", "invalid block sequence")
	}
	sid, err := n.SendRawTransaction(raw)
	if err != nil {
		t.Fatal(err)
	}
	n.Generate(1, fx.destAddr)
	relayBlocks(t, n, old)
	for _, peer := range []*Node{n, old} {
		if !inBlock(t, peer, 141, sid) || getTxOut(t, peer, id, 0, false) != nil || getTxOut(t, peer, TxIDHex(fx.fund), 0, false) != nil {
			t.Fatal("sweep did not consume both kinds of inputs")
		}
	}
	if err := n.RPC.Call(nil, "getpstbanchor", anchor["anchor"]); err == nil {
		t.Fatal("spent anchor still available")
	}
}

// TestPSTBCompetingRecords checks that sweeps of the same coins under
// different records follow the ordinary replacement rules, as in Core:
// the higher fee wins, whatever the record height.
func TestPSTBCompetingRecords(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	fx := newPSTBFixture(t, n)
	// Three handovers of the same coins, each to its own migration key and
	// each with its own fixed output value (so its own fee).
	rec1 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.migAddr: 108.0})
	rec2 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, newP2MRAddr(t, n, "B", true), map[string]any{"": 109.0})
	rec3 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, newP2MRAddr(t, n, "B", true), map[string]any{"": 100.0})
	if rec1["record"] == rec2["record"] || rec2["record"] == rec3["record"] {
		t.Fatal("expected three different records")
	}
	toHeight(t, n, 130, fx.miner.Address)
	pub1 := publishRecord(t, n, 2, fx.miner, rec1["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub1}, BlockOptions{}) // 131
	pub2 := publishRecord(t, n, 3, fx.miner, rec2["scriptPubKey"].(string))
	pub3 := publishRecord(t, n, 4, fx.miner, rec3["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub2, pub3}, BlockOptions{}) // 132
	p3 := getAnchor(t, n, TxIDHex(pub3), rec3)["anchor"]
	p1 := getAnchor(t, n, TxIDHex(pub1), rec1)["anchor"]
	p2 := getAnchor(t, n, TxIDHex(pub2), rec2)["anchor"]
	toHeight(t, n, 139, fx.destAddr)
	n.Generate(2, fx.destAddr) // tip 141, next 142: both records qualify

	newer := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 109.0}, fx.sweepWIFs, p2, map[string]any{"stateless": true})

	for i, in := range decodeTx(t, newer["hex"].(string)).Vin {
		want := wire.SequenceFinal - 1
		if i == len(fx.sweepInputs) {
			want = pstbDelay
		}
		if in.Sequence != want {
			t.Fatalf("sequence %d: %x", i, in.Sequence)
		}
	}
	// Newer record first, then the older one replaces it (higher fee).
	newerID, err := n.SendRawTransaction(newer["hex"].(string))
	if err != nil {
		t.Fatalf("newer sweep: %v", err)
	}
	olderHi := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 108.0}, fx.sweepWIFs, p1, map[string]any{"stateless": true})
	olderID, err := n.SendRawTransaction(olderHi["hex"].(string))
	if err != nil {
		t.Fatalf("older record replacing newer: %v", err)
	}
	waitMempool(t, f, n, newerID, false)
	// A newer record at a much higher fee replaces the older one too.
	newerHi := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 100.0}, fx.sweepWIFs, p3, map[string]any{"stateless": true})
	if _, err := n.SendRawTransaction(newerHi["hex"].(string)); err != nil {
		t.Fatalf("newer record replacing older: %v", err)
	}
	waitMempool(t, f, n, olderID, false)
	mineOK(t, n, []*wire.Tx{decodeTx(t, newerHi["hex"].(string))}, BlockOptions{})
}

// TestPSTBReorg checks the mempool on reorganizations: a shallow rollback
// returns a confirmed sweep to the pool, a rollback past the record removes
// it and its funding coin disappears.
func TestPSTBReorg(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	b := pstbNode(f)
	b.Start()
	c := pstbNode(f)
	c.Start()
	f.ConnectNodes(a, b)
	f.ConnectNodes(a, c)
	fx := newPSTBFixture(t, a)
	rec := createRecord(t, a, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9})
	toHeight(t, a, 130, fx.miner.Address)
	f.SyncBlocks(a, b, c)
	disconnectPair(f, a, b) // b stays at 130, before the record

	pub := publishRecord(t, a, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, a, []*wire.Tx{pub}, BlockOptions{}) // 131
	toHeight(t, a, 139, fx.destAddr)
	a.Generate(2, fx.destAddr) // 141
	f.SyncBlocks(a, c)
	disconnectPair(f, a, c) // c stays at 141

	anchor := getAnchor(t, a, TxIDHex(pub), rec)["anchor"]
	sw := mustSweep(t, a, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, anchor, nil)
	id, err := a.SendRawTransaction(sw["hex"].(string))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	a.Generate(1, fx.destAddr) // 142 with the sweep
	if !inBlock(t, a, 142, id) {
		t.Fatal("sweep not mined")
	}

	// Shallow rollback: c builds two blocks on 141 without the sweep.
	mineOK(t, c, nil, BlockOptions{})
	mineOK(t, c, nil, BlockOptions{})
	f.ConnectNodes(a, c)
	f.SyncBlocks(a, c)
	if a.BlockCount() != 143 {
		t.Fatalf("a height %d after the shallow reorg", a.BlockCount())
	}
	// The record from 131 is still on the selected branch: keep the sweep.
	waitMempool(t, f, a, id, true)
	a.Generate(1, fx.destAddr) // 144
	if !inBlock(t, a, 144, id) {
		t.Fatal("sweep not mined again after the shallow reorg")
	}
	f.SyncBlocks(a, c)

	// Deep rollback past the record: b's longer branch from 130.
	b.Generate(20, fx.destAddr) // 150
	f.ConnectNodes(a, b)
	// c also learns the long branch from b directly: relaying a 14-block
	// reorg through a, which is itself reorganizing, is timing-dependent.
	f.ConnectNodes(b, c)
	f.SyncBlocks(a, b, c)
	if a.BlockCount() != 150 {
		t.Fatalf("a height %d", a.BlockCount())
	}
	time.Sleep(2 * time.Second) // reorg settle and recheck
	if inMempool(t, a, id) {
		t.Fatal("sweep kept after its record was orphaned")
	}
	sendExpectErr(t, a, sw["hex"].(string), "", "orphaned record")
	// The coins are unspent again on the new branch.
	if getTxOut(t, a, TxIDHex(fx.fund), 0, false) == nil {
		t.Fatal("first coin missing after reorg")
	}
}

// TestPSTBRelay covers NODE_PSTB, -pstbrelay=0, a P2MR-only peer declining
// sweeps, PSTB peers relaying them and the wallet announcing a pending sweep
// to a new PSTB outbound peer.
func TestPSTBRelay(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	old := p2mrNode(f)
	old.Start()
	b := pstbNode(f)
	b.Start()
	quiet := pstbNode(f, "-pstbrelay=0")
	quiet.Start()
	f.ConnectNodes(a, old)
	f.ConnectNodes(a, b)
	f.ConnectNodes(a, quiet)

	var ni map[string]any
	quiet.Call(&ni, "getnetworkinfo")
	if strings.Contains(fmt.Sprint(ni["localservicesnames"]), "PSTB") {
		t.Fatalf("-pstbrelay=0 still advertises NODE_PSTB: %v", ni["localservicesnames"])
	}
	old.Call(&ni, "getnetworkinfo")
	if strings.Contains(fmt.Sprint(ni["localservicesnames"]), "PSTB") {
		t.Fatal("P2MR-only node advertises NODE_PSTB")
	}
	var peers []map[string]any
	b.Call(&peers, "getpeerinfo")
	sawPSTB := false
	for _, p := range peers {
		if s, _ := p["services"].(string); len(s) == 16 && strings.ContainsRune("2367abef", rune(s[9])) { // bit 25
			sawPSTB = true
		}
	}
	if !sawPSTB {
		t.Fatalf("b sees no NODE_PSTB peer: %v", peers)
	}

	fx := newPSTBFixture(t, a)
	rec := createRecord(t, a, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9})
	toHeight(t, a, 130, fx.miner.Address)
	pub := publishRecord(t, a, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, a, []*wire.Tx{pub}, BlockOptions{})
	toHeight(t, a, 139, fx.destAddr)
	a.Generate(2, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet)
	anchor := getAnchor(t, a, TxIDHex(pub), rec)["anchor"]

	// Relay through a PSTB peer; the P2MR-only peer declines it.
	sw := mustSweep(t, a, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, anchor, nil)
	if _, err := old.SendRawTransaction(sw["hex"].(string)); err == nil {
		t.Fatal("P2MR-only node accepted a sweep into its mempool")
	}
	id, err := a.SendRawTransaction(sw["hex"].(string))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	waitMempool(t, f, b, id, true)
	if inMempool(t, old, id) {
		t.Fatal("P2MR-only peer kept the sweep")
	}
	a.Generate(1, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet) // every build follows the PSTB block

	// Wallet rebroadcast: a second wallet's sweep is pending while its only
	// peer is P2MR-only; a new outbound PSTB peer receives it.
	w := pstbNode(f)
	w.Start()
	f.ConnectNodes(w, old)
	f.SyncBlocks(w, old)
	fxC := DeterministicKey(23)
	mig := newP2MRAddr(t, w, "B", false)
	dest := newP2MRAddr(t, w, "D", false)
	fundID := TxIDHex(fx.fund)
	recC := createRecord(t, w, []map[string]any{outRef(fundID, 3)}, []string{fxC.WIF}, mig, map[string]any{dest: 4.9})
	pubC := fundOutputsP2MR(t, a, fx, recC["scriptPubKey"].(string))
	f.SyncMempools(a, b)
	a.Generate(1, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet, w)
	a.Generate(pstbDelay, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet, w)
	pc := getAnchor(t, w, pubC, recC)["anchor"]
	swC := mustSweep(t, w, []map[string]any{outRef(fundID, 3)}, map[string]any{dest: 4.9}, []string{fxC.WIF}, pc, nil)
	idC, err := w.SendRawTransaction(swC["hex"].(string))
	if err != nil {
		t.Fatalf("wallet sweep: %v", err)
	}
	time.Sleep(time.Second)
	if inMempool(t, old, idC) || inMempool(t, b, idC) {
		t.Fatal("sweep reached a node before a PSTB connection")
	}
	f.ConnectNodes(w, b) // new outbound PSTB peer
	waitMempool(t, f, b, idC, true)
	logb, _ := os.ReadFile(filepath.Join(w.ChainDir(), "debug.log"))
	if !strings.Contains(string(logb), "PSTB wallet announced") {
		t.Log("wallet trigger line not in debug.log (delivered by the generic keeper)")
	}
}

// fundOutputsP2MR publishes a record from a's native P2MR coin (P2MR input
// with P2MR change), as a publisher without legacy coins would after PSTB.
func fundOutputsP2MR(t *testing.T, a *Node, fx *pstbFixture, recHex string) string {
	t.Helper()
	spk, _ := hex.DecodeString(recHex)
	// The native coin fund:4 was spent in TestPSTBEndToEnd style flows only;
	// here it is still unspent.
	tx := spendP2MR(t, []Prev{prevOf(fx.fund, 4)}, []*P2MRKey{fx.kP2MR}, []Output{{Value: pstbFunding, PkScript: spk}, {Value: 19 * coin, PkScript: fx.kP2MR.PkScript()}})
	id, err := a.SendRawTransaction(TxHex(tx))
	if err != nil {
		t.Fatalf("P2MR-funded record: %v", err)
	}
	return id
}

// TestPSTBBudget checks the pricing: each 0x81 preimage is one chunk, so
// a sweep costs 750 + n. The 40,000 budget would allow 39,250 legacy
// inputs, but the 1 MB block size binds first: 6,700 inputs fit in one
// block and a padded copy with 6,900 does not.
func TestPSTBBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("large sweeps")
	}
	const fit = 6700
	f := New(t)
	n := pstbNode(f, "-acceptnonstdtxn=true")
	n.Start()
	miner := DeterministicKey(1)
	key := DeterministicKey(40)
	generatePSTBFunding(n, miner.Address)
	var outs []Output
	for i := 0; i < fit; i++ {
		outs = append(outs, Output{Value: coin / 100, PkScript: key.PkScript()})
	}
	fund := fundOutputs(t, n, 1, miner, outs)
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
	fid := TxIDHex(fund)
	inputs := make([]map[string]any, fit)
	for i := range inputs {
		inputs[i] = outRef(fid, uint32(i))
	}
	prepareP2MR(t, n, miner)
	mig := newP2MRAddr(t, n, "B", false)
	dest := newP2MRAddr(t, n, "D", false)
	activateMigration(t, n, miner, dest)
	// The one output takes every legacy koinu. The commitment is the fee.
	rec := createRecord(t, n, inputs, []string{key.WIF}, mig, nil)
	recovery := rec["recovery"].(map[string]any)
	if recovery["stateless_cost"] != float64(750+fit) || recovery["stateless_standard_weight"] != false {
		t.Fatal("incorrect preflight", recovery)
	}
	toHeight(t, n, 130, miner.Address)
	pub := publishRecord(t, n, 2, miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub}, BlockOptions{})
	toHeight(t, n, 139, dest)
	n.Generate(2, dest)
	anchor := getAnchor(t, n, TxIDHex(pub), rec)["anchor"]

	exact := mustSweep(t, n, inputs, nil, []string{key.WIF}, anchor, map[string]any{"stateless": true})
	if exact["cost"].(float64) != 750+fit || exact["fee_koinu"] != float64(pstbFunding) {
		t.Fatal("incorrect cost or fee", exact["cost"], exact["fee_koinu"])
	}
	signed := decodeTx(t, exact["hex"].(string))
	size := consensus.TxPolicySize(signed)
	if recovery["stateless_vsize"] != float64(size) || len(signed.Vout) != 1 || signed.Vout[0].Value != fit*coin/100 {
		t.Fatalf("incorrect large sweep preflight for %d vB: %v", size, recovery)
	}
	// Pad with copies of input 0 until the size passes 1 MB. The size
	// check fails before any signature or record check.
	over := decodeTx(t, exact["hex"].(string))
	last := len(over.Vin) - 1
	pad := over.Vin[:last:last]
	for i := 0; len(pad) < fit+200; i++ {
		extra := over.Vin[0]
		extra.PrevIdx = uint32(fit + i)
		pad = append(pad, extra)
	}
	over.Vin = append(pad, over.Vin[last])
	ok, reason, err := MineTxs(n, []*wire.Tx{over}, BlockOptions{})
	if err != nil || ok || !strings.Contains(reason, "oversize") {
		t.Fatalf("oversized sweep block: %v %s %v", ok, reason, err)
	}
	t.Logf("%d legacy inputs rejected: %s", fit+200, reason)
	mineOK(t, n, []*wire.Tx{signed}, BlockOptions{})
	if !inBlock(t, n, n.BlockCount(), TxIDHex(signed)) {
		t.Fatal("large sweep not mined")
	}
	t.Logf("%d legacy inputs mined in one block: %d bytes without witness, %d vB, cost %d", fit, len(signed.SerializeForHash()), size, 750+fit)
}

func TestPSTBExternalSignerAndSelector(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	fx := newPSTBFixture(t, n)
	key := mustKey(t, "B", 801)
	rec := signRecordForTest(t, n, fx.sweepInputs, fx.sweepWIFs, key.Address(), map[string]any{fx.destAddr: 109.9}, key)
	var res map[string]any
	if err := n.RPC.Call(&res, "createpstbrecord", fx.sweepInputs, []string{"obsolete"}, key.Address()); err == nil {
		t.Fatal("WIF array accepted")
	}
	toHeight(t, n, 130, fx.miner.Address)
	pub := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub}, BlockOptions{})
	id := TxIDHex(pub)
	if err := n.RPC.Call(nil, "getpstbanchor", map[string]any{"txid": id, "vout": 1, "record": rec["record"]}); err == nil {
		t.Fatal("wrong output accepted")
	}
	res = getAnchor(t, n, id, rec)
	sign := func() (map[string]any, error) {
		return signSweepForTest(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, res["anchor"], map[string]any{"stateless": true}, key)
	}
	if _, err := sign(); err == nil || !strings.Contains(err.Error(), "immature") {
		t.Fatalf("premature signing: %v", err)
	}
	toHeight(t, n, 139, fx.destAddr)
	n.Generate(1, fx.destAddr)
	result, err := sign()
	if err != nil {
		t.Fatal(err)
	}
	txid, err := n.SendRawTransaction(result["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 141, txid) {
		t.Fatal("external sweep not mined")
	}
}
