//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/wire"
)

// DIP-P2MR activation-edge, reorg, mixed-peer and UTXO tests.

func edgeP2SH(redeem []byte) []byte {
	return append(append([]byte{0xa9, 0x14}, chain.Hash160(redeem)...), 0x87)
}

func edgePush(b []byte) []byte { return append([]byte{byte(len(b))}, b...) }

func blockHashAt(t *testing.T, n *Node, h int64) string {
	t.Helper()
	var s string
	n.Call(&s, "getblockhash", h)
	return s
}

// templateTxids returns the txids of a getblocktemplate for the next block,
// passing the segwit rule only when the node requires it.
func templateTxids(t *testing.T, n *Node) map[string]bool {
	t.Helper()
	var tmpl struct {
		Transactions []struct {
			Txid string `json:"txid"`
		} `json:"transactions"`
	}
	if err := n.RPC.Call(&tmpl, "getblocktemplate", map[string]any{"rules": []string{"segwit"}}); err != nil {
		n.Call(&tmpl, "getblocktemplate", map[string]any{})
	}
	out := map[string]bool{}
	for _, tx := range tmpl.Transactions {
		out[tx.Txid] = true
	}
	return out
}

// generateOne mines one block with generatetoaddress and fails unless the tip
// advanced to it; it returns the block.
func generateOne(t *testing.T, n *Node, addr string) blockVerbose {
	t.Helper()
	before := n.BlockCount()
	var hashes []string
	if err := n.RPC.Call(&hashes, "generatetoaddress", 1, addr); err != nil {
		t.Fatalf("node%d generatetoaddress at height %d: %v", n.Index, before+1, err)
	}
	if len(hashes) != 1 || n.BlockCount() != before+1 {
		t.Fatalf("node%d generatetoaddress at height %d: hashes %v, tip %d", n.Index, before+1, hashes, n.BlockCount())
	}
	return getBlock(t, n, hashes[0])
}

func blockHas(b blockVerbose, txid string) bool {
	for _, id := range b.Tx {
		if id == txid {
			return true
		}
	}
	return false
}

// disconnectPair drops one connection a -> b without requiring either node
// to end up with no peers.
func disconnectPeerPair(f *Framework, a, b *Node) {
	f.T.Helper()
	ac, bc := a.PeerCount(), b.PeerCount()
	_ = a.RPC.Call(nil, "addnode", b.P2PAddr(), "remove")
	_ = a.RPC.Call(nil, "disconnectnode", b.P2PAddr())
	f.WaitFor(fmt.Sprintf("node%d -/- node%d", a.Index, b.Index), DefaultTimeout, func() bool {
		return a.PeerCount() == ac-1 && b.PeerCount() == bc-1
	})
}

func listBanned(t *testing.T, n *Node) []map[string]any {
	t.Helper()
	var out []map[string]any
	n.Call(&out, "listbanned")
	return out
}

type utxoStats struct {
	Height         int64   `json:"height"`
	BestBlock      string  `json:"bestblock"`
	TxOuts         int64   `json:"txouts"`
	HashSerialized string  `json:"hash_serialized"`
	TotalAmount    float64 `json:"total_amount"`
}

func txOutSet(t *testing.T, n *Node) utxoStats {
	t.Helper()
	var s utxoStats
	n.Call(&s, "gettxoutsetinfo")
	return s
}

// sameUTXOSet waits until every node reports the same UTXO statistics.
func sameUTXOSet(t *testing.T, f *Framework, nodes ...*Node) utxoStats {
	t.Helper()
	var got []utxoStats
	err := WaitFor(DefaultTimeout, func() bool {
		got = got[:0]
		for _, n := range nodes {
			got = append(got, txOutSet(t, n))
		}
		for _, s := range got[1:] {
			if s != got[0] {
				return false
			}
		}
		return got[0].TxOuts > 0 && strings.Trim(got[0].HashSerialized, "0") != ""
	})
	if err != nil {
		t.Fatalf("UTXO sets differ: %+v", got)
	}
	return got[0]
}

// TestP2MREdgeMempoolAcrossActivation: with non-standard relay on, a spend of
// a v2 output with an empty witness and P2SH-wrapped v2/v0 spends are
// consensus-valid in block H-1 and invalid from H. If the mempool takes them
// at tip H-2 and block H-1 is mined without them, getblocktemplate and
// generate at H must leave them out and still build a valid block.
func TestP2MREdgeMempoolAcrossActivation(t *testing.T) {
	f := New(t)
	n := f.AddNode(NodeOptions{ExtraArgs: []string{fmt.Sprintf("-p2mrheight=%d", p2mrH), "-acceptnonstdtxn=true"}})
	n.Start()
	miner := DeterministicKey(1)
	n.Generate(101, miner.Address)

	v2Spk := p2mr.ScriptPubKey([32]byte{0x42})
	v2Redeem := p2mr.ScriptPubKey([32]byte{0x43})
	v0Redeem := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{7}, 20)...)
	fund := fundOutputs(t, n, 1, miner, []Output{
		{Value: 10 * coin, PkScript: v2Spk},
		{Value: 10 * coin, PkScript: edgeP2SH(v2Redeem)},
		{Value: 10 * coin, PkScript: edgeP2SH(v0Redeem)},
	})
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
	toHeight(t, n, p2mrH-2, miner.Address)

	pay := []Output{{Value: 9 * coin, PkScript: miner.PkScript()}}
	mk := func(vout uint32, scriptSig []byte) *wire.Tx {
		tx, err := UnsignedTx([]Prev{prevOf(fund, vout)}, pay)
		if err != nil {
			t.Fatal(err)
		}
		tx.Vin[0].Script = scriptSig
		return tx
	}
	cases := []struct {
		what string
		tx   *wire.Tx
	}{
		{"v2 output, empty witness", mk(0, nil)},
		{"P2SH-wrapped v2", mk(1, edgePush(v2Redeem))},
		{"P2SH-wrapped v0", mk(2, edgePush(v0Redeem))},
	}
	admitted := 0
	for _, c := range cases {
		if _, err := n.SendRawTransaction(TxHex(c.tx)); err != nil {
			t.Logf("%s: not admitted at tip H-2 (%v)", c.what, err)
		} else {
			admitted++
			t.Logf("%s: admitted at tip H-2", c.what)
		}
	}
	// Block H-1 without them.
	mineOK(t, n, nil, BlockOptions{})
	if n.BlockCount() != p2mrH-1 {
		t.Fatalf("tip %d", n.BlockCount())
	}
	// Premise: each is invalid in block H.
	for _, c := range cases {
		mineRejected(t, n, []*wire.Tx{c.tx}, BlockOptions{}, c.what+" at H")
	}
	tmpl := templateTxids(t, n)
	for _, c := range cases {
		if tmpl[TxIDHex(c.tx)] {
			t.Errorf("%s: in the block template for H", c.what)
		}
	}
	b := generateOne(t, n, miner.Address)
	for _, c := range cases {
		if blockHas(b, TxIDHex(c.tx)) {
			t.Fatalf("%s: mined in block H", c.what)
		}
	}
	generateOne(t, n, miner.Address)
	t.Logf("%d/%d edge txs were admitted at H-2; block H and H+1 valid", admitted, len(cases))
}

// TestP2MREdgeLegacyOnlyPeer: an upgraded node whose only peer is legacy
// (P2MR unscheduled, so it stores and serves stripped blocks) must not
// accept the stripped post-activation blocks and must not ban the peer for
// serving them; once an upgraded peer appears it syncs the full chain.
func TestP2MREdgeLegacyOnlyPeer(t *testing.T) {
	f := New(t)
	a := p2mrNode(f)
	a.Start()
	l := f.AddNode(NodeOptions{ExtraArgs: []string{"-acceptnonstdtxn=false"}})
	l.Start()
	f.ConnectNodes(a, l)
	miner := DeterministicKey(1)
	a.Generate(101, miner.Address)
	kC := mustKey(t, "C", 1)
	fund := fundOutputs(t, a, 1, miner, []Output{
		{Value: 10 * coin, PkScript: kC.PkScript()},
		{Value: 10 * coin, PkScript: kC.PkScript()},
		{Value: 10 * coin, PkScript: kC.PkScript()},
	})
	mineOK(t, a, []*wire.Tx{fund}, BlockOptions{})
	toHeight(t, a, p2mrH-1, miner.Address)
	for i := uint32(0); i < 3; i++ {
		sp := spendP2MR(t, []Prev{prevOf(fund, i)}, []*P2MRKey{kC}, []Output{{Value: 9 * coin, PkScript: miner.PkScript()}})
		mineOK(t, a, []*wire.Tx{sp}, BlockOptions{})
	}
	a.Generate(2, miner.Address)
	f.SyncBlocks(a, l)
	tip := a.BlockCount()

	u := p2mrNode(f)
	u.Start()
	f.ConnectNodes(u, l)
	f.WaitFor("upgraded node syncs pre-activation blocks from the legacy peer", DefaultTimeout, func() bool {
		return u.BlockCount() >= p2mrH-1
	})
	// Let it try the stripped witness blocks for a while; stop early on a ban.
	_ = WaitFor(20*time.Second, func() bool { return len(listBanned(t, u)) > 0 || u.PeerCount() == 0 })
	if bans := listBanned(t, u); len(bans) > 0 {
		t.Fatalf("upgraded node banned its legacy peer for stripped blocks: %v", bans)
	}
	if u.PeerCount() == 0 {
		t.Fatal("upgraded node dropped its legacy peer")
	}
	if h := u.BlockCount(); h >= p2mrH {
		var hash string
		u.Call(&hash, "getblockhash", int64(p2mrH))
		if hash == blockHashAt(t, a, p2mrH) {
			t.Fatalf("upgraded node connected block H from a stripped copy (tip %d)", h)
		}
	}
	f.ConnectNodes(u, a)
	f.SyncBlocks(u, a, l)
	if u.BlockCount() != tip {
		t.Fatalf("tip %d want %d", u.BlockCount(), tip)
	}
	if bans := listBanned(t, u); len(bans) > 0 {
		t.Fatalf("bans after sync: %v", bans)
	}
}

// TestP2MREdgeLegacyFollowerNotPunished: a legacy node (no NODE_WITNESS)
// following an upgraded miner through witness blocks must only ever get
// stripped blocks, so it never scores or bans the upgraded peer.
func TestP2MREdgeLegacyFollowerNotPunished(t *testing.T) {
	f := New(t)
	a := p2mrNode(f)
	a.Start()
	l := f.AddNode(NodeOptions{ExtraArgs: []string{"-acceptnonstdtxn=false"}})
	l.Start()
	f.ConnectNodes(a, l)
	miner := DeterministicKey(1)
	a.Generate(101, miner.Address)
	kC := mustKey(t, "C", 1)
	fund := fundOutputs(t, a, 1, miner, []Output{
		{Value: 10 * coin, PkScript: kC.PkScript()},
		{Value: 10 * coin, PkScript: kC.PkScript()},
		{Value: 10 * coin, PkScript: kC.PkScript()},
	})
	mineOK(t, a, []*wire.Tx{fund}, BlockOptions{})
	toHeight(t, a, p2mrH-1, miner.Address)
	f.SyncBlocks(a, l)
	for i := uint32(0); i < 3; i++ {
		sp := spendP2MR(t, []Prev{prevOf(fund, i)}, []*P2MRKey{kC}, []Output{{Value: 9 * coin, PkScript: miner.PkScript()}})
		if _, err := a.SendRawTransaction(TxHex(sp)); err != nil {
			t.Fatal(err)
		}
		generateOne(t, a, miner.Address)
		f.SyncBlocks(a, l)
	}
	var peers []map[string]any
	l.Call(&peers, "getpeerinfo")
	for _, p := range peers {
		if s, _ := p["banscore"].(float64); s != 0 {
			t.Fatalf("legacy node scored its upgraded peer %v: %v", s, p["addr"])
		}
	}
	if bans := listBanned(t, l); len(bans) > 0 {
		t.Fatalf("legacy node banned: %v", bans)
	}
}

// TestP2MREdgeReorgBelowActivation: with witness txs and a non-witness child
// in the mempool, invalidating back below H must not leave anything that
// block H-1 cannot contain in the template; reconsiderblock restores the
// P2MR chain; two consecutive invalidateblock calls work across H.
func TestP2MREdgeReorgBelowActivation(t *testing.T) {
	f := New(t)
	n := p2mrNode(f)
	n.Start()
	miner := DeterministicKey(1)
	n.Generate(101, miner.Address)
	kC := mustKey(t, "C", 1)
	fund := fundOutputs(t, n, 1, miner, []Output{
		{Value: 10 * coin, PkScript: kC.PkScript()},
		{Value: 10 * coin, PkScript: kC.PkScript()},
	})
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
	toHeight(t, n, p2mrH-1, miner.Address)
	pay := []Output{{Value: 9 * coin, PkScript: miner.PkScript()}}

	s1 := spendP2MR(t, []Prev{prevOf(fund, 0)}, []*P2MRKey{kC}, pay)
	if _, err := n.SendRawTransaction(TxHex(s1)); err != nil {
		t.Fatalf("P2MR spend at tip H-1: %v", err)
	}
	bH := generateOne(t, n, miner.Address)
	if !blockHas(bH, TxIDHex(s1)) {
		t.Fatal("P2MR spend not mined in block H")
	}
	w := spendP2MR(t, []Prev{prevOf(fund, 1)}, []*P2MRKey{kC}, pay)
	child, _, err := BuildSignedP2PKH([]Input{{OutPoint: OutPoint{TxID: TxIDHex(w), Vout: 0}, Value: 9 * coin, PkScript: miner.PkScript(), Key: miner}},
		[]Output{{Value: 8 * coin, PkScript: miner.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	payment := fundOutputs(t, n, 2, miner, []Output{{Value: 10 * coin, PkScript: kC.PkScript()}})
	legacy := fundOutputs(t, n, 3, miner, []Output{{Value: 10 * coin, PkScript: miner.PkScript()}})
	for _, tx := range []*wire.Tx{w, child, payment, legacy} {
		if _, err := n.SendRawTransaction(TxHex(tx)); err != nil {
			t.Fatalf("mempool at H: %v", err)
		}
	}
	hHm2, hHm1, hH := blockHashAt(t, n, p2mrH-2), blockHashAt(t, n, p2mrH-1), bH.Hash
	witnessIDs := map[string]string{TxIDHex(s1): "block-H P2MR spend", TxIDHex(w): "mempool P2MR spend", TxIDHex(child): "non-witness child"}

	witnessIDs[TxIDHex(payment)] = "payment to P2MR"
	checkBelowH := func(step string) {
		t.Helper()
		if n.BestBlockHash() != hHm2 {
			t.Fatalf("%s: tip %d %s, want H-2", step, n.BlockCount(), n.BestBlockHash())
		}
		tmpl := templateTxids(t, n)
		for id, what := range witnessIDs {
			if tmpl[id] {
				t.Fatalf("%s: %s in the template for block H-1", step, what)
			}
		}
		for id, what := range witnessIDs {
			if inMempool(t, n, id) {
				t.Fatalf("%s: %s still in the mempool below H", step, what)
			}
		}
	}

	// One invalidateblock back to H-2, then reconsiderblock.
	n.Call(nil, "invalidateblock", hHm1)
	checkBelowH("invalidate H-1")
	if !inMempool(t, n, TxIDHex(legacy)) {
		t.Fatal("rollback removed an unrelated legacy payment")
	}
	n.Call(nil, "reconsiderblock", hHm1)
	f.WaitFor("reconsiderblock restores the P2MR chain", DefaultTimeout, func() bool { return n.BestBlockHash() == hH })
	if b := getBlock(t, n, hH); !blockHas(b, TxIDHex(s1)) {
		t.Fatal("block H lost its P2MR spend")
	}

	// Two consecutive invalidateblock calls: H, then H-1.
	n.Call(nil, "invalidateblock", hH)
	if n.BestBlockHash() != hHm1 {
		t.Fatalf("after invalidating H: tip %d", n.BlockCount())
	}
	n.Call(nil, "invalidateblock", hHm1)
	checkBelowH("invalidate H then H-1")

	// A fresh chain from H-2 is valid at every height.
	b := generateOne(t, n, miner.Address) // H-1
	for id, what := range witnessIDs {
		if blockHas(b, id) {
			t.Fatalf("%s mined in block H-1", what)
		}
	}
	bH2 := generateOne(t, n, miner.Address) // H: witness payments can be resubmitted
	for _, tx := range []*wire.Tx{s1, w, child, payment} {
		if !inMempool(t, n, TxIDHex(tx)) && !blockHas(bH2, TxIDHex(tx)) {
			if _, err := n.SendRawTransaction(TxHex(tx)); err != nil {
				t.Fatalf("resubmit %s after re-activation: %v", witnessIDs[TxIDHex(tx)], err)
			}
		}
	}
	b = generateOne(t, n, miner.Address) // H+1
	for id, what := range witnessIDs {
		if !blockHas(b, id) && !blockHas(bH2, id) {
			t.Fatalf("%s not mined at H or H+1", what)
		}
	}
}

// TestP2MREdgeUTXOAndRBF: P2MR outputs created before H are spent after
// H, a signalling witness tx is replaced by fee, and after a reorg between
// two upgraded nodes the legacy node, which only saw stripped blocks, has
// the same UTXO set as both.
func TestP2MREdgeUTXOAndRBF(t *testing.T) {
	f := New(t)
	a := p2mrNode(f)
	a.Start()
	b := p2mrNode(f)
	b.Start()
	l := f.AddNode(NodeOptions{ExtraArgs: []string{"-acceptnonstdtxn=false"}})
	l.Start()
	f.ConnectNodes(a, b)
	f.ConnectNodes(a, l)
	miner, other := DeterministicKey(1), DeterministicKey(2)
	a.Generate(101, miner.Address)
	kC, kA := mustKey(t, "C", 1), mustKey(t, "A", 1)
	fund := fundOutputs(t, a, 1, miner, []Output{
		{Value: 10 * coin, PkScript: kC.PkScript()}, // 0 RBF
		{Value: 10 * coin, PkScript: kC.PkScript()}, // 1 spent on a's branch
		{Value: 10 * coin, PkScript: kA.PkScript()}, // 2 spent on b's branch
		{Value: 10 * coin, PkScript: kA.PkScript()}, // 3 untouched
	})
	mineOK(t, a, []*wire.Tx{fund}, BlockOptions{})
	fundH := a.BlockCount()
	toHeight(t, a, p2mrH-1, miner.Address)
	f.SyncBlocks(a, b, l)
	sameUTXOSet(t, f, a, b, l)

	// RBF of a witness tx.
	rbf := func(fee int64) *wire.Tx {
		prevs := []Prev{prevOf(fund, 0)}
		tx, err := UnsignedTx(prevs, []Output{{Value: 10*coin - fee, PkScript: miner.PkScript()}})
		if err != nil {
			t.Fatal(err)
		}
		tx.Vin[0].Sequence = 0xfffffffd
		if err := SignP2MRInputs(tx, prevs, []*P2MRKey{kC}); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	w1, w2 := rbf(coin), rbf(2*coin)
	if _, err := a.SendRawTransaction(TxHex(w1)); err != nil {
		t.Fatalf("w1: %v", err)
	}
	f.SyncMempools(a, b)
	if _, err := a.SendRawTransaction(TxHex(w2)); err != nil {
		t.Fatalf("replacement: %v", err)
	}
	f.WaitFor("replacement relayed", DefaultTimeout, func() bool {
		return inMempool(t, b, TxIDHex(w2)) && !inMempool(t, b, TxIDHex(w1))
	})
	if inMempool(t, a, TxIDHex(w1)) {
		t.Fatal("replaced witness tx still in the mempool")
	}
	w3 := rbf(coin + coin/2)
	if _, err := a.SendRawTransaction(TxHex(w3)); err == nil {
		t.Fatal("lower-fee replacement accepted")
	}
	blk := generateOne(t, a, miner.Address) // H
	if !blockHas(blk, TxIDHex(w2)) || blk.Height != p2mrH {
		t.Fatalf("block %d does not have the replacement", blk.Height)
	}
	f.SyncBlocks(a, b, l)
	for _, n := range []*Node{a, b, l} {
		if getTxOut(t, n, TxIDHex(fund), 0, true) != nil {
			t.Fatalf("node%d: pre-H P2MR output still unspent", n.Index)
		}
		if o := getTxOut(t, n, TxIDHex(w2), 0, false); o == nil || o.Confirmations != 1 {
			t.Fatalf("node%d: replacement output %v", n.Index, o)
		}
	}
	sameUTXOSet(t, f, a, b, l)

	// Partition: a (with l) mines a P2MR spend, b mines a longer branch
	// with a different P2MR spend.
	disconnectPeerPair(f, a, b)
	pay := func(k *Key) []Output { return []Output{{Value: 9 * coin, PkScript: k.PkScript()}} }
	x := spendP2MR(t, []Prev{prevOf(fund, 1)}, []*P2MRKey{kC}, pay(miner))
	mineOK(t, a, []*wire.Tx{x}, BlockOptions{})
	f.SyncBlocks(a, l)
	y := spendP2MR(t, []Prev{prevOf(fund, 2)}, []*P2MRKey{kA}, pay(other))
	mineOK(t, b, []*wire.Tx{y}, BlockOptions{})
	b.Generate(2, other.Address)
	// The legacy node reorganizes from a's branch to b's longer one with a
	// direct peer: a DogeGo node that itself reorganized does not pass the
	// new branch on to a follower (not P2MR-specific; see report).
	disconnectPeerPair(f, a, l)
	f.ConnectNodes(l, b)
	f.SyncBlocks(b, l)
	f.ConnectNodes(a, b)
	f.SyncBlocks(a, b, l)
	if a.BestBlockHash() != b.BestBlockHash() {
		t.Fatal("no convergence")
	}
	st := sameUTXOSet(t, f, a, b, l)
	t.Logf("after reorg: height %d, %d txouts, %s", st.Height, st.TxOuts, st.HashSerialized)
	for _, n := range []*Node{a, b, l} {
		if getTxOut(t, n, TxIDHex(fund), 1, false) == nil {
			t.Fatalf("node%d: output spent only on the losing branch is not unspent", n.Index)
		}
		if getTxOut(t, n, TxIDHex(fund), 2, false) != nil || getTxOut(t, n, TxIDHex(y), 0, false) == nil {
			t.Fatalf("node%d: winning-branch P2MR spend not applied", n.Index)
		}
		if getTxOut(t, n, TxIDHex(fund), 3, false) == nil {
			t.Fatalf("node%d: untouched pre-H P2MR output missing", n.Index)
		}
	}
	// The reorged-out spend is still valid on the new chain.
	mineOK(t, b, []*wire.Tx{x}, BlockOptions{})
	f.SyncBlocks(a, b, l)
	sameUTXOSet(t, f, a, b, l)
	_ = fundH
}

// TestP2MREdgeRPC covers the node-level RPC cases: createrawtransaction to
// P2MR before activation, submitpackage with witness txs before and after
// H, prevtxs that contradict the UTXO set, and P2PKH + P2MR inputs signed
// in both orders, and getnewp2mraddress on an unscheduled node.
func TestP2MREdgeRPC(t *testing.T) {
	f := New(t)
	n := p2mrNode(f)
	n.Start()
	legacy := f.AddNode(NodeOptions{})
	legacy.Start()
	miner := DeterministicKey(1)
	n.Generate(101, miner.Address)

	var res map[string]any
	if err := legacy.RPC.Call(&res, "getnewp2mraddress"); err == nil {
		t.Fatalf("unscheduled node issued a P2MR address: %v", res)
	}
	newAddr := func(policy string, stateful bool) (string, []byte) {
		var r map[string]any
		n.Call(&r, "getnewp2mraddress", policy, stateful)
		spk, _ := hex.DecodeString(r["scriptPubKey"].(string))
		return r["address"].(string), spk
	}
	activation := n.Generate(p2mrH-101, miner.Address)
	_, spkB := newAddr("B", true)
	addrC, spkC := newAddr("C", false)
	positions := func() string {
		var list []map[string]any
		n.Call(&list, "listp2mraddresses")
		var sb strings.Builder
		for _, e := range list {
			if e["stateful"] == true {
				b, _ := json.Marshal(e["keys"])
				sb.Write(b)
			}
		}
		return sb.String()
	}

	// Rewind below activation with keys already in the wallet.
	n.Call(nil, "invalidateblock", activation[0])
	if err := n.RPC.Call(&res, "getnewp2mraddress"); err == nil {
		t.Fatal("wallet stayed active after rollback")
	}
	cb := coinbaseInput(t, n, 1, miner)
	var rawHex string
	for _, method := range []string{"createrawtransaction", "createpsbt"} {
		if err := n.RPC.Call(&rawHex, method, []map[string]any{{"txid": cb.TxID, "vout": cb.Vout}}, map[string]any{addrC: 10}); err == nil {
			t.Fatalf("%s allowed premature payment", method)
		}
	}
	early := mustKey(t, "C", 420)
	payment := fundOutputs(t, n, 1, miner, []Output{{Value: 10 * coin, PkScript: spkC}})
	for method, args := range map[string][]any{
		"fundrawtransaction": {TxHex(payment)},
		"signrawtransaction": {TxHex(payment), nil, []string{miner.WIF}},
	} {
		if err := n.RPC.Call(&res, method, args...); err == nil || !strings.Contains(err.Error(), "P2MR") {
			t.Fatalf("%s did not reject premature output: %v", method, err)
		}
	}

	fund := fundOutputs(t, n, 2, miner, []Output{
		{Value: 10 * coin, PkScript: spkB},             // 0 wrong-amount check
		{Value: 10 * coin, PkScript: early.PkScript()}, // 1 submitpackage before H
		{Value: 10 * coin, PkScript: spkC},             // 2 mixed, P2MR first
		{Value: 10 * coin, PkScript: spkC},             // 3 mixed, P2PKH first
		{Value: 10 * coin, PkScript: spkC},             // 4 submitpackage after H
	})
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})

	signP2MR := func(tx *wire.Tx, prevtxs any) map[string]any {
		t.Helper()
		var r map[string]any
		params := []any{TxHex(tx)}
		if prevtxs != nil {
			params = append(params, prevtxs)
		}
		n.Call(&r, "signp2mrtransaction", params...)
		return r
	}
	pay := []Output{{Value: 9 * coin, PkScript: miner.PkScript()}}

	// submitpackage with a witness tx (and child) before activation.
	pkg := func(vout uint32) (*wire.Tx, *wire.Tx) {
		// Stay below submitpackage's default 0.10 DOGE/kB cap so that
		// this case checks activation without tripping the fee guard.
		const parentValue = 10*coin - 4*coin/100
		parent, err := UnsignedTx([]Prev{prevOf(fund, vout)}, []Output{{Value: parentValue, PkScript: miner.PkScript()}})
		if err != nil {
			t.Fatal(err)
		}
		if vout == 1 {
			if err := SignP2MRInputs(parent, []Prev{prevOf(fund, vout)}, []*P2MRKey{early}); err != nil {
				t.Fatal(err)
			}
		} else {
			r := signP2MR(parent, nil)
			if r["complete"] != true {
				t.Fatalf("sign: %v", r)
			}
			raw, _ := hex.DecodeString(r["hex"].(string))
			parent, _ = wire.DeserializeTx(raw)
		}
		child, _, err := BuildSignedP2PKH([]Input{{OutPoint: OutPoint{TxID: TxIDHex(parent), Vout: 0}, Value: parentValue, PkScript: miner.PkScript(), Key: miner}},
			[]Output{{Value: parentValue - coin/100, PkScript: miner.PkScript()}}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return parent, child
	}
	p1, c1 := pkg(1)
	var pres map[string]any
	err := n.RPC.Call(&pres, "submitpackage", []string{TxHex(p1), TxHex(c1)})
	t.Logf("submitpackage before H: %v %v", err, pres)
	if inMempool(t, n, TxIDHex(p1)) || inMempool(t, n, TxIDHex(c1)) {
		t.Fatal("submitpackage admitted a witness package before activation")
	}

	toHeight(t, n, p2mrH, miner.Address)
	n.Call(&rawHex, "createrawtransaction", []map[string]any{{"txid": cb.TxID, "vout": cb.Vout}}, map[string]any{addrC: 10})

	// prevtxs contradicting the UTXO set (wrong amount) on a stateful key.
	t.Run("prevtxs wrong amount", func(t *testing.T) {
		before := positions()
		tx, err := UnsignedTx([]Prev{prevOf(fund, 0)}, pay)
		if err != nil {
			t.Fatal(err)
		}
		var r map[string]any
		err = n.RPC.Call(&r, "signp2mrtransaction", TxHex(tx), []map[string]any{{"txid": TxIDHex(fund), "vout": 0, "scriptPubKey": hex.EncodeToString(spkB), "amount": 999}})
		if after := positions(); after != before {
			t.Fatalf("stateful position used by a signature over a wrong amount (err=%v): %s -> %s", err, before, after)
		}
	})

	// Mixed P2PKH + P2MR inputs, both signing orders.
	mixed := func(vout uint32, cbH int64, p2mrFirst bool) {
		t.Helper()
		cbIn := coinbaseInput(t, n, cbH, miner)
		prevs := []Prev{{OutPoint: cbIn.OutPoint, Value: cbIn.Value, PkScript: miner.PkScript()}, prevOf(fund, vout)}
		tx, err := UnsignedTx(prevs, []Output{{Value: cbIn.Value + 9*coin, PkScript: miner.PkScript()}})
		if err != nil {
			t.Fatal(err)
		}
		prevtxs := []map[string]any{
			{"txid": cbIn.TxID, "vout": cbIn.Vout, "scriptPubKey": hex.EncodeToString(miner.PkScript()), "amount": float64(cbIn.Value) / 1e8},
			{"txid": TxIDHex(fund), "vout": vout, "scriptPubKey": hex.EncodeToString(spkC), "amount": 10},
		}
		cur := TxHex(tx)
		legacySign := func() {
			var r map[string]any
			n.Call(&r, "signrawtransaction", cur, prevtxs, []string{miner.WIF})
			cur = r["hex"].(string)
		}
		p2mrSign := func() {
			var r map[string]any
			n.Call(&r, "signp2mrtransaction", cur)
			if r["signed"].(float64) != 1 {
				t.Fatalf("signp2mrtransaction: %v", r)
			}
			cur = r["hex"].(string)
		}
		if p2mrFirst {
			p2mrSign()
			legacySign()
		} else {
			legacySign()
			p2mrSign()
		}
		if _, err := n.SendRawTransaction(cur); err != nil {
			t.Fatalf("mixed tx (p2mrFirst=%v): %v", p2mrFirst, err)
		}
	}
	mixed(2, 3, true)
	mixed(3, 4, false)

	// submitpackage with a witness parent after confirmed activation.
	p4, c4 := pkg(4)
	if err := n.RPC.Call(&pres, "submitpackage", []string{TxHex(p4), TxHex(c4)}); err != nil {
		t.Fatalf("submitpackage after activation: %v", err)
	}
	// Core submitpackage (src/rpc/pstbpackage.cpp) takes only a PSTB sweep
	// and its child: a plain witness parent is package-not-pstb-pair. The
	// two transactions then enter one by one.
	if pres["package_msg"] != "package-not-pstb-pair" || pres["accepted"] != false || inMempool(t, n, TxIDHex(p4)) {
		t.Fatalf("witness package at H: %v", pres)
	}
	for _, tx := range []*wire.Tx{p4, c4} {
		if _, err := n.SendRawTransaction(TxHex(tx)); err != nil {
			t.Fatalf("witness tx at H: %v", err)
		}
	}
	rows := pres["tx-results"].(map[string]any)
	w, err := wire.TransactionWeight(p4)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		r := row.(map[string]any)
		if r["txid"] == TxIDHex(p4) {
			found = true
			// Core: with no size known, vsize is GetVirtualTransactionSize.
			if r["vsize"] != float64((w+3)/4) || r["error"] != "package-not-pstb-pair" {
				t.Fatalf("wrong witness package size: %v", r)
			}
		}
	}
	if !found {
		t.Fatal("missing witness parent in submitpackage result")
	}
	blk := generateOne(t, n, miner.Address)
	if blk.Height != p2mrH+1 || len(blk.Tx) != 5 {
		t.Fatalf("block %d with %d txs", blk.Height, len(blk.Tx))
	}
}
