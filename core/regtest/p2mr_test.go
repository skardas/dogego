//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/wire"
)

// DIP-P2MR functional tests. H is the first block that enforces P2MR.
const p2mrH = 120

func p2mrNode(f *Framework, extra ...string) *Node {
	args := append([]string{fmt.Sprintf("-p2mrheight=%d", p2mrH), "-acceptnonstdtxn=false"}, extra...)
	return f.AddNode(NodeOptions{ExtraArgs: args})
}

// fundOutputs spends the coinbase of height h into the given outputs (P2PKH
// legacy spend) and returns the tx.
func fundOutputs(t *testing.T, n *Node, h int64, miner *Key, outs []Output) *wire.Tx {
	t.Helper()
	in := coinbaseInput(t, n, h, miner)
	var total int64
	for _, o := range outs {
		total += o.Value
	}
	change := in.Value - total - coin
	if change > 0 {
		outs = append(outs, Output{Value: change, PkScript: miner.PkScript()})
	}
	tx, _, err := BuildSignedP2PKH([]Input{in}, outs, 0)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func mustKey(t *testing.T, policy string, n int) *P2MRKey {
	t.Helper()
	k, err := NewP2MRKey(policy, n)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func prevOf(tx *wire.Tx, vout uint32) Prev {
	return Prev{OutPoint: OutPoint{TxID: TxIDHex(tx), Vout: vout}, Value: tx.Vout[vout].Value, PkScript: tx.Vout[vout].PkScript}
}

func spendP2MR(t *testing.T, prevs []Prev, keys []*P2MRKey, outs []Output) *wire.Tx {
	t.Helper()
	tx, err := UnsignedTx(prevs, outs)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignP2MRInputs(tx, prevs, keys); err != nil {
		t.Fatal(err)
	}
	return tx
}

func mineOK(t *testing.T, n *Node, txs []*wire.Tx, opts BlockOptions) {
	t.Helper()
	ok, reason, err := MineTxs(n, txs, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("block at height %d rejected: %s", n.BlockCount()+1, reason)
	}
}

func mineRejected(t *testing.T, n *Node, txs []*wire.Tx, opts BlockOptions, what string) {
	t.Helper()
	ok, reason, err := MineTxs(n, txs, opts)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("%s: block accepted", what)
	}
	t.Logf("%s: rejected (%s)", what, reason)
}

func toHeight(t *testing.T, n *Node, h int64, addr string) {
	t.Helper()
	if c := n.BlockCount(); c < h {
		n.Generate(int(h-c), addr)
	}
}

// TestP2MRActivation covers the activation boundary, all four policies
// through the wallet RPCs, relay, mining with the witness commitment, and a
// legacy node following the chain through stripped blocks.
func TestP2MRActivation(t *testing.T) {
	f := New(t)
	up := p2mrNode(f)
	up.Start()
	legacy := f.AddNode(NodeOptions{ExtraArgs: []string{"-acceptnonstdtxn=false"}})
	legacy.Start()
	up2 := p2mrNode(f)
	up2.Start()
	f.ConnectNodes(up, legacy)
	f.ConnectNodes(up, up2)
	miner := DeterministicKey(1)
	up.Generate(101, miner.Address)
	f.SyncBlocks(up, legacy, up2)

	var info map[string]any
	up.Call(&info, "getp2mrinfo")
	if info["status"] != "scheduled" || info["height"].(float64) != p2mrH {
		t.Fatalf("getp2mrinfo before activation: %v", info)
	}
	legacy.Call(&info, "getp2mrinfo")
	if info["status"] != "unscheduled" {
		t.Fatalf("legacy getp2mrinfo: %v", info)
	}

	if err := up.RPC.Call(nil, "getnewp2mraddress"); err == nil {
		t.Fatal("scheduled wallet issued a premature address")
	}
	k := mustKey(t, "A", 419)
	earlyFund := fundOutputs(t, up, 1, miner, []Output{{Value: 1000 * coin, PkScript: k.PkScript()}})
	// Core AcceptToMemoryPoolWorker: "premature-p2mr-output" before IsStandardTx.
	if _, err := up.SendRawTransaction(TxHex(earlyFund)); err == nil || !strings.Contains(err.Error(), "premature-p2mr-output") {
		t.Fatalf("P2MR output relayed before activation: %v", err)
	}

	// A witness transaction is invalid before activation, in the mempool and
	// in a block.
	legacyIn := coinbaseInput(t, up, 2, miner)
	wtx, _, err := BuildSignedP2PKH([]Input{legacyIn}, []Output{{Value: legacyIn.Value - coin, PkScript: miner.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	wtx.Vin[0].Witness = [][]byte{{1, 2, 3, 4}}
	if _, err := up.SendRawTransaction(TxHex(wtx)); err == nil {
		t.Fatal("witness tx accepted before activation")
	}
	mineRejected(t, up, []*wire.Tx{wtx}, BlockOptions{}, "witness before activation")

	// The P2MR outputs themselves are consensus-valid before activation
	// (mined directly, as the DIP warns wallets not to do this).
	mineOK(t, up, []*wire.Tx{earlyFund}, BlockOptions{})
	toHeight(t, up, p2mrH-2, miner.Address)
	earlyTx := spendP2MR(t, []Prev{prevOf(earlyFund, 0)}, []*P2MRKey{k}, []Output{{Value: 999 * coin, PkScript: miner.PkScript()}})
	if err := up.RPC.Call(nil, "signp2mrtransaction", TxHex(earlyTx)); err == nil {
		t.Fatal("wallet signed before activation")
	}
	mineRejected(t, up, []*wire.Tx{earlyTx}, BlockOptions{}, "P2MR spend at H-1")
	up.Generate(1, miner.Address) // tip H-1
	up.Call(&info, "getp2mrinfo")
	if info["status"] != "active" || info["active_next_block"] != true {
		t.Fatalf("getp2mrinfo at H-1: %v", info)
	}

	up.Generate(1, miner.Address) // confirmed activation
	// Wallet keys for every policy, plus stateful SHRINCS.
	type wk struct {
		policy   string
		stateful bool
		addr     string
		spk      []byte
	}
	wallet := []*wk{{policy: "A"}, {policy: "B"}, {policy: "C"}, {policy: "D"}, {policy: "B", stateful: true}, {policy: "D", stateful: true}}
	for _, w := range wallet {
		var res map[string]any
		up.Call(&res, "getnewp2mraddress", w.policy, w.stateful)
		w.addr = res["address"].(string)
		if !strings.HasPrefix(w.addr, "dcrt1z") {
			t.Fatalf("address %s", w.addr)
		}
		w.spk, _ = hex.DecodeString(res["scriptPubKey"].(string))
		var va map[string]any
		up.Call(&va, "validateaddress", w.addr)
		if va["isvalid"] != true || va["iswitness"] != true || va["ismine"] != true || va["witness_version"].(float64) != 2 {
			t.Fatalf("validateaddress %v", va)
		}
	}

	var outs []Output
	for _, w := range wallet {
		outs = append(outs, Output{Value: 1000 * coin, PkScript: w.spk})
	}
	fund := fundOutputs(t, up, 3, miner, outs)
	mineOK(t, up, []*wire.Tx{fund}, BlockOptions{})
	var prevs []Prev
	for i := range wallet {
		prevs = append(prevs, prevOf(fund, uint32(i)))
	}
	var sres map[string]any
	var txids []string
	for i, w := range wallet {
		tx, err := UnsignedTx(prevs[i:i+1], []Output{{Value: 999 * coin, PkScript: miner.PkScript()}})
		if err != nil {
			t.Fatal(err)
		}
		up.Call(&sres, "signp2mrtransaction", TxHex(tx))
		if sres["complete"] != true || sres["signed"].(float64) != 1 {
			t.Fatalf("policy %s sign: %v", w.policy, sres)
		}
		var dec map[string]any
		up.Call(&dec, "decoderawtransaction", sres["hex"])
		if dec["hash"] == dec["txid"] {
			t.Fatal("wtxid equals txid for a witness tx")
		}
		id, err := up.SendRawTransaction(sres["hex"].(string))
		if err != nil {
			t.Fatalf("policy %s (stateful=%v) spend rejected: %v", w.policy, w.stateful, err)
		}
		txids = append(txids, id)
	}
	f.SyncMempools(up, up2)
	var tmpl map[string]any
	up.Call(&tmpl, "getblocktemplate", map[string]any{})
	if _, ok := tmpl["default_witness_commitment"]; ok || len(tmpl["transactions"].([]any)) != 0 {
		t.Fatalf("legacy template contains witness transactions or commitment: %v", tmpl)
	}
	tmpl = nil
	up.Call(&tmpl, "getblocktemplate", map[string]any{"rules": []string{"segwit"}})
	if _, ok := tmpl["default_witness_commitment"]; !ok || len(tmpl["transactions"].([]any)) != len(txids) {
		t.Fatalf("no default_witness_commitment: %v", tmpl["rules"])
	}
	hashes := up.Generate(1, miner.Address)
	if up.BlockCount() != p2mrH+2 {
		t.Fatalf("tip %d", up.BlockCount())
	}
	b := getBlock(t, up, hashes[0])
	for _, id := range txids {
		found := false
		for _, x := range b.Tx {
			found = found || x == id
		}
		if !found {
			t.Fatalf("tx %s not mined", id)
		}
	}
	// The legacy node follows the chain through stripped blocks; the
	// upgraded peer validates the witness block.
	f.SyncBlocks(up, legacy, up2)
	if legacy.BestBlockHash() != up.BestBlockHash() || up2.BestBlockHash() != up.BestBlockHash() {
		t.Fatal("nodes diverged after the first P2MR block")
	}
	var stripped map[string]any
	legacy.Call(&stripped, "getblock", hashes[0], 2)
	up2.Call(&tmpl, "getblock", hashes[0], 2)
	if sz, sz2 := stripped["size"].(float64), tmpl["size"].(float64); sz >= sz2 {
		t.Fatalf("legacy node stored %v bytes, upgraded %v: block was not stripped", sz, sz2)
	}

	// Spending again from a stateful key advances its stored position.
	var list []map[string]any
	up.Call(&list, "listp2mraddresses")
	for _, e := range list {
		if e["stateful"] == true {
			keys := e["keys"].([]any)
			if keys[0].(map[string]any)["next_position"].(float64) != 1 {
				t.Fatalf("stateful position not persisted: %v", e)
			}
		}
	}
}

// TestP2MRRelayRules checks wrong keys, changed payments, missing
// signatures and standardness of annexes and reserved leaves.
func TestP2MRRelayRules(t *testing.T) {
	f := New(t)
	n := p2mrNode(f)
	n.Start()
	miner := DeterministicKey(1)
	n.Generate(p2mrH, miner.Address)

	kA, kC, kD := mustKey(t, "A", 1), mustKey(t, "C", 1), mustKey(t, "D", 1)
	kC2 := mustKey(t, "C", 2)
	fund := fundOutputs(t, n, 1, miner, []Output{
		{Value: 100 * coin, PkScript: kA.PkScript()},
		{Value: 100 * coin, PkScript: kC.PkScript()},
		{Value: 100 * coin, PkScript: kD.PkScript()},
		{Value: 100 * coin, PkScript: kC.PkScript()},
	})
	if _, err := n.SendRawTransaction(TxHex(fund)); err != nil {
		t.Fatalf("paying P2MR after activation: %v", err)
	}
	n.Generate(1, miner.Address)
	pay := []Output{{Value: 99 * coin, PkScript: miner.PkScript()}}

	// Wrong key: signed by a different Falcon key.
	bad := spendP2MR(t, []Prev{prevOf(fund, 1)}, []*P2MRKey{kC2}, pay)
	if _, err := n.SendRawTransaction(TxHex(bad)); err == nil {
		t.Fatal("wrong key accepted")
	}
	// Changed payment after signing.
	chg := spendP2MR(t, []Prev{prevOf(fund, 1)}, []*P2MRKey{kC}, pay)
	chg.Vout[0].Value--
	if _, err := n.SendRawTransaction(TxHex(chg)); err == nil {
		t.Fatal("changed payment accepted")
	}
	// Missing signature: policy D with the Falcon item removed.
	miss := spendP2MR(t, []Prev{prevOf(fund, 2)}, []*P2MRKey{kD}, pay)
	w := miss.Vin[0].Witness
	miss.Vin[0].Witness = append([][]byte{w[0], w[1]}, w[3:]...)
	if _, err := n.SendRawTransaction(TxHex(miss)); err == nil {
		t.Fatal("missing signature accepted")
	}
	// Sibling in the control block.
	sib := spendP2MR(t, []Prev{prevOf(fund, 1)}, []*P2MRKey{kC}, pay)
	cw := sib.Vin[0].Witness
	cw[len(cw)-1] = append(cw[len(cw)-1], make([]byte, 32)...)
	if _, err := n.SendRawTransaction(TxHex(sib)); err == nil {
		t.Fatal("control block with sibling accepted")
	}
	mineRejected(t, n, []*wire.Tx{sib}, BlockOptions{}, "sibling")

	// Annex: valid in a block, nonstandard for relay.
	annex := spendP2MR(t, []Prev{prevOf(fund, 3)}, []*P2MRKey{kC}, pay)
	annex.Vin[0].Witness = nil
	{
		so := []p2mr.SpentOutput{{Value: fund.Vout[3].Value, PkScript: fund.Vout[3].PkScript}}
		cache, _ := p2mr.NewSigHashCache(annex, so)
		an := []byte{0x50, 1, 2, 3}
		leaf := p2mr.LeafHash(p2mr.LeafVersion, kC.Body)
		d, err := p2mr.SpendDigest(annex, 0, cache, genesisRegtest(), an, leaf, kC.Root)
		if err != nil {
			t.Fatal(err)
		}
		s := kC.Signers[0]
		sig, err := s.Sign(p2mr.SignDigest(s.Suite(), 0, p2mr.KeyCommitment(s.Suite(), s.PublicKey()), d))
		if err != nil {
			t.Fatal(err)
		}
		item := append(append([]byte{0}, s.PublicKey()...), sig...)
		annex.Vin[0].Witness = [][]byte{{}, item, kC.Body, {0xd3}, an}
	}
	if _, err := n.SendRawTransaction(TxHex(annex)); err == nil || !strings.Contains(err.Error(), "nonstandard") {
		t.Fatalf("annex relayed: %v", err)
	}
	good := spendP2MR(t, []Prev{prevOf(fund, 0)}, []*P2MRKey{kA}, pay)
	if _, err := n.SendRawTransaction(TxHex(good)); err != nil {
		t.Fatalf("policy A spend: %v", err)
	}
	mineOK(t, n, []*wire.Tx{annex, good}, BlockOptions{})
}

func genesisRegtest() [32]byte {
	var g [32]byte
	b, _ := hex.DecodeString("3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5")
	for i := range b {
		g[i] = b[31-i]
	}
	return g
}

// TestP2MRBlockRules exercises consensus rules with hand-built blocks:
// commitment, reserved leaf versions, witnesses on P2PKH inputs, witness v0, wrapped
// P2MR, same-block spends and the verification budget limits.
func TestP2MRBlockRules(t *testing.T) {
	f := New(t)
	n := p2mrNode(f)
	n.Start()
	miner := DeterministicKey(1)
	n.Generate(p2mrH, miner.Address)
	pay := func(v int64) []Output { return []Output{{Value: v, PkScript: []byte{0x51}}} }

	kC := mustKey(t, "C", 1)
	kA := mustKey(t, "A", 1)
	// Reserved leaf version 0xd4 over an arbitrary body.
	resBody := []byte("future leaf body")
	resRoot := p2mr.LeafHash(0xd4, resBody)
	resSpk := p2mr.ScriptPubKey(resRoot)
	v0Spk := append([]byte{0x00, 0x20}, bytes.Repeat([]byte{7}, 32)...)

	fund := fundOutputs(t, n, 1, miner, []Output{
		{Value: 10 * coin, PkScript: kC.PkScript()}, // 0 same-block spend
		{Value: 10 * coin, PkScript: kC.PkScript()}, // 1 missing commitment
		{Value: 10 * coin, PkScript: resSpk},        // 2 reserved leaf
		{Value: 10 * coin, PkScript: v0Spk},         // 3 witness v0
		{Value: 10 * coin, PkScript: kA.PkScript()}, // 4
	})
	// Same-block spend of a new P2MR output.
	same := spendP2MR(t, []Prev{prevOf(fund, 0)}, []*P2MRKey{kC}, pay(9*coin))
	mineOK(t, n, []*wire.Tx{fund, same}, BlockOptions{})

	// Witness data without a commitment.
	nc := spendP2MR(t, []Prev{prevOf(fund, 1)}, []*P2MRKey{kC}, pay(9*coin))
	mineRejected(t, n, []*wire.Tx{nc}, BlockOptions{NoWitnessCommitment: true}, "missing commitment")
	// Commitment that does not match (witness changed after committing).
	mineRejected(t, n, []*wire.Tx{nc}, BlockOptions{Mutate: func(txs []*wire.Tx) {
		// Change the witness on a copy after the commitment was computed.
		b, _ := txs[1].Serialize()
		cp, _ := wire.DeserializeTx(b)
		cp.Vin[0].Witness[0] = []byte{0x01}
		txs[1] = cp
	}}, "commitment mismatch")
	mineOK(t, n, []*wire.Tx{nc}, BlockOptions{})

	// Reserved leaf: valid at cost 0, nonstandard.
	res, _ := UnsignedTx([]Prev{prevOf(fund, 2)}, pay(9*coin))
	res.Vin[0].Witness = [][]byte{resBody, {0xd5}}
	if _, err := n.SendRawTransaction(TxHex(res)); err == nil {
		t.Fatal("reserved leaf relayed")
	}
	// Witness v0 spend fails.
	v0, _ := UnsignedTx([]Prev{prevOf(fund, 3)}, pay(9*coin))
	v0.Vin[0].Witness = [][]byte{{1}}
	mineRejected(t, n, []*wire.Tx{v0}, BlockOptions{}, "witness v0")
	mineOK(t, n, []*wire.Tx{res}, BlockOptions{})

	// A P2PKH input must have an empty witness (BIP141), also when the
	// transaction spends only P2PKH outputs.
	legacyWitnessTx := func(h int64, items map[int][][]byte, ins int) *wire.Tx {
		var inputs []Input
		var total int64
		for i := 0; i < ins; i++ {
			in := coinbaseInput(t, n, h+int64(i), miner)
			inputs = append(inputs, in)
			total += in.Value
		}
		tx, _, err := BuildSignedP2PKH(inputs, []Output{{Value: total - coin, PkScript: miner.PkScript()}}, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i, w := range items {
			tx.Vin[i].Witness = w
		}
		return tx
	}
	item := func(size int) []byte {
		b := make([]byte, size)
		copy(b, []byte{0x50, 0x4d, 0x4b, 0x42}) // prefix of the removed reservation
		return b
	}
	for _, c := range []struct {
		name  string
		items map[int][][]byte
	}{
		{"input 0, 4 bytes", map[int][][]byte{0: {item(4)}}},
		{"input 0, 8192 bytes", map[int][][]byte{0: {item(8192)}}},
		{"input 1", map[int][][]byte{1: {item(16)}}},
		{"other bytes", map[int][][]byte{0: {{1, 2, 3}}}},
	} {
		tx := legacyWitnessTx(10, c.items, 2)
		if _, err := n.SendRawTransaction(TxHex(tx)); err == nil {
			t.Fatalf("P2PKH witness %s relayed", c.name)
		}
		mineRejected(t, n, []*wire.Tx{tx}, BlockOptions{}, "P2PKH witness "+c.name)
	}

	// P2SH-wrapped P2MR is rejected.
	redeem := kA.PkScript()
	h := chain.Hash160(redeem)
	p2sh := append(append([]byte{0xa9, 0x14}, h...), 0x87)
	wrapFund := fundOutputs(t, n, 20, miner, []Output{{Value: 10 * coin, PkScript: p2sh}})
	mineOK(t, n, []*wire.Tx{wrapFund}, BlockOptions{})
	wrap := spendP2MR(t, []Prev{{OutPoint: OutPoint{TxID: TxIDHex(wrapFund), Vout: 0}, Value: 10 * coin, PkScript: p2sh}}, nil, pay(9*coin))
	wrap.Vin[0].Script = append([]byte{byte(len(redeem))}, redeem...)
	wrap.Vin[0].Witness = [][]byte{{1}}
	mineRejected(t, n, []*wire.Tx{wrap}, BlockOptions{}, "P2SH-wrapped P2MR")
}

// TestP2MRBudgetLimits checks the transaction (40,000) and block (400,000)
// verification limits at equality and one signature above.
func TestP2MRBudgetLimits(t *testing.T) {
	f := New(t)
	n := p2mrNode(f)
	n.Start()
	miner := DeterministicKey(1)
	n.Generate(p2mrH, miner.Address)
	kA, kC := mustKey(t, "A", 1), mustKey(t, "C", 1)

	// 4 P-521 (2,650) + 84 Falcon (350) = 40,000 per transaction.
	const nA, nC = 4, 84
	type set struct{ prevs []Prev }
	var sets []set
	val := 100 * coin
	for s := 0; s < 11; s++ {
		var outs []Output
		for i := 0; i < nA; i++ {
			outs = append(outs, Output{Value: val, PkScript: kA.PkScript()})
		}
		for i := 0; i < nC+1; i++ {
			outs = append(outs, Output{Value: val, PkScript: kC.PkScript()})
		}
		fund := fundOutputs(t, n, int64(1+s), miner, outs)
		mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
		var ps []Prev
		for i := range outs {
			ps = append(ps, prevOf(fund, uint32(i)))
		}
		sets = append(sets, set{prevs: ps})
	}
	build := func(s set, falcon int) *wire.Tx {
		prevs := s.prevs[:nA+falcon]
		keys := make([]*P2MRKey, len(prevs))
		var total int64
		for i := range prevs {
			if i < nA {
				keys[i] = kA
			} else {
				keys[i] = kC
			}
			total += prevs[i].Value
		}
		return spendP2MR(t, prevs, keys, []Output{{Value: total - coin, PkScript: miner.PkScript()}})
	}
	over := build(sets[0], nC+1)
	if _, err := n.SendRawTransaction(TxHex(over)); err == nil {
		t.Fatal("40,350-unit transaction relayed")
	}
	mineRejected(t, n, []*wire.Tx{over}, BlockOptions{}, "tx limit +350")
	exact := build(sets[0], nC)
	if _, err := n.SendRawTransaction(TxHex(exact)); err != nil {
		t.Fatalf("40,000-unit transaction: %v", err)
	}
	n.Generate(1, miner.Address)

	// Ten exact transactions fill the 400,000 block budget; one more
	// Falcon signature does not fit.
	var blk []*wire.Tx
	for s := 1; s <= 10; s++ {
		blk = append(blk, build(sets[s], nC))
	}
	extra := spendP2MR(t, []Prev{sets[1].prevs[nA+nC]}, []*P2MRKey{kC}, []Output{{Value: val - coin, PkScript: miner.PkScript()}})
	mineRejected(t, n, append(append([]*wire.Tx{}, blk...), extra), BlockOptions{}, "block limit +350")
	start := time.Now()
	mineOK(t, n, blk, BlockOptions{})
	t.Logf("400,000-unit block accepted in %v", time.Since(start))
}

// TestP2MRReorgAcrossActivation mines a P2MR spend just after activation on
// one node, then reorganizes it away with a longer chain from a node that
// never saw it, and checks both nodes converge.
func TestP2MRReorgAcrossActivation(t *testing.T) {
	f := New(t)
	a := p2mrNode(f)
	a.Start()
	b := p2mrNode(f)
	b.Start()
	f.ConnectNodes(a, b)
	miner := DeterministicKey(1)
	a.Generate(p2mrH-3, miner.Address)
	f.SyncBlocks(a, b)
	kC := mustKey(t, "C", 1)
	resBody := []byte("reserved leaf across activation")
	resSpk := p2mr.ScriptPubKey(p2mr.LeafHash(0xfe, resBody))
	fund := fundOutputs(t, a, 1, miner, []Output{
		{Value: 10 * coin, PkScript: kC.PkScript()},
		{Value: 10 * coin, PkScript: resSpk},
	})
	mineOK(t, a, []*wire.Tx{fund}, BlockOptions{})
	res, _ := UnsignedTx([]Prev{prevOf(fund, 1)}, []Output{{Value: 9 * coin, PkScript: miner.PkScript()}})
	res.Vin[0].Witness = [][]byte{resBody, {0xff}}
	// Reserved leaf spend before activation: witness not yet valid.
	mineRejected(t, a, []*wire.Tx{res}, BlockOptions{}, "reserved leaf before activation")
	f.SyncBlocks(a, b)
	f.DisconnectNodes(a, b)
	// a: H-1, H with a P2MR spend.
	a.Generate(1, miner.Address)
	sp := spendP2MR(t, []Prev{prevOf(fund, 0)}, []*P2MRKey{kC}, []Output{{Value: 9 * coin, PkScript: miner.PkScript()}})
	mineOK(t, a, []*wire.Tx{sp, res}, BlockOptions{})
	// b: longer chain without them.
	b.Generate(4, DeterministicKey(2).Address)
	f.ConnectNodes(a, b)
	f.SyncBlocks(a, b)
	if a.BestBlockHash() != b.BestBlockHash() {
		t.Fatal("no convergence")
	}
	// Both spends are valid again on the new chain.
	mineOK(t, a, []*wire.Tx{sp, res}, BlockOptions{})
	f.SyncBlocks(a, b)
}
