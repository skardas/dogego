// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"dogego/store"
	"dogego/wire"
)

// scnUtxoSnapshot copies the whole UTXO set keyed by txid:vout.
func scnUtxoSnapshot(u *store.UtxoCache) map[string]store.UtxoDumpRow {
	out := map[string]store.UtxoDumpRow{}
	u.ForEachRow(func(r store.UtxoDumpRow) bool {
		r.PkScript = append([]byte(nil), r.PkScript...)
		out[fmt.Sprintf("%s:%d", r.TxID, r.Vout)] = r
		return true
	})
	return out
}

// scnChain drives a UTXO cache through ConnectBlockTxs + ApplyParsedTxs.
type scnChain struct {
	t     *testing.T
	utxo  *store.UtxoCache
	view  UtxoPrevOutView
	tip   int64
	seed  *wire.Tx
	nSeed int
}

// scnNewChain seeds a UTXO set at height 1 with n anyone-can-spend outputs
// (not coinbase, so immediately spendable).
func scnNewChain(t *testing.T, n int, value int64) *scnChain {
	u := store.NewUtxoCache()
	seed := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0xee, 0xee}, Sequence: 0xffffffff}}}
	for i := 0; i < n; i++ {
		seed.Vout = append(seed.Vout, wire.TxOut{Value: value, PkScript: []byte{0x51}})
	}
	scnCoinbaseTag++
	if err := u.ApplyParsedTxs([]*wire.Tx{scnCoinbase(scnCoinbaseTag, 1, []byte{0x51}), seed}, 1); err != nil {
		t.Fatal(err)
	}
	return &scnChain{t: t, utxo: u, view: UtxoPrevOutView{Source: u}, tip: 1, seed: seed, nSeed: n}
}

func (c *scnChain) seedIn(i int) wire.TxIn {
	return wire.TxIn{PrevHash: c.seed.TxHash(), PrevIdx: uint32(i), Sequence: 0xffffffff}
}

// connect validates the block at tip+1 and applies it on success.
func (c *scnChain) connect(blk []*wire.Tx) error {
	h := c.tip + 1
	if err := scnConnect(blk, h, c.view); err != nil {
		return err
	}
	if err := c.utxo.ApplyParsedTxs(blk, h); err != nil {
		c.t.Fatal(err)
	}
	c.tip = h
	return nil
}

func (c *scnChain) mustConnect(blk []*wire.Tx) {
	c.t.Helper()
	if err := c.connect(blk); err != nil {
		c.t.Fatalf("connect at %d: %v", c.tip+1, err)
	}
}

// P2MR outputs created before activation and spent after it, outputs created
// and spent in the same block, a coinbase paying P2MR, then a disconnect that
// restores the UTXO set exactly.
func TestScnUtxoLifecycleAcrossActivation(t *testing.T) {
	const H = 4
	withP2MRHeight(t, H)
	k := scnKeys(t)
	c := scnNewChain(t, 8, 10_00000000)
	pA, pD, pC := k.policy('A'), k.policy('D'), k.policy('C')
	spkA, spkD, spkC := scnSPK(t, pA), scnSPK(t, pD), scnSPK(t, pC)

	// Height 2 (pre-activation): create P2MR outputs.
	fund := &wire.Tx{Version: 1, Vin: []wire.TxIn{c.seedIn(0)}, Vout: []wire.TxOut{
		{Value: 3_00000000, PkScript: spkA},
		{Value: 3_00000000, PkScript: spkD},
		{Value: 3_00000000, PkScript: spkC},
	}}
	c.mustConnect(scnBlock(2, fund))
	for i := range fund.Vout {
		if e, ok := c.utxo.LookupOutpoint(fund.TxHash(), uint32(i)); !ok || e.Height != 2 || e.Coinbase || e.Value != 3_00000000 {
			t.Fatalf("P2MR output %d not in UTXO set: %v %+v", i, ok, e)
		}
	}
	// Height 3 (H-1): legacy block.
	c.mustConnect(scnBlock(3, &wire.Tx{Version: 1, Vin: []wire.TxIn{c.seedIn(1)}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}))

	// Height 4 (H): spend two pre-activation P2MR outputs, create and spend
	// a P2MR output within the block, and pay the coinbase to P2MR.
	before := scnUtxoSnapshot(c.utxo)
	spend := &wire.Tx{Version: 2, Vin: []wire.TxIn{
		{PrevHash: fund.TxHash(), PrevIdx: 0, Sequence: 0xfffffffe},
		{PrevHash: fund.TxHash(), PrevIdx: 1, Sequence: 0xfffffffe},
	}, Vout: []wire.TxOut{{Value: 5_00000000, PkScript: spkC}}}
	scnSignP2MR(t, spend, 0, c.view, pA, witnessTestNet)
	scnSignP2MR(t, spend, 1, c.view, pD, witnessTestNet)
	child := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: spend.TxHash(), PrevIdx: 0, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 4_00000000, PkScript: spkA}}}
	undo := &blockUndoView{}
	undo.addTx(spend, H)
	scnSignP2MR(t, child, 0, undo, pC, witnessTestNet)
	blk := scnBlock(H, spend, child)
	blk[0].Vout[0].PkScript = spkD // coinbase pays P2MR
	AddWitnessCommitment(blk, H, witnessTestNet)
	c.mustConnect(blk)

	for i := 0; i < 2; i++ {
		if _, ok := c.utxo.LookupOutpoint(fund.TxHash(), uint32(i)); ok {
			t.Fatalf("spent P2MR output %d still unspent", i)
		}
	}
	if _, ok := c.utxo.LookupOutpoint(fund.TxHash(), 2); !ok {
		t.Fatal("unspent P2MR output vanished")
	}
	if _, ok := c.utxo.LookupOutpoint(spend.TxHash(), 0); ok {
		t.Fatal("output created and spent in the same block left in UTXO set")
	}
	if e, ok := c.utxo.LookupOutpoint(child.TxHash(), 0); !ok || string(e.PkScript) != string(spkA) {
		t.Fatal("child P2MR output missing")
	}
	if e, ok := c.utxo.LookupOutpoint(blk[0].TxHash(), 0); !ok || !e.Coinbase || string(e.PkScript) != string(spkD) {
		t.Fatalf("P2MR coinbase output: %v %+v", ok, e)
	}

	// Disconnect H: the set equals the snapshot taken before connecting it.
	if err := c.utxo.DisconnectTipFromUndo(H - 1); err != nil {
		t.Fatal(err)
	}
	c.tip = H - 1
	if after := scnUtxoSnapshot(c.utxo); !reflect.DeepEqual(before, after) {
		t.Fatalf("UTXO set after disconnect differs: before %d entries, after %d", len(before), len(after))
	}
	// The restored P2MR coins are spendable again by the same block.
	c.mustConnect(blk)
	// Disconnect everything back to height 1 and compare with a fresh seed.
	if err := c.utxo.DisconnectTipFromUndo(1); err != nil {
		t.Fatal(err)
	}
	got := scnUtxoSnapshot(c.utxo)
	for k := range got {
		if !strings.HasPrefix(k, txidDisplayFromLE(c.seed.TxHash())) {
			delete(got, k) // the seed coinbase differs per chain
		}
	}
	if len(got) != 8 {
		t.Fatalf("seed outputs after full disconnect: %d", len(got))
	}
}

// Two transactions in one block spending the same P2MR outpoint, a forward
// reference and a duplicate input are rejected and leave the UTXO set as is.
func TestScnUtxoDoubleSpendAndOrdering(t *testing.T) {
	const H = 2
	withP2MRHeight(t, H)
	k := scnKeys(t)
	c := scnNewChain(t, 4, 10_00000000)
	signers := k.policy('C')
	spk := scnSPK(t, signers)
	fund := &wire.Tx{Version: 1, Vin: []wire.TxIn{c.seedIn(0)}, Vout: []wire.TxOut{{Value: 5_00000000, PkScript: spk}, {Value: 4_00000000, PkScript: spk}}}
	c.mustConnect(scnBlock(H, fund))
	snap := scnUtxoSnapshot(c.utxo)

	mk := func(out int64) *wire.Tx {
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: fund.TxHash(), PrevIdx: 0, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: out, PkScript: []byte{0x51}}}}
		scnSignP2MR(t, tx, 0, c.view, signers, witnessTestNet)
		return tx
	}
	a, b := mk(4_00000000), mk(3_00000000)
	if err := c.connect(scnBlock(H+1, a, b)); err == nil || !strings.Contains(err.Error(), "spent-after-spent") {
		t.Fatalf("double spend in block: %v", err)
	}
	if err := PrecheckBlockBudget(scnBlock(H+1, a, b), H+1, witnessTestNet, c.view); err == nil || !strings.Contains(err.Error(), "spent-after-spent") {
		t.Fatalf("precheck double spend: %v", err)
	}
	// Duplicate input inside one transaction.
	dup := &wire.Tx{Version: 1, Vin: []wire.TxIn{a.Vin[0], a.Vin[0]}, Vout: a.Vout}
	if err := c.connect(scnBlock(H+1, dup)); err == nil {
		t.Fatal("duplicate input accepted")
	}
	// Forward reference: child before its parent.
	parent := mk(4_00000000)
	child := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: parent.TxHash(), PrevIdx: 0, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if err := c.connect(scnBlock(H+1, child, parent)); !errors.Is(err, ErrMissingPrevout) && (err == nil || !strings.Contains(err.Error(), "inputs unavailable")) {
		t.Fatalf("forward reference: %v", err)
	}
	if after := scnUtxoSnapshot(c.utxo); !reflect.DeepEqual(snap, after) {
		t.Fatal("rejected blocks changed the UTXO set")
	}
	// In order, both connect.
	c.mustConnect(scnBlock(H+1, parent, child))
	// The outpoint is gone: spending it again in the next block fails.
	if err := c.connect(scnBlock(H+2, b)); err == nil {
		t.Fatal("spent P2MR outpoint spent again")
	}
}

// A coinbase paying P2MR matures exactly at the network maturity: one block
// earlier it is rejected (before any signature check), at maturity accepted.
func TestScnCoinbaseP2MRMaturity(t *testing.T) {
	const H, cbHeight = 2, int64(10)
	withP2MRHeight(t, H)
	k := scnKeys(t)
	signers := k.policy('A')
	spk := scnSPK(t, signers)
	m := coinbaseMaturityForCoin(witnessTestNet, cbHeight)
	view := mapView{}
	var prev [32]byte
	prev[0] = 0xcb
	view[outpointKey(prev, 0)] = PrevOut{Value: 50_00000000, PkScript: spk, Height: cbHeight, Coinbase: true}
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: prev, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 49_00000000, PkScript: []byte{0x51}}}}
	scnSignP2MR(t, tx, 0, view, signers, witnessTestNet)
	for _, c := range []struct {
		h  int64
		ok bool
	}{{cbHeight + m - 1, false}, {cbHeight + m, true}, {cbHeight + m + 1, true}} {
		err := scnConnect(scnBlock(c.h, tx), c.h, view)
		if c.ok && err != nil {
			t.Fatalf("spend at %d (maturity %d): %v", c.h, m, err)
		}
		if !c.ok && !errors.Is(err, ErrCoinbaseImmature) {
			t.Fatalf("spend at %d: %v", c.h, err)
		}
		// The precheck enforces maturity before signatures.
		perr := PrecheckBlockBudget(scnBlock(c.h, tx), c.h, witnessTestNet, view)
		if c.ok != (perr == nil) {
			t.Fatalf("precheck at %d: %v", c.h, perr)
		}
	}
	// A coinbase created in the same block cannot be spent in it.
	scnCoinbaseTag++
	cb := scnCoinbase(scnCoinbaseTag, 1, spk)
	sp := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: cb.TxHash(), Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	undo := &blockUndoView{}
	undo.addTx(cb, 50)
	scnSignP2MR(t, sp, 0, undo, signers, witnessTestNet)
	blk := []*wire.Tx{cb, sp}
	AddWitnessCommitment(blk, 50, witnessTestNet)
	if err := scnConnect(blk, 50, mapView{}); !errors.Is(err, ErrCoinbaseImmature) {
		t.Fatalf("same-block coinbase spend: %v", err)
	}
}

// Value range: P2MR outputs and spent P2MR amounts obey MaxMoney; a
// P2MR output below the dust threshold is consensus-valid but nonstandard.
func TestScnP2MRValueRangeAndDust(t *testing.T) {
	const H = 2
	withP2MRHeight(t, H)
	k := scnKeys(t)
	signers := k.policy('C')
	spk := scnSPK(t, signers)
	fl := flagsAt(H)
	for _, c := range []struct {
		name string
		outs []int64
		ok   bool
	}{
		{"max money", []int64{MaxMoney}, true},
		{"max money + 1", []int64{MaxMoney + 1}, false},
		{"negative", []int64{-1}, false},
		{"sum overflow", []int64{MaxMoney, 1}, false},
		{"zero", []int64{0}, true},
	} {
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{1}, Sequence: 0xffffffff}}}
		for _, v := range c.outs {
			tx.Vout = append(tx.Vout, wire.TxOut{Value: v, PkScript: spk})
		}
		if err := CheckTransactionFlags(tx, true, fl); c.ok != (err == nil) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	// Spent P2MR amounts above MaxMoney are rejected in the precheck.
	view := mapView{}
	in := scnFund(view, MaxMoney+1, spk)
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{in}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	scnSignP2MR(t, tx, 0, view, signers, witnessTestNet)
	if err := PrecheckBlockBudget(scnBlock(5, tx), 5, witnessTestNet, view); err == nil || !strings.Contains(err.Error(), "inputvalues-outofrange") {
		t.Fatalf("input above MaxMoney: %v", err)
	}
	// Outputs above inputs.
	view = mapView{}
	tx = &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 1000, spk)}, Vout: []wire.TxOut{{Value: 1001, PkScript: []byte{0x51}}}}
	scnSignP2MR(t, tx, 0, view, signers, witnessTestNet)
	if err := scnConnect(scnBlock(5, tx), 5, view); err == nil || !strings.Contains(err.Error(), "in-belowout") {
		t.Fatalf("outputs above inputs: %v", err)
	}
	// Dust: consensus accepts, relay rejects; the threshold is the effective
	// dust limit for a 34-byte P2MR script.
	pol := DefaultStandardPolicy()
	pol.P2MR = true
	lim := EffectiveDustLimit(wire.TxOut{PkScript: spk}, pol, DustRelayFeePerKB)
	for _, c := range []struct {
		v    int64
		dust bool
	}{{lim - 1, true}, {lim, false}} {
		view = mapView{}
		tx = &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, lim*4, spk)}, Vout: []wire.TxOut{{Value: c.v, PkScript: spk}}}
		scnSignP2MR(t, tx, 0, view, signers, witnessTestNet)
		if err := scnConnect(scnBlock(5, tx), 5, view); err != nil {
			t.Fatalf("value %d: consensus: %v", c.v, err)
		}
		err := IsStandardTx(tx, pol, DustRelayFeePerKB)
		if c.dust != (err != nil && strings.Contains(err.Error(), "dust")) {
			t.Fatalf("value %d (limit %d): %v", c.v, lim, err)
		}
	}
	// Before activation (policy P2MR=false) a P2MR output is nonstandard
	// regardless of value.
	if err := IsStandardTx(tx, DefaultStandardPolicy(), DustRelayFeePerKB); err == nil {
		t.Fatal("P2MR output standard before activation")
	}
}
