// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"testing"

	"dogego/chain"
	"dogego/mempool"
	"dogego/wire"
)

// templateEnv is a pool with confirmed funding coins and a header chain.
type templateEnv struct {
	pool *mempool.Pool
	view heightView
	j    synthJournal
	tip  int64
}

func newTemplateEnv(tip int64) *templateEnv {
	e := &templateEnv{pool: mempool.New(0), view: heightView{}, j: synthJournal{tip: tip, version: 0x00620104, time0: 1_600_000_000}, tip: tip}
	e.pool.SetTipHeightFn(func() int64 { return tip })
	return e
}

// add pools a one-input tx spending a coin of value confirmed at height h.
func (e *templateEnv) add(t *testing.T, seed byte, value, fee int64, h int64, lockTime uint32) string {
	t.Helper()
	prev := [32]byte{seed, 0xee}
	pk := fixtureP2PKHScript()
	e.view[outpointKey(prev, 0)] = PrevOut{Value: value, PkScript: pk, Height: h}
	seq := uint32(0xffffffff)
	if lockTime != 0 {
		seq = 0xfffffffe
	}
	tx := &wire.Tx{Version: 1, LockTime: lockTime,
		Vin:  []wire.TxIn{{PrevHash: prev, Sequence: seq, Script: make([]byte, 100)}},
		Vout: []wire.TxOut{{Value: value - fee, PkScript: pk}}}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	return txidDisplayFromLE(tx.TxHash())
}

func (e *templateEnv) selectIDs(t *testing.T) map[string]bool {
	t.Helper()
	sel, err := SelectBlockTemplateTxsAt(e.pool, e.view, 0, TemplateTarget{Height: e.tip + 1, Net: chain.MainnetDogecoin, Journal: e.j})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, tx := range sel.Txs {
		out[tx.TxID] = true
	}
	return out
}

// Core addPriorityTxs: a zero-fee tx with high coin-age priority is mined in
// the priority area; a zero-fee tx with low priority is not.
func TestTemplatePriorityAreaLikeCore(t *testing.T) {
	t.Cleanup(func() { SetBlockAssemblerOptions(0, 0, -1) })
	SetBlockAssemblerOptions(0, 0, -1)
	e := newTemplateEnv(1_000_000)
	old := e.add(t, 1, 1_000_000_000_000, 0, 1, 0)              // 10000 DOGE, a million blocks old
	young := e.add(t, 2, 1_000_000, 0, e.tip, 0)                // tiny and fresh
	paying := e.add(t, 3, 1_000_000_000, 100_000_000, e.tip, 0) // pays the block min fee
	got := e.selectIDs(t)
	if !got[old] || got[young] || !got[paying] {
		t.Fatalf("selected %v (old %s young %s paying %s)", got, old, young, paying)
	}
	// -blockprioritysize=0 turns the area off.
	SetBlockAssemblerOptions(0, 0, 0)
	if got := e.selectIDs(t); got[old] || !got[paying] {
		t.Fatalf("without priority area: %v", got)
	}
}

// Core nLockTimeCutoff is the previous block's median time past: a tx locked
// to a time after the MTP is not mined even if the block time passed it.
func TestTemplateTimeLockUsesMTP(t *testing.T) {
	t.Cleanup(func() { SetBlockAssemblerOptions(0, 0, -1) })
	SetBlockAssemblerOptions(0, 0, 0)
	e := newTemplateEnv(1_000)
	mtp, err := MedianTimePastAt(e.j, e.tip)
	if err != nil {
		t.Fatal(err)
	}
	before := e.add(t, 4, 1_000_000_000, 100_000_000, 1, uint32(mtp-1))
	after := e.add(t, 5, 1_000_000_000, 100_000_000, 1, uint32(mtp+1))
	got := e.selectIDs(t)
	if !got[before] || got[after] {
		t.Fatalf("selected %v", got)
	}
}

// Core DEFAULT_BLOCK_MAX_SIZE 750000 limits the template by serialized size.
func TestTemplateDefaultMaxSize(t *testing.T) {
	t.Cleanup(func() { SetBlockAssemblerOptions(0, 0, -1) })
	SetBlockAssemblerOptions(0, 0, 0)
	e := newTemplateEnv(1_000)
	pk := fixtureP2PKHScript()
	total := 0
	for i := 0; i < 12; i++ {
		prev := [32]byte{byte(0x40 + i), 0xef}
		e.view[outpointKey(prev, 0)] = PrevOut{Value: 100_000_000_000, PkScript: pk, Height: 1}
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: prev, Sequence: 0xffffffff, Script: make([]byte, 90_000)}},
			Vout: []wire.TxOut{{Value: 90_000_000_000, PkScript: pk}}}
		raw, _ := tx.Serialize()
		total += len(raw)
		if err := e.pool.Add(raw); err != nil {
			t.Fatal(err)
		}
	}
	sel, err := SelectBlockTemplateTxsAt(e.pool, e.view, 0, TemplateTarget{Height: e.tip + 1, Net: chain.MainnetDogecoin, Journal: e.j})
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, tx := range sel.Txs {
		size += len(tx.Data) / 2
	}
	if total <= DefaultBlockMaxSize || size >= DefaultBlockMaxSize || len(sel.Txs) == 0 {
		t.Fatalf("template %d bytes of %d", size, total)
	}
}
