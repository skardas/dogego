// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package mempool

import (
	"errors"
	"testing"
	"time"

	"dogego/wire"
)

func trimTestTx(t *testing.T, prev [32]byte) (string, [32]byte, []byte) {
	t.Helper()
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: prev, PrevIdx: 0, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return TxIDDisplayHex(tx.TxHash()), tx.TxHash(), raw
}

// Core TrimToSize removes the lowest descendant score with its descendants:
// a low-fee parent whose child pays well stays, a lone low-fee tx goes.
func TestTrimToSizeDescendantScore(t *testing.T) {
	p := New(3)
	parentID, parentHash, parent := trimTestTx(t, [32]byte{0x01})
	childID, _, child := trimTestTx(t, parentHash)
	loneID, _, lone := trimTestTx(t, [32]byte{0x02})
	for _, r := range [][]byte{parent, child, lone} {
		if err := p.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	newID, _, fresh := trimTestTx(t, [32]byte{0x03})
	fees := map[string]int64{parentID: 0, childID: 10_000, loneID: 1_000, newID: 5_000}
	sizes := map[string]int{parentID: 100, childID: 100, loneID: 100, newID: 100}
	if err := p.AddWithEviction(fresh, fees, sizes); err != nil {
		t.Fatal(err)
	}
	// Parent score = max(0, 10000/200) = 50 per byte > lone 10 per byte.
	if p.ContainsTxID(loneID) || !p.ContainsTxID(parentID) || !p.ContainsTxID(childID) || !p.ContainsTxID(newID) {
		t.Fatal("lowest descendant score not removed")
	}
	// Rolling minimum = removed feerate (1000 per 100 bytes = 10000/kB) + incremental.
	if got := p.MinRelayFeePerKB(); got != 10_000+defaultIncrementalRelayFeePerKB {
		t.Fatalf("rolling %d", got)
	}
	// Now the parent package is the lowest: evicting it takes the child too.
	x, _, xraw := trimTestTx(t, [32]byte{0x04})
	fees[x] = 1_000_000
	sizes[x] = 100
	fees[childID] = 100
	if err := p.AddWithEviction(xraw, fees, sizes); err != nil {
		t.Fatal(err)
	}
	if p.ContainsTxID(parentID) || p.ContainsTxID(childID) {
		t.Fatal("the package must leave with its descendants")
	}
}

// Core GetMinFee: no decay until a block arrives after the bump; then the
// rate decays and is at least the incremental relay fee while non-zero.
func TestRollingMinFeeCoreDecay(t *testing.T) {
	p := New(10)
	p.trackPackageRemoved(500, 1000) // 500/kB + incremental
	want := uint64(500 + defaultIncrementalRelayFeePerKB)
	p.mu.Lock()
	p.lastRollingFeeUpdate = time.Now().Unix() - 3600
	p.mu.Unlock()
	if got := p.MinRelayFeePerKB(); got != want {
		t.Fatalf("before a block: %d want %d", got, want)
	}
	p.NoteBlockFound()
	if got := p.MinRelayFeePerKB(); got != want {
		t.Fatalf("right after the block: %d want %d", got, want)
	}
	// Twelve hours later at a quarter-full pool (half-life 3 hours): under
	// half the incremental fee, so 0.
	p.mu.Lock()
	p.lastRollingFeeUpdate = time.Now().Unix() - 12*3600
	p.mu.Unlock()
	if got := p.MinRelayFeePerKB(); got != 0 {
		t.Fatalf("after decay: %d", got)
	}
}

// The usage estimate is at least the serialized size and counts overhead.
func TestDynamicMemoryUsageEstimate(t *testing.T) {
	p := New(0)
	_, _, raw := trimTestTx(t, [32]byte{0x05})
	if err := p.Add(raw); err != nil {
		t.Fatal(err)
	}
	u := p.DynamicMemoryUsage()
	if u < len(raw)+usageMapTxEntry {
		t.Fatalf("usage %d", u)
	}
	p.Clear()
	if p.DynamicMemoryUsage() != 0 {
		t.Fatal("usage after Clear")
	}
}

// A candidate the trim removes itself is "mempool full".
func TestAddWithEvictionCandidateTrimmed(t *testing.T) {
	p := New(1)
	aID, _, a := trimTestTx(t, [32]byte{0x06})
	if err := p.Add(a); err != nil {
		t.Fatal(err)
	}
	bID, _, b := trimTestTx(t, [32]byte{0x07})
	err := p.AddWithEviction(b, map[string]int64{aID: 10_000, bID: 10}, map[string]int{aID: 100, bID: 100})
	if !errors.Is(err, ErrMempoolFull) || !p.ContainsTxID(aID) || p.ContainsTxID(bID) {
		t.Fatalf("got %v", err)
	}
}

// Core DisconnectTip re-adds with fOverrideMempoolLimit: nothing is trimmed
// per tx; LimitMempoolSize then trims once, lowest descendant score first.
func TestWithLimitOverrideThenLimitMempoolSize(t *testing.T) {
	p := New(2)
	fees := map[string]int64{}
	sizes := map[string]int{}
	var ids []string
	p.WithLimitOverride(func() {
		for i := byte(1); i <= 4; i++ {
			id, _, raw := trimTestTx(t, [32]byte{0x20, i})
			fees[id] = int64(i) * 1_000
			sizes[id] = 100
			ids = append(ids, id)
			if err := p.AddWithEviction(raw, fees, sizes); err != nil {
				t.Fatalf("add %d under override: %v", i, err)
			}
		}
	})
	if p.Count() != 4 || !p.OverLimit() {
		t.Fatalf("override must keep every tx: count %d over %v", p.Count(), p.OverLimit())
	}
	gone := p.LimitMempoolSize(fees, sizes)
	if len(gone) != 2 || p.Count() != 2 || p.OverLimit() {
		t.Fatalf("trim once: removed %v count %d", gone, p.Count())
	}
	if p.ContainsTxID(ids[0]) || p.ContainsTxID(ids[1]) || !p.ContainsTxID(ids[2]) || !p.ContainsTxID(ids[3]) {
		t.Fatal("the two lowest feerates must go")
	}
	// Outside the override the limit applies again at once.
	id, _, raw := trimTestTx(t, [32]byte{0x21})
	fees[id], sizes[id] = 500, 100
	if err := p.AddWithEviction(raw, fees, sizes); !errors.Is(err, ErrMempoolFull) {
		t.Fatalf("after the override: %v", err)
	}
}
