// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package mempool

import (
	"testing"

	"dogego/wire"
)

func TestOrphanPoolChildrenOf(t *testing.T) {
	o := NewOrphanPool(10)
	parentHash := [32]byte{1}
	child := &wire.Tx{
		Version: 1,
		Vin: []wire.TxIn{{
			PrevHash: parentHash,
			PrevIdx:  0,
			Sequence: 0xffffffff,
		}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	raw, _ := child.Serialize()
	pid := txidDisplayHex(parentHash)
	id, err := o.Add(raw, []string{pid}, "")
	if err != nil {
		t.Fatal(err)
	}
	sizes := o.SerializedSizes(10)
	if sizes[id] != len(raw) {
		t.Fatalf("serialized size %d want %d", sizes[id], len(raw))
	}
	kids := o.ChildrenOf(pid)
	if len(kids) != 1 {
		t.Fatalf("children %d", len(kids))
	}
	o.Remove(txidDisplayHex(child.TxHash()))
	if len(o.ChildrenOf(pid)) != 0 {
		t.Fatal("expected empty after remove")
	}
}

func TestOrphanPoolEvictsWhenFull(t *testing.T) {
	o := NewOrphanPool(2)
	mk := func(tag byte) ([]byte, string) {
		tx := &wire.Tx{
			Version: 1,
			Vin: []wire.TxIn{{
				PrevHash: [32]byte{tag},
				PrevIdx:  0,
				Sequence: 0xffffffff,
			}},
			Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
		}
		raw, _ := tx.Serialize()
		return raw, txidDisplayHex([32]byte{tag})
	}
	r1, p1 := mk(1)
	if _, err := o.Add(r1, []string{p1}, ""); err != nil {
		t.Fatal(err)
	}
	r2, p2 := mk(2)
	if _, err := o.Add(r2, []string{p2}, ""); err != nil {
		t.Fatal(err)
	}
	r3, p3 := mk(3)
	if _, err := o.Add(r3, []string{p3}, ""); err != nil {
		t.Fatal(err)
	}
	if o.Count() != 2 {
		t.Fatalf("count %d", o.Count())
	}
	if len(o.SnapshotIDs(10)) != 2 {
		t.Fatalf("snapshot %d", len(o.SnapshotIDs(10)))
	}
}

func TestOrphanRemoveByPeer(t *testing.T) {
	o := NewOrphanPool(10)
	parentHash := [32]byte{2}
	tx := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: parentHash, PrevIdx: 0, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	raw, _ := tx.Serialize()
	if _, err := o.Add(raw, []string{txidDisplayHex(parentHash)}, "1.2.3.4:8333"); err != nil {
		t.Fatal(err)
	}
	if n := o.RemoveByPeer("1.2.3.4:8333"); n != 1 {
		t.Fatalf("removed %d want 1", n)
	}
	if o.Count() != 0 {
		t.Fatalf("count %d", o.Count())
	}
}

// Core AddOrphanTx / LimitOrphanTxSize: the orphan is stored first, then
// random orphans go until the limit holds; the sender is kept per orphan;
// expired orphans leave in the batched sweep.
func TestOrphanPoolCoreLimitAndExpiry(t *testing.T) {
	o := NewOrphanPool(3)
	clock := int64(1_000_000)
	o.now = func() int64 { return clock }
	var ids []string
	for i := byte(0); i < 10; i++ {
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0x90, i}, Sequence: 0xffffffff}},
			Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		raw, _ := tx.Serialize()
		id, err := o.Add(raw, []string{txidDisplayHex([32]byte{0x90, i})}, "peer-a")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		if o.Count() > 3 {
			t.Fatalf("count %d above the limit", o.Count())
		}
	}
	kept := 0
	for _, id := range ids {
		if o.Contains(id) {
			kept++
			if o.PeerOf(id) != "peer-a" {
				t.Fatalf("PeerOf %q", o.PeerOf(id))
			}
		}
	}
	if kept != 3 {
		t.Fatalf("kept %d", kept)
	}
	// After ORPHAN_TX_EXPIRE_TIME the next insert sweeps the old ones.
	clock += OrphanTxExpireTime + OrphanTxExpireInterval
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0x91}, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, _ := tx.Serialize()
	id, err := o.Add(raw, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if o.Count() != 1 || !o.Contains(id) || o.PeerOf(id) != "" {
		t.Fatalf("after expiry: count %d", o.Count())
	}
}

// Core ignores an orphan with weight >= MAX_STANDARD_TX_WEIGHT, witness
// counted at one weight unit per byte.
func TestOrphanPoolWeightLimitCountsWitness(t *testing.T) {
	o := NewOrphanPool(10)
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0x92}, Sequence: 0xffffffff, Witness: [][]byte{make([]byte, 150_000)}}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, _ := tx.Serialize()
	if _, err := o.Add(raw, nil, ""); err != nil {
		t.Fatalf("witness orphan below the weight limit: %v", err)
	}
	tx.Vin[0].Witness = [][]byte{make([]byte, 400_000)}
	raw, _ = tx.Serialize()
	if _, err := o.Add(raw, nil, ""); err == nil {
		t.Fatal("orphan at the weight limit stored")
	}
}
