// SPDX-License-Identifier: MIT

package consensus

import (
	"testing"

	"dogego/wire"
)

// Core's GetBlockWeight and MAX_BLOCK_BASE_SIZE count the whole serialized
// block: header, AuxPoW and tx count as well as the transactions.
func TestBlockSizeAndWeightIncludePrefix(t *testing.T) {
	cb := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevIdx: 0xffffffff, Script: []byte{0x01, 0x01, 0x01}, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	cbRaw, _ := cb.Serialize()
	var h80 [80]byte
	h80[0] = 1
	for _, aux := range [][]byte{nil} {
		raw, err := wire.SerializeBlockFromTxRaws(h80, aux, [][]byte{cbRaw})
		if err != nil {
			t.Fatal(err)
		}
		pre, err := wire.BlockPrefixLen(raw)
		if err != nil || pre != 81 {
			t.Fatalf("prefix %d %v", pre, err)
		}
		sz, err := wire.BlockStrippedSizeRaw(raw)
		if err != nil || sz != len(raw) {
			t.Fatalf("stripped size %d, block %d", sz, len(raw))
		}
		w, err := BlockWeightRaw(raw)
		if err != nil || w != 4*len(raw) {
			t.Fatalf("weight %d, want %d", w, 4*len(raw))
		}
		pb, err := wire.ParseBlock(raw)
		if err != nil {
			t.Fatal(err)
		}
		if wire.BlockStrippedSize(pb) != len(raw) {
			t.Fatalf("parsed stripped size %d", wire.BlockStrippedSize(pb))
		}
		if pw, _ := BlockWeight(pb); pw != w {
			t.Fatalf("parsed weight %d vs raw %d", pw, w)
		}
	}
}
