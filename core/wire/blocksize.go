// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package wire

import (
	"bytes"
	"encoding/binary"
)

// BlockTxPayloadBytesRaw sums stripped (no-witness) tx sizes in a block payload without
// retaining all txs. This is the size bounded by MAX_BLOCK_BASE_SIZE (Core serializes with
// SERIALIZE_TRANSACTION_NO_WITNESS); for blocks without witness data it equals the raw size.
func BlockTxPayloadBytesRaw(blockRaw []byte) (int, error) {
	var n int
	err := ForEachBlockTx(blockRaw, func(_ uint32, tx *Tx) error {
		if tx == nil {
			return nil
		}
		n += len(tx.SerializeForHash())
		return nil
	})
	return n, err
}

// BlockTxPayloadBytes returns the sum of stripped (no-witness) transaction sizes in a parsed block.
func BlockTxPayloadBytes(pb *ParsedBlock) int {
	if pb == nil {
		return 0
	}
	var n int
	for _, tx := range pb.Txs {
		if tx == nil {
			continue
		}
		n += len(tx.SerializeForHash())
	}
	return n
}

// BlockPrefixLen returns the serialized length of the block header, AuxPoW
// and transaction count that precede the transactions.
func BlockPrefixLen(raw []byte) (int, error) {
	_, total, err := BlockPrefixSizes(raw)
	return total, err
}

// BlockPrefixSizes returns the stripped and full serialized lengths of the
// header, AuxPoW and tx count. They differ only when the AuxPoW parent
// coinbase uses witness serialization: Core counts that transaction
// stripped in the base size and its witness at 1x in weight.
func BlockPrefixSizes(raw []byte) (stripped, total int, err error) {
	r, _, err := openBlockTxReader(raw)
	if err != nil {
		return 0, 0, err
	}
	total = len(raw) - r.Len()
	return total - auxWitnessBytes(raw), total, nil
}

// auxWitnessBytes is how many bytes of the AuxPoW parent coinbase are
// witness serialization (0 for a legacy-serialized coinbase or no AuxPoW).
func auxWitnessBytes(raw []byte) int {
	if len(raw) < 81 || !isAuxPowVersion(int32(binary.LittleEndian.Uint32(raw[:4]))) {
		return 0
	}
	a, err := ReadAuxPow(bytes.NewReader(raw[80:]))
	if err != nil || a == nil || a.Coinbase == nil || !a.Coinbase.HasWitness() {
		return 0
	}
	full, err := a.Coinbase.Serialize()
	if err != nil {
		return 0
	}
	return len(full) - len(a.Coinbase.SerializeForHash())
}

// PrefixWeight is the weight of the header, AuxPoW and tx count.
func PrefixWeight(stripped, total int) int { return 3*stripped + total }

// PrefixSize returns pb's header + AuxPoW + tx count length. For a block
// built in memory without PrefixLen it returns the header and count only.
func (pb *ParsedBlock) PrefixSize() int {
	if pb == nil {
		return 0
	}
	if pb.PrefixLen > 0 {
		return pb.PrefixLen
	}
	return 80 + CompactSizeLen(uint64(len(pb.Txs)))
}

// prefixStripped is PrefixSize without AuxPoW coinbase witness bytes.
func (pb *ParsedBlock) prefixStripped() int {
	n := pb.PrefixSize()
	if pb != nil && pb.PrefixLen > 0 && pb.Aux != nil && pb.Aux.Coinbase != nil && pb.Aux.Coinbase.HasWitness() {
		if full, err := pb.Aux.Coinbase.Serialize(); err == nil {
			n -= len(full) - len(pb.Aux.Coinbase.SerializeForHash())
		}
	}
	return n
}

// PrefixWeight is the weight of pb's header, AuxPoW and tx count.
func (pb *ParsedBlock) PrefixWeight() int {
	return PrefixWeight(pb.prefixStripped(), pb.PrefixSize())
}

// BlockStrippedSizeRaw is Core's GetSerializeSize(block, NO_WITNESS): the
// header, AuxPoW, tx count and every stripped transaction.
func BlockStrippedSizeRaw(raw []byte) (int, error) {
	pre, _, err := BlockPrefixSizes(raw)
	if err != nil {
		return 0, err
	}
	n, err := BlockTxPayloadBytesRaw(raw)
	return pre + n, err
}

// BlockStrippedSize is BlockStrippedSizeRaw for a parsed block.
func BlockStrippedSize(pb *ParsedBlock) int {
	return pb.prefixStripped() + BlockTxPayloadBytes(pb)
}

// CompactSizeLen is the serialized length of a CompactSize value.
func CompactSizeLen(n uint64) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	case n <= 0xffffffff:
		return 5
	default:
		return 9
	}
}
