// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package wire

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
	r, _, err := openBlockTxReader(raw)
	if err != nil {
		return 0, err
	}
	return len(raw) - r.Len(), nil
}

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

// BlockStrippedSizeRaw is Core's GetSerializeSize(block, NO_WITNESS): the
// header, AuxPoW, tx count and every stripped transaction.
func BlockStrippedSizeRaw(raw []byte) (int, error) {
	pre, err := BlockPrefixLen(raw)
	if err != nil {
		return 0, err
	}
	n, err := BlockTxPayloadBytesRaw(raw)
	return pre + n, err
}

// BlockStrippedSize is BlockStrippedSizeRaw for a parsed block.
func BlockStrippedSize(pb *ParsedBlock) int {
	return pb.PrefixSize() + BlockTxPayloadBytes(pb)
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
