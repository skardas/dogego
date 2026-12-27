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
