// SPDX-License-Identifier: MIT

package wire

import "bytes"

// BlockHasWitness reports whether any transaction of a serialized block
// carries witness data.
func BlockHasWitness(raw []byte) (bool, error) {
	has := false
	err := ForEachBlockTx(raw, func(_ uint32, tx *Tx) error {
		if tx.HasWitness() {
			has = true
		}
		return nil
	})
	return has, err
}

// StripBlockWitness returns the legacy (no-witness) serialization of a block,
// as served for MSG_BLOCK to peers that did not ask for witness data. A block
// without witness data is returned unchanged.
func StripBlockWitness(raw []byte) ([]byte, error) {
	r, nTx, err := openBlockTxReader(raw)
	if err != nil {
		return nil, err
	}
	prefixLen := len(raw) - r.Len()
	var out bytes.Buffer
	out.Grow(len(raw))
	stripped := false
	// The prefix holds the header, the AuxPoW and the tx count.
	out.Write(raw[:prefixLen])
	for i := uint64(0); i < nTx; i++ {
		tx, err := ReadTx(r)
		if err != nil {
			return nil, err
		}
		if tx.HasWitness() {
			stripped = true
		}
		out.Write(tx.SerializeForHash())
	}
	if !stripped {
		return raw, nil
	}
	return out.Bytes(), nil
}

// StripTxWitness returns the legacy serialization of a raw transaction.
func StripTxWitness(raw []byte) ([]byte, error) {
	tx, err := DeserializeTx(raw)
	if err != nil {
		return nil, err
	}
	if !tx.HasWitness() {
		return raw, nil
	}
	return tx.SerializeForHash(), nil
}
