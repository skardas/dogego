// SPDX-License-Identifier: MIT

package p2mr

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"dogego/wire"
)

// SpentOutput is the amount and scriptPubKey of the output an input spends.
type SpentOutput struct {
	Value    int64
	PkScript []byte
}

// SigHashCache holds the per-transaction hashes shared by every input's
// spend digest (BIP 341 style).
type SigHashCache struct {
	prevouts, amounts, scripts, sequences, outputs [32]byte
}

// NewSigHashCache precomputes the shared hashes of tx for the given spent
// outputs (one per input, in input order).
func NewSigHashCache(tx *wire.Tx, spent []SpentOutput) (*SigHashCache, error) {
	if tx == nil || len(spent) != len(tx.Vin) {
		return nil, errors.New("p2mr: spent outputs do not match inputs")
	}
	hp, ha, hs, hq, ho := sha256.New(), sha256.New(), sha256.New(), sha256.New(), sha256.New()
	var u8 [8]byte
	var u4 [4]byte
	for i, in := range tx.Vin {
		hp.Write(in.PrevHash[:])
		binary.LittleEndian.PutUint32(u4[:], in.PrevIdx)
		hp.Write(u4[:])
		binary.LittleEndian.PutUint64(u8[:], uint64(spent[i].Value))
		ha.Write(u8[:])
		hs.Write(lengthPrefixed(spent[i].PkScript))
		binary.LittleEndian.PutUint32(u4[:], in.Sequence)
		hq.Write(u4[:])
	}
	for _, o := range tx.Vout {
		binary.LittleEndian.PutUint64(u8[:], uint64(o.Value))
		ho.Write(u8[:])
		ho.Write(lengthPrefixed(o.PkScript))
	}
	c := &SigHashCache{}
	hp.Sum(c.prevouts[:0])
	ha.Sum(c.amounts[:0])
	hs.Sum(c.scripts[:0])
	hq.Sum(c.sequences[:0])
	ho.Sum(c.outputs[:0])
	return c, nil
}

// SpendDigest computes D_spend = T("DogePQ/SegWitSpend/v1", msg) with the
// prototype's layout and the full-transaction hash type (0x00):
//
//	epoch(00) || genesis || hash_type || version || locktime ||
//	sha_prevouts || sha_amounts || sha_scriptpubkeys || sha_sequences ||
//	sha_outputs || spend_type || input_index || [sha_annex] ||
//	leaf_hash || key_version(00) || codesep_pos(ffffffff) || root
//
// genesis is the network genesis hash in Core serialization (wire) order.
func SpendDigest(tx *wire.Tx, nIn int, cache *SigHashCache, genesis [32]byte,
	annex []byte, leafHash, root [32]byte) ([32]byte, error) {
	if tx == nil || cache == nil || nIn < 0 || nIn >= len(tx.Vin) {
		return [32]byte{}, errors.New("p2mr: bad digest input")
	}
	msg := make([]byte, 0, 300)
	msg = append(msg, 0x00)
	msg = append(msg, genesis[:]...)
	msg = append(msg, 0x00) // hash type: full transaction
	msg = binary.LittleEndian.AppendUint32(msg, uint32(tx.Version))
	msg = binary.LittleEndian.AppendUint32(msg, tx.LockTime)
	msg = append(msg, cache.prevouts[:]...)
	msg = append(msg, cache.amounts[:]...)
	msg = append(msg, cache.scripts[:]...)
	msg = append(msg, cache.sequences[:]...)
	msg = append(msg, cache.outputs[:]...)
	spendType := byte(0x02)
	if annex != nil {
		spendType |= 0x01
	}
	msg = append(msg, spendType)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(nIn))
	if annex != nil {
		ah := sha256.Sum256(lengthPrefixed(annex))
		msg = append(msg, ah[:]...)
	}
	msg = append(msg, leafHash[:]...)
	msg = append(msg, 0x00)
	msg = binary.LittleEndian.AppendUint32(msg, 0xffffffff)
	msg = append(msg, root[:]...)
	return TaggedHash("DogePQ/SegWitSpend/v1", msg), nil
}

// SignDigest computes the per-signer message
// M = T("DogePQ/SegWitSign/v1", suite || clause_index || K || D_spend).
// Both policy D signatures authorize the same D_spend.
func SignDigest(suite, clauseIndex byte, commitment, spendDigest [32]byte) [32]byte {
	return TaggedHash("DogePQ/SegWitSign/v1", []byte{suite, clauseIndex}, commitment[:], spendDigest[:])
}
