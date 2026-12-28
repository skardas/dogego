// SPDX-License-Identifier: MIT

package p2mr

import (
	"fmt"

	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/p521"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// VerifySignature checks one suite signature over a 32-byte signer digest.
// P-521 hashes the digest with SHA-512; SHRINCS uses the fixed SegWit P2MR
// context; Falcon signs the 32 raw bytes.
func VerifySignature(suite byte, pk, sig []byte, msg [32]byte) bool {
	switch suite {
	case SuiteP521:
		return p521.Verify(pk, msg[:], sig)
	case SuiteSHRINCS:
		return shrincs.Verify(pk, sig, msg)
	case SuiteFalcon:
		return falconpadded.Verify(pk, msg[:], sig)
	}
	return false
}

// InputContext is what spend verification needs beyond the witness.
type InputContext struct {
	Tx      *wire.Tx
	Index   int
	Cache   *SigHashCache
	Genesis [32]byte
	// ActiveReserved reports activated reserved leaf versions (nil = none).
	ActiveReserved func(byte) bool
}

// VerifyInput fully verifies a P2MR input spending an output with the given
// root: framing, root, policy, budget and every required signature.
func VerifyInput(ctx InputContext, root [32]byte) (*Spend, error) {
	in := &ctx.Tx.Vin[ctx.Index]
	if len(in.Script) != 0 {
		return nil, ErrScriptSig
	}
	sp, err := ParseSpend(in.Witness, root, ctx.ActiveReserved)
	if err != nil {
		return nil, err
	}
	if sp.Reserved {
		return sp, nil
	}
	d, err := SpendDigest(ctx.Tx, ctx.Index, ctx.Cache, ctx.Genesis, sp.Annex, sp.LeafHash, sp.Root)
	if err != nil {
		return nil, err
	}
	for _, s := range sp.Signers {
		m := SignDigest(s.Suite, s.ClauseIndex, s.Commitment, d)
		if !VerifySignature(s.Suite, s.PublicKey, s.Signature, m) {
			return nil, fmt.Errorf("%w (clause %d)", ErrSignature, s.ClauseIndex)
		}
	}
	return sp, nil
}

// InputCost parses an input without verifying signatures and returns its
// budget charge. It applies exactly the checks of VerifyInput that precede
// signature verification.
func InputCost(in *wire.TxIn, root [32]byte, activeReserved func(byte) bool) (int64, error) {
	if len(in.Script) != 0 {
		return 0, ErrScriptSig
	}
	sp, err := ParseSpend(in.Witness, root, activeReserved)
	if err != nil {
		return 0, err
	}
	return sp.Cost, nil
}

// IsStandardSpend reports relay standardness of a P2MR witness: an annex or
// a reserved leaf version is nonstandard.
func IsStandardSpend(witness [][]byte, root [32]byte) bool {
	sp, err := ParseSpend(witness, root, nil)
	if err != nil {
		return false
	}
	return sp.Annex == nil && !sp.Reserved
}
