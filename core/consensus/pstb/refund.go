// SPDX-License-Identifier: MIT

package pstb

import (
	"bytes"
	"errors"

	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

const (
	bodySize  = 32 + PQKeySize // C || P
	tagRefund = "DogePQ/PSTB/v3/Refund"
)

var ErrRefund = errors.New("pstb-bad-refund")

// RefundDelay is fixed by the network's sweep delay. No wallet override.
func RefundDelay(delay int64) int64 { return 30 * delay }

// FundingBody is C || P, always 80 bytes. P is the migration key. The same
// key signs the sweep and the refund, and R = PolicyB(P) is derived.
func FundingBody(c [32]byte, pq [PQKeySize]byte) []byte {
	return append(append(make([]byte, 0, bodySize), c[:]...), pq[:]...)
}

func FundingScript(c [32]byte, pq [PQKeySize]byte) []byte {
	return p2mr.ScriptPubKey(p2mr.LeafHash(LeafVersion, FundingBody(c, pq)))
}

// BodyRecord is C, the first 32 bytes of a frame-checked body.
func BodyRecord(body []byte) [32]byte { return [32]byte(body[:32]) }

// BodyKey is P, the last 48 bytes of a frame-checked body.
func BodyKey(body []byte) [PQKeySize]byte { return [PQKeySize]byte(body[32:]) }

// frameOK checks the d6 witness [sig, body, d7]. There is no annex and no
// separate key item: the key is in the body.
func frameOK(w [][]byte) bool {
	return len(w) == 3 && len(w[0]) > 0 && len(w[0]) == shrincs.SignatureSize(w[0][0]) &&
		len(w[1]) == bodySize && len(w[2]) == 1 && w[2][0] == Control
}

// CheckRefundFrame is deliberately disjoint from CheckFrame. A refund
// spends one commitment and can only pay the migration key's own root.
// The locktime is free: the refund signature covers it.
func CheckRefundFrame(tx *wire.Tx) error {
	if tx == nil || tx.Version != 2 || len(tx.Vin) != 1 || len(tx.Vout) != 1 || tx.Vout[0].Value <= 0 {
		return ErrRefund
	}
	in := tx.Vin[0]
	if len(in.Script) != 0 || !frameOK(in.Witness) {
		return ErrWitness
	}
	if in.Sequence == 0 || in.Sequence > 65535 {
		return ErrRefund
	}
	// The refund pays only to the root of the key in the body.
	r, err := MigrationRoot(BodyKey(in.Witness[1]))
	if err != nil || !bytes.Equal(tx.Vout[0].PkScript, p2mr.ScriptPubKey(r)) {
		return ErrRefund
	}
	return nil
}

// RefundDigest authenticates the actual outpoint, amount, script, fee and
// destination. The original payment and all legacy keys remain private.
// The ordinary value rule (outputs <= inputs) bounds the output.
func RefundDigest(ctx Context, tx *wire.Tx, coin SpentOutput) ([32]byte, error) {
	var zero [32]byte
	if err := CheckRefundFrame(tx); err != nil {
		return zero, err
	}
	in := tx.Vin[0]
	w := in.Witness
	if ctx.Delay <= 0 || ctx.Delay > 65535/30 || int64(in.Sequence) != RefundDelay(ctx.Delay) {
		return zero, ErrRefund
	}
	if ctx.CommitHeight <= 0 || coin.Height < ctx.CommitHeight {
		return zero, ErrAnchor
	}
	if ctx.Height < coin.Height || ctx.Height-coin.Height < RefundDelay(ctx.Delay) {
		return zero, ErrImmature
	}
	root := p2mr.LeafHash(LeafVersion, w[1])
	if !bytes.Equal(p2mr.ScriptPubKey(root), coin.PkScript) {
		return zero, ErrAnchor
	}
	y := SignedID(tx)
	return p2mr.TaggedHash(tagRefund, ctx.Genesis[:], y[:], appendCoin(nil, coin)), nil
}

func VerifyRefund(ctx Context, tx *wire.Tx, coin SpentOutput) error {
	d, err := RefundDigest(ctx, tx, coin)
	if err != nil {
		return err
	}
	pq := BodyKey(tx.Vin[0].Witness[1])
	if !shrincs.Verify(pq[:], tx.Vin[0].Witness[0], d) {
		return ErrPaymentSig
	}
	return nil
}
