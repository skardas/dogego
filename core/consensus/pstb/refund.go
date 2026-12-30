// SPDX-License-Identifier: MIT

package pstb

import (
	"bytes"
	"encoding/binary"
	"errors"

	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

const (
	refundBodySize = 72
	tagRefundPlan  = "DogePQ/PSTB/v2/RefundPlan"
	tagRefund      = "DogePQ/PSTB/v2/Refund"
)

var ErrRefund = errors.New("pstb-bad-refund")

// RefundDelay is fixed by the network's sweep delay. No wallet override.
func RefundDelay(delay int64) int64 { return 30 * delay }

// BindRefund commits the legacy signers to the independent refund key.
// A nil root preserves every byte of a non-refundable v2 plan.
func BindRefund(m [32]byte, f *[32]byte) [32]byte {
	if f == nil {
		return m
	}
	return p2mr.TaggedHash(tagRefundPlan, m[:], f[:])
}

func FundingBody(c [32]byte, delay int64, f *[32]byte) []byte {
	b := Body(c, delay)
	if f != nil {
		b = append(b, f[:]...)
	}
	return b
}

func FundingScript(c [32]byte, delay int64, f *[32]byte) []byte {
	return p2mr.ScriptPubKey(p2mr.LeafHash(LeafVersion, FundingBody(c, delay, f)))
}

func refundRoot(body []byte) *[32]byte {
	if len(body) != refundBodySize {
		return nil
	}
	f := [32]byte(body[40:])
	return &f
}

// CheckRefundFrame is deliberately disjoint from CheckFrame. A refund
// spends one native commitment and can only pay its committed policy B root.
func CheckRefundFrame(tx *wire.Tx) error {
	if tx == nil || tx.Version != 2 || tx.LockTime != 0 || len(tx.Vin) != 1 || len(tx.Vout) != 1 || tx.Vout[0].Value <= 0 {
		return ErrRefund
	}
	in := tx.Vin[0]
	w := in.Witness
	if len(in.Script) != 0 || len(w) != 4 || len(w[0]) != PQKeySize || len(w[1]) == 0 || len(w[1]) != shrincs.SignatureSize(w[1][0]) ||
		len(w[2]) != refundBodySize || string(w[2][:4]) != RecordTag || len(w[3]) != 1 || w[3][0] != Control {
		return ErrWitness
	}
	n := int64(binary.LittleEndian.Uint32(w[2][4:8]))
	if n == 0 || RefundDelay(n) > 65535 || int64(in.Sequence) != RefundDelay(n) {
		return ErrRefund
	}
	f := refundRoot(w[2])
	if !bytes.Equal(tx.Vout[0].PkScript, p2mr.ScriptPubKey(*f)) {
		return ErrRefund
	}
	return nil
}

// RefundDigest authenticates the actual outpoint, amount, script, fee and
// destination. The original payment and all legacy keys remain private.
func RefundDigest(ctx Context, tx *wire.Tx, coin SpentOutput) ([32]byte, error) {
	var zero [32]byte
	if err := CheckRefundFrame(tx); err != nil {
		return zero, err
	}
	in := tx.Vin[0]
	w := in.Witness
	if ctx.Delay <= 0 || ctx.Delay > 65535/30 || int64(in.Sequence) != RefundDelay(ctx.Delay) ||
		ctx.CommitHeight <= 0 || coin.Height < ctx.CommitHeight || coin.Value < tx.Vout[0].Value {
		return zero, ErrAnchor
	}
	if ctx.Height < coin.Height || ctx.Height-coin.Height < RefundDelay(ctx.Delay) {
		return zero, ErrImmature
	}
	root := p2mr.LeafHash(LeafVersion, w[2])
	if !bytes.Equal(p2mr.ScriptPubKey(root), coin.PkScript) {
		return zero, ErrAnchor
	}
	f, err := MigrationRoot([PQKeySize]byte(w[0]))
	if err != nil || f != *refundRoot(w[2]) {
		return zero, ErrRefund
	}
	y := SignedID(tx)
	return p2mr.TaggedHash(tagRefund, ctx.Genesis[:], y[:], appendCoin(nil, coin)), nil
}

func VerifyRefund(ctx Context, tx *wire.Tx, coin SpentOutput) error {
	d, err := RefundDigest(ctx, tx, coin)
	if err != nil {
		return err
	}
	w := tx.Vin[0].Witness
	if !shrincs.Verify(w[0], w[1], d) {
		return ErrPaymentSig
	}
	return nil
}
