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
	bodySize  = 72
	tagRefund = "DogePQ/PSTB/v3/Refund"
)

var ErrRefund = errors.New("pstb-bad-refund")

// RefundDelay is fixed by the network's sweep delay. No wallet override.
func RefundDelay(delay int64) int64 { return 30 * delay }

// FundingBody is "PSTB" || N || M || R, always 72 bytes. R is the policy B
// root of the migration key. The same key signs the sweep and the refund.
func FundingBody(m [32]byte, delay int64, r [32]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte(RecordTag), uint32(delay))
	return append(append(b, m[:]...), r[:]...)
}

func FundingScript(m [32]byte, delay int64, r [32]byte) []byte {
	return p2mr.ScriptPubKey(p2mr.LeafHash(LeafVersion, FundingBody(m, delay, r)))
}

// keyMatchesBody checks body[40:72] == PolicyB(witness key) for every d6
// spend. Call it only after the witness shape checks.
func keyMatchesBody(w [][]byte) bool {
	r, err := MigrationRoot([PQKeySize]byte(w[0]))
	return err == nil && bytes.Equal(w[2][40:], r[:])
}

// CheckRefundFrame is deliberately disjoint from CheckFrame. A refund
// spends one commitment and can only pay the migration key's own root.
func CheckRefundFrame(tx *wire.Tx) error {
	if tx == nil || tx.Version != 2 || tx.LockTime != 0 || len(tx.Vin) != 1 || len(tx.Vout) != 1 || tx.Vout[0].Value <= 0 {
		return ErrRefund
	}
	in := tx.Vin[0]
	w := in.Witness
	if len(in.Script) != 0 || len(w) != 4 || len(w[0]) != PQKeySize || len(w[1]) == 0 || len(w[1]) != shrincs.SignatureSize(w[1][0]) ||
		len(w[2]) != bodySize || string(w[2][:4]) != RecordTag || len(w[3]) != 1 || w[3][0] != Control {
		return ErrWitness
	}
	n := int64(binary.LittleEndian.Uint32(w[2][4:8]))
	if n == 0 || RefundDelay(n) > 65535 || int64(in.Sequence) != RefundDelay(n) {
		return ErrRefund
	}
	// The refund pays only to the root of the key that signs it.
	if !keyMatchesBody(w) || !bytes.Equal(tx.Vout[0].PkScript, p2mr.ScriptPubKey([32]byte(w[2][40:]))) {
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
