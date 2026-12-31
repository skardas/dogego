// SPDX-License-Identifier: MIT

// Package pstb verifies PSTB v3, the handover form. The legacy keys sign
// first (ALL|ANYONECANPAY) and hand every coin to the migration key: the
// sweep has one output, and it pays the migration key's own address. The
// commitment holds the hash of those exact signatures.
package pstb

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"dogego/consensus/internal/strictder"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

const (
	PQKeySize   = 48
	LeafVersion = 0xd6
	Control     = LeafVersion | 1
	LegacyHash  = 0x81 // ALL | ANYONECANPAY
	RecordTag   = "PSTB"
	TagRecord   = "DogePQ/PSTB/v3/Record"
	TagPayment  = "DogePQ/PSTB/v3/Release"
)
const (
	DelayMainnet int64 = 1440
	DelayTestnet int64 = 144
	DelayRegtest int64 = 10
)

// Errors.
var (
	ErrWitness  = errors.New("pstb-bad-witness")
	ErrRecord   = errors.New("pstb-bad-record")
	ErrAnchor   = errors.New("pstb-bad-anchor")
	ErrImmature = errors.New("pstb-record-immature")
	ErrBirth    = errors.New("pstb-bad-birth-height")

	ErrPaymentSig   = errors.New("pstb-bad-payment-signature")
	ErrScriptSig    = errors.New("pstb-bad-scriptsig")
	ErrMixedInputs  = errors.New("pstb-mixed-inputs")
	ErrMissingSweep = errors.New("pstb-p2pkh-spend-without-sweep")
	ErrP2PKHOutput  = errors.New("pstb-p2pkh-output")
	ErrCost         = errors.New("pstb-bad-cost")
)

func compactLen(n uint64) int {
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

func appendCompact(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		return append(b, 0xfd, byte(n), byte(n>>8))
	case n <= 0xffffffff:
		return append(b, 0xfe, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	default:
		b = append(b, 0xff)
		return binary.LittleEndian.AppendUint64(b, n)
	}
}

func appendVar(b, x []byte) []byte {
	return append(appendCompact(b, uint64(len(x))), x...)
}

// PaymentQ is the SHRINCS charge for the payment signature.
func PaymentQ(sig []byte) int64 {
	if len(sig) > 0 && shrincs.IsStateful(sig[0]) {
		return p2mr.CostSHRINCSStateful
	}
	return p2mr.CostSHRINCSStateless
}

// SweepCost bounds the legacy work. Each 0x81 preimage holds one input
// with its 25-byte script and the one 43-byte output: 123 bytes, one chunk.
func SweepCost(tx *wire.Tx, paymentSig []byte) (q, rest int64, err error) {
	if len(tx.Vin) < 2 {
		return 0, 0, ErrCost
	}
	n := int64(len(tx.Vin) - 1)
	const l = 4 + 1 + (36 + 1 + 25 + 4) + 1 + 43 + 4 + 4
	return PaymentQ(paymentSig), n * ((l + 511) / 512), nil
}

// KeyList returns the sorted unique legacy key encodings and list(K).
func KeyList(keys [][]byte) (sorted [][]byte, encoded []byte) {
	cp := make([][]byte, 0, len(keys))
	cp = append(cp, keys...)
	sort.Slice(cp, func(i, j int) bool { return bytes.Compare(cp[i], cp[j]) < 0 })
	for _, k := range cp {
		if len(sorted) > 0 && bytes.Equal(sorted[len(sorted)-1], k) {
			continue
		}
		sorted = append(sorted, k)
	}
	encoded = appendCompact(nil, uint64(len(sorted)))
	for _, k := range sorted {
		encoded = appendVar(encoded, k)
	}
	return sorted, encoded
}

// Outpoint is A = txid_wire || index:u32.
func Outpoint(txid [32]byte, index uint32) []byte {
	return binary.LittleEndian.AppendUint32(append([]byte(nil), txid[:]...), index)
}

// MigrationRoot is R, the single-leaf policy B root of PQKey.
func MigrationRoot(pq [PQKeySize]byte) ([32]byte, error) {
	_, root, err := p2mr.PolicyLeaf(p2mr.PolicyB, pq[:])
	return root, err
}

// SignedID includes every scriptSig and excludes the later witness. Compute
// from bytes because a transaction under construction may have a cached ID.
func SignedID(tx *wire.Tx) [32]byte { return sha256d(tx.SerializeForHash()) }

// SpentOutput is a previous output of a sweep input.
type SpentOutput struct {
	Height   int64
	Value    int64
	PkScript []byte
}

func sha256d(b []byte) [32]byte {
	h := sha256.Sum256(b)
	return sha256.Sum256(h[:])
}

// PSTB requires two direct pushes and strict DER even below the ordinary
// BIP66 height. The interpreter still checks the public key and signature.
func legacyKey(sc []byte) []byte {
	if len(sc) == 0 {
		return nil
	}
	size := int(sc[0])
	if size < 9 || size > 73 || len(sc) < size+2 || sc[size] != LegacyHash ||
		!strictder.Valid(sc[1:size+1]) {
		return nil
	}
	keyLen := int(sc[size+1])
	if (keyLen != 33 && keyLen != 65) || len(sc) != size+2+keyLen {
		return nil
	}
	return sc[size+2:]
}

// LegacyKeys extracts the exact public key bytes from a signed template.
func LegacyKeys(tx *wire.Tx) ([][]byte, error) {
	keys := make([][]byte, len(tx.Vin))
	for i, in := range tx.Vin {
		keys[i] = legacyKey(in.Script)
		if keys[i] == nil {
			return nil, fmt.Errorf("%w: input %d", ErrScriptSig, i)
		}
	}
	return keys, nil
}

type Context struct {
	Genesis                                       [32]byte
	Height, CommitHeight, ActivationHeight, Delay int64
}

// IsLeaf recognizes d6 even with an annex. The sweep frame itself forbids annexes.
func IsLeaf(stack [][]byte) bool {
	n := len(stack)
	if n >= 3 && len(stack[n-1]) > 0 && stack[n-1][0] == 0x50 {
		n--
	}
	return n >= 2 && len(stack[n-1]) == 1 && stack[n-1][0] == Control
}

// LegacySequence keeps the signed absolute height lock effective on
// each input, including before the final funding input has been added.
func LegacySequence(lock uint32) uint32 {
	if lock == 0 {
		return wire.SequenceFinal
	}
	return wire.SequenceFinal - 1
}

func CheckFrame(tx *wire.Tx) error {
	if tx == nil || len(tx.Vin) < 2 || tx.Version != 2 || tx.LockTime >= wire.LocktimeThreshold {
		return ErrMissingSweep
	}
	n := len(tx.Vin) - 1
	for _, in := range tx.Vin[:n] {
		if len(in.Witness) != 0 || in.Sequence != LegacySequence(tx.LockTime) {
			return ErrWitness
		}
	}
	a := tx.Vin[n]
	w := a.Witness
	if len(a.Script) != 0 || len(w) != 4 || !IsLeaf(w) || len(w[3]) != 1 || w[3][0] != Control ||
		len(w[0]) != PQKeySize || len(w[1]) == 0 || len(w[1]) != shrincs.SignatureSize(w[1][0]) ||
		len(w[2]) != bodySize || string(w[2][:4]) != RecordTag || a.Sequence == 0 || a.Sequence > 65535 ||
		binary.LittleEndian.Uint32(w[2][4:8]) != a.Sequence {
		return ErrWitness
	}
	if !keyMatchesBody(w) {
		return ErrWitness
	}
	for i, in := range tx.Vin[:n] {
		if legacyKey(in.Script) == nil {
			return fmt.Errorf("%w: input %d", ErrScriptSig, i)
		}
	}
	return nil
}

func appendCoin(b []byte, s SpentOutput) []byte {
	return appendVar(binary.LittleEndian.AppendUint64(b, uint64(s.Value)), s.PkScript)
}

// Template is T0: the sweep without its last input. It holds the legacy
// outpoints, the public keys, the signatures and the one output.
func Template(t *wire.Tx) *wire.Tx {
	base := *t
	base.Vin = t.Vin[:len(t.Vin)-1]
	return &base
}

// Record is C, the only commitment hash: T(Record, G || X), where X is
// the txid of T0. So the commitment holds the exact legacy signatures.
func Record(g, x [32]byte) [32]byte {
	return p2mr.TaggedHash(TagRecord, g[:], x[:])
}

func PaymentDigest(g [32]byte, t *wire.Tx, spent []SpentOutput, root [32]byte) [32]byte {
	y := SignedID(t)
	b := appendCompact(nil, uint64(len(spent)))
	for _, s := range spent {
		b = appendCoin(b, s)
	}
	return p2mr.TaggedHash(TagPayment, g[:], y[:], b, root[:])
}

// ReleaseDigest validates the commitment before a wallet signs or a node
// checks SHRINCS. The caller also checks script types and every legacy script.
func ReleaseDigest(ctx Context, t *wire.Tx, spent []SpentOutput) ([32]byte, error) {
	var zero [32]byte
	if err := CheckFrame(t); err != nil {
		return zero, err
	}
	n := len(t.Vin) - 1
	if len(spent) != n+1 || len(t.Vout) < 1 {
		return zero, ErrRecord
	}
	anchor := spent[n]
	if anchor.Value <= 0 {
		return zero, ErrRecord
	}
	in := t.Vin[n]
	w := in.Witness
	if ctx.Delay <= 0 || ctx.Delay > 65535 || int64(in.Sequence) != ctx.Delay || ctx.CommitHeight <= 0 || anchor.Height < ctx.CommitHeight {
		return zero, ErrAnchor
	}
	// Equivalent to a fixed block-based CSV condition. Independently enforce
	// the age on the candidate branch even in simulations without versionbits.
	// v3 has only the protected form: locktime is exactly H_S - 1.
	if ctx.ActivationHeight < ctx.CommitHeight || ctx.ActivationHeight > wire.LocktimeThreshold ||
		int64(t.LockTime) != ctx.ActivationHeight-1 {
		return zero, ErrAnchor
	}
	if ctx.Height < ctx.ActivationHeight || ctx.Height < anchor.Height || ctx.Height-anchor.Height < ctx.Delay {
		return zero, ErrImmature
	}
	for _, s := range spent[:n] {
		if s.Height <= 0 || s.Height >= anchor.Height {
			return zero, ErrBirth
		}
	}
	r, err := MigrationRoot([48]byte(w[0]))
	if err != nil {
		return zero, err
	}
	// Exactly one output, and it pays the migration key's own root.
	if len(t.Vout) != 1 || t.Vout[0].Value <= 0 || !bytes.Equal(t.Vout[0].PkScript, p2mr.ScriptPubKey(r)) {
		return zero, ErrRecord
	}
	// The body holds the network delay, C and R.
	body := FundingBody(Record(ctx.Genesis, SignedID(Template(t))), ctx.Delay, r)
	root := p2mr.LeafHash(LeafVersion, body)
	if !bytes.Equal(body, w[2]) || !bytes.Equal(p2mr.ScriptPubKey(root), anchor.PkScript) {
		return zero, ErrRecord
	}
	return PaymentDigest(ctx.Genesis, t, spent, root), nil
}

func VerifySweep(ctx Context, t *wire.Tx, spent []SpentOutput) error {
	d, err := ReleaseDigest(ctx, t, spent)
	if err != nil {
		return err
	}
	w := t.Vin[len(t.Vin)-1].Witness
	if !shrincs.Verify(w[0], w[1], d) {
		return ErrPaymentSig
	}
	return nil
}
