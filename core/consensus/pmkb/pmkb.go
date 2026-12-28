// SPDX-License-Identifier: MIT

// Package pmkb implements DIP-PMKB (P2PKH Migration Key Binding): P2PKH sweeps that
// open a delayed on-chain commitment with a MuSig2 authorization over the
// legacy keys and a SHRINCS signature over the payment.
package pmkb

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"dogego/consensus/p2mr"
	"dogego/pqcrypto/musig2"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Protocol constants.
const (
	// The record and witness use the same four bytes in distinct script and witness fields.
	WitnessPrefix = "PMKB"
	RecordTag     = "PMKB"
	PQKeySize     = 48
	JointSigSize  = 64
	MaxDepth      = 32
	MaxItemSize   = 8192
	// MinCarrierSize: a carrier must be longer than 64 bytes so it cannot be
	// mistaken for an inner Merkle node.
	MinCarrierSize = 65

	CostJointFixed    int64 = 50
	CostJointPerInput int64 = 24

	TagAuthorization = "DogePQ/PMKB/Authorization"
	TagRecord        = "DogePQ/PMKB/Record"
	TagPayment       = "DogePQ/PMKB2/Authorize"
)

// Delays in blocks (DIP-PMKB "Activation and delay").
const (
	DelayMainnet int64 = 1440
	DelayTestnet int64 = 144
	DelayRegtest int64 = 10
)

// Errors.
var (
	ErrWitness      = errors.New("pmkb-bad-witness")
	ErrProof        = errors.New("pmkb-bad-proof")
	ErrCarrier      = errors.New("pmkb-bad-carrier")
	ErrRecord       = errors.New("pmkb-bad-record")
	ErrAnchor       = errors.New("pmkb-bad-anchor")
	ErrImmature     = errors.New("pmkb-record-immature")
	ErrBirth        = errors.New("pmkb-bad-birth-height")
	ErrKeys         = errors.New("pmkb-bad-keys")
	ErrJointSig     = errors.New("pmkb-bad-joint-signature")
	ErrPaymentSig   = errors.New("pmkb-bad-payment-signature")
	ErrScriptSig    = errors.New("pmkb-bad-scriptsig")
	ErrMixedInputs  = errors.New("pmkb-mixed-inputs")
	ErrMissingSweep = errors.New("pmkb-p2pkh-spend-without-sweep")
	ErrP2PKHOutput  = errors.New("pmkb-p2pkh-output")
	ErrCost         = errors.New("pmkb-bad-cost")
)

// RecordScript returns the commitment output 6a 24 "PMKB" || C.
func RecordScript(c [32]byte) []byte {
	out := make([]byte, 0, 38)
	out = append(out, 0x6a, 0x24)
	out = append(out, RecordTag...)
	return append(out, c[:]...)
}

// ParseRecordScript extracts C from a commitment output.
func ParseRecordScript(spk []byte) ([32]byte, bool) {
	var c [32]byte
	if len(spk) != 38 || spk[0] != 0x6a || spk[1] != 0x24 || string(spk[2:6]) != RecordTag {
		return c, false
	}
	copy(c[:], spk[6:])
	return c, true
}

// Proof locates the commitment: carrier transaction Tx_C at position in the
// block at Height, output Vout, with the Merkle branch bottom up.
type Proof struct {
	Height   uint32
	Position uint32
	Vout     uint32
	Carrier  []byte
	Branch   [][32]byte
}

// Witness is the parsed PMKB item.
type Witness struct {
	PQKey      [PQKeySize]byte
	Proof      Proof
	S          [JointSigSize]byte
	PaymentSig []byte
	// Prefix is "PMKB" || PQKey || proof || S, as bound by the payment digest.
	Prefix []byte
	// Carrier is the decoded stripped carrier transaction.
	CarrierTx *wire.Tx
}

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

// readCompact reads a canonical CompactSize.
func readCompact(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrWitness
	}
	switch b[0] {
	case 0xfd:
		if len(b) < 3 {
			return 0, 0, ErrWitness
		}
		v := uint64(binary.LittleEndian.Uint16(b[1:]))
		if v < 0xfd {
			return 0, 0, ErrWitness
		}
		return v, 3, nil
	case 0xfe:
		if len(b) < 5 {
			return 0, 0, ErrWitness
		}
		v := uint64(binary.LittleEndian.Uint32(b[1:]))
		if v <= 0xffff {
			return 0, 0, ErrWitness
		}
		return v, 5, nil
	case 0xff:
		return 0, 0, ErrWitness // larger than any item
	default:
		return uint64(b[0]), 1, nil
	}
}

// EncodeProof serializes a proof.
func EncodeProof(p Proof) []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint32(out, p.Height)
	out = binary.LittleEndian.AppendUint32(out, p.Position)
	out = binary.LittleEndian.AppendUint32(out, p.Vout)
	out = appendVar(out, p.Carrier)
	out = append(out, byte(len(p.Branch)))
	for _, s := range p.Branch {
		out = append(out, s[:]...)
	}
	return out
}

// BuildPrefix returns "PMKB" || PQKey || proof || S.
func BuildPrefix(pq [PQKeySize]byte, p Proof, s [JointSigSize]byte) []byte {
	out := append([]byte(WitnessPrefix), pq[:]...)
	out = append(out, EncodeProof(p)...)
	return append(out, s[:]...)
}

// ParseWitness decodes and frame-checks a PMKB item: lengths, depth,
// position, carrier encoding and the SHRINCS indicator and length. It does
// not check signatures, the anchor or the record.
func ParseWitness(item []byte) (*Witness, error) {
	if len(item) > MaxItemSize || len(item) < 4+PQKeySize+12 || string(item[:4]) != WitnessPrefix {
		return nil, ErrWitness
	}
	w := &Witness{}
	off := 4
	copy(w.PQKey[:], item[off:off+PQKeySize])
	off += PQKeySize
	w.Proof.Height = binary.LittleEndian.Uint32(item[off:])
	w.Proof.Position = binary.LittleEndian.Uint32(item[off+4:])
	w.Proof.Vout = binary.LittleEndian.Uint32(item[off+8:])
	off += 12
	n, k, err := readCompact(item[off:])
	if err != nil {
		return nil, err
	}
	off += k
	if n < MinCarrierSize || uint64(len(item)-off) < n {
		return nil, fmt.Errorf("%w: carrier length", ErrProof)
	}
	w.Proof.Carrier = item[off : off+int(n)]
	off += int(n)
	if off >= len(item) {
		return nil, fmt.Errorf("%w: missing branch depth", ErrProof)
	}
	depth := int(item[off])
	off++
	if depth > MaxDepth {
		return nil, fmt.Errorf("%w: depth %d", ErrProof, depth)
	}
	if depth < 32 && uint64(w.Proof.Position) >= uint64(1)<<uint(depth) {
		return nil, fmt.Errorf("%w: position outside branch", ErrProof)
	}
	if len(item)-off < 32*depth+JointSigSize+1 {
		return nil, fmt.Errorf("%w: truncated branch", ErrProof)
	}
	w.Proof.Branch = make([][32]byte, depth)
	for i := 0; i < depth; i++ {
		copy(w.Proof.Branch[i][:], item[off:off+32])
		off += 32
	}
	copy(w.S[:], item[off:off+JointSigSize])
	off += JointSigSize
	w.Prefix = item[:off]
	w.PaymentSig = item[off:]
	if len(w.PaymentSig) != shrincs.SignatureSize(w.PaymentSig[0]) {
		return nil, fmt.Errorf("%w: SHRINCS signature length", ErrWitness)
	}
	tx, err := decodeStripped(w.Proof.Carrier)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCarrier, err)
	}
	if w.Proof.Vout >= uint32(len(tx.Vout)) {
		return nil, fmt.Errorf("%w: output index", ErrCarrier)
	}
	if isCoinbase(tx) != (w.Proof.Position == 0) {
		return nil, fmt.Errorf("%w: coinbase position", ErrCarrier)
	}
	w.CarrierTx = tx
	return w, nil
}

func isCoinbase(tx *wire.Tx) bool {
	return len(tx.Vin) == 1 && tx.Vin[0].PrevIdx == 0xffffffff && tx.Vin[0].PrevHash == [32]byte{}
}

// decodeStripped parses a complete stripped transaction and rejects any
// witness encoding or trailing data.
func decodeStripped(b []byte) (*wire.Tx, error) {
	tx, err := wire.DeserializeTx(b)
	if err != nil {
		return nil, err
	}
	if tx.HasWitness() || !bytes.Equal(tx.SerializeForHash(), b) {
		return nil, errors.New("carrier is not a canonical stripped transaction")
	}
	return tx, nil
}

// PaymentQ is the SHRINCS charge for the payment signature.
func PaymentQ(sig []byte) int64 {
	if len(sig) > 0 && shrincs.IsStateful(sig[0]) {
		return p2mr.CostSHRINCSStateful
	}
	return p2mr.CostSHRINCSStateless
}

// SweepCost returns Q (input 0) and the transaction-level joint and legacy
// hashing cost for a sweep with nInputs inputs and the given outputs:
// J(n) + n × ceil(L/512), L = 8 + CS(n) + 41n + O + 25 + 4.
func SweepCost(tx *wire.Tx, paymentSig []byte) (q, rest int64, err error) {
	n := int64(len(tx.Vin))
	o := int64(compactLen(uint64(len(tx.Vout))))
	for _, out := range tx.Vout {
		o += 8 + int64(compactLen(uint64(len(out.PkScript)))) + int64(len(out.PkScript))
	}
	l := 8 + int64(compactLen(uint64(n))) + 41*n + o + 25 + 4
	chunks := (l + 511) / 512
	rest = CostJointFixed + CostJointPerInput*n
	if n > 0 && chunks > (1<<62)/n {
		return 0, 0, ErrCost
	}
	rest += n * chunks
	if rest < 0 {
		return 0, 0, ErrCost
	}
	return PaymentQ(paymentSig), rest, nil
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

// AuthorizationMessage computes M.
func AuthorizationMessage(genesis [32]byte, root [32]byte, a []byte, birth uint32, keys [][]byte) [32]byte {
	_, list := KeyList(keys)
	var buf []byte
	buf = append(buf, genesis[:]...)
	buf = append(buf, root[:]...)
	buf = append(buf, a...)
	buf = binary.LittleEndian.AppendUint32(buf, birth)
	buf = append(buf, list...)
	return p2mr.TaggedHash(TagAuthorization, buf)
}

// Record computes C = T(record, M || S).
func Record(m [32]byte, s [JointSigSize]byte) [32]byte {
	return p2mr.TaggedHash(TagRecord, m[:], s[:])
}

// SignerKeys normalizes the legacy keys for MuSig2: compress, sort, dedupe.
func SignerKeys(keys [][]byte) ([][33]byte, error) {
	var out [][33]byte
	for _, k := range keys {
		c, err := musig2.NormalizeLegacyKey(k)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrKeys, err)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	uniq := out[:0]
	for i, k := range out {
		if i > 0 && k == out[i-1] {
			continue
		}
		uniq = append(uniq, k)
	}
	if len(uniq) == 0 {
		return nil, ErrKeys
	}
	return uniq, nil
}

// VerifyJoint checks S over M with the untweaked BIP327 aggregate of keys.
func VerifyJoint(keys [][]byte, m [32]byte, s [JointSigSize]byte) error {
	signers, err := SignerKeys(keys)
	if err != nil {
		return err
	}
	agg, _, err := musig2.KeyAgg(signers)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKeys, err)
	}
	if !musig2.VerifySchnorr(agg, m[:], s) {
		return ErrJointSig
	}
	return nil
}

// SpentOutput is a previous output of a sweep input.
type SpentOutput struct {
	Value    int64
	PkScript []byte
}

// PaymentDigest computes the SHRINCS payment digest.
func PaymentDigest(genesis [32]byte, tx *wire.Tx, spent []SpentOutput, prefix []byte) [32]byte {
	var m []byte
	m = append(m, genesis[:]...)
	m = binary.LittleEndian.AppendUint32(m, uint32(tx.Version))
	m = binary.LittleEndian.AppendUint32(m, tx.LockTime)
	m = appendCompact(m, uint64(len(tx.Vin)))
	for i, in := range tx.Vin {
		m = append(m, Outpoint(in.PrevHash, in.PrevIdx)...)
		m = binary.LittleEndian.AppendUint64(m, uint64(spent[i].Value))
		m = appendVar(m, spent[i].PkScript)
		m = binary.LittleEndian.AppendUint32(m, in.Sequence)
	}
	m = appendCompact(m, uint64(len(tx.Vout)))
	for _, o := range tx.Vout {
		m = binary.LittleEndian.AppendUint64(m, uint64(o.Value))
		m = appendVar(m, o.PkScript)
	}
	m = appendVar(m, prefix)
	return p2mr.TaggedHash(TagPayment, m)
}

func sha256d(b []byte) [32]byte {
	h := sha256.Sum256(b)
	return sha256.Sum256(h[:])
}

// AnchorRoot folds the carrier txid up the branch.
func AnchorRoot(p Proof) [32]byte {
	cur := sha256d(p.Carrier)
	pos := p.Position
	var buf [64]byte
	for _, s := range p.Branch {
		if pos&1 == 0 {
			copy(buf[:32], cur[:])
			copy(buf[32:], s[:])
		} else {
			copy(buf[:32], s[:])
			copy(buf[32:], cur[:])
		}
		cur = sha256d(buf[:])
		pos >>= 1
	}
	return cur
}

// BranchFor builds the Merkle branch for txids[pos] (bottom up).
func BranchFor(txids [][32]byte, pos int) [][32]byte {
	var branch [][32]byte
	level := append([][32]byte(nil), txids...)
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		branch = append(branch, level[pos^1])
		next := make([][32]byte, len(level)/2)
		var buf [64]byte
		for i := range next {
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			next[i] = sha256d(buf[:])
		}
		level = next
		pos >>= 1
	}
	return branch
}

// Context is what a sweep check needs from the chain.
type Context struct {
	Genesis [32]byte
	// Height of the block containing (or, for the mempool, the next block
	// that would contain) the sweep.
	Height int64
	// ActivationHeight is H_D and Delay the network delay.
	ActivationHeight int64
	Delay            int64
	// MerkleRootAt returns the transaction Merkle root of the block at h on
	// the branch being validated.
	MerkleRootAt func(h int64) ([32]byte, bool)
}

// Sweep is a verified sweep.
type Sweep struct {
	Witness *Witness
	Keys    [][]byte
	M       [32]byte
	C       [32]byte
}

// LegacyKeys extracts <sig> <pk> from every scriptSig. Each must hold
// exactly two pushes and the signature must end in SIGHASH_ALL.
func LegacyKeys(tx *wire.Tx, pushes func(script []byte) ([][]byte, error)) ([][]byte, error) {
	keys := make([][]byte, len(tx.Vin))
	for i, in := range tx.Vin {
		p, err := pushes(in.Script)
		if err != nil || len(p) != 2 || len(p[0]) == 0 || p[0][len(p[0])-1] != 0x01 {
			return nil, fmt.Errorf("%w: input %d", ErrScriptSig, i)
		}
		keys[i] = p[1]
	}
	return keys, nil
}

// VerifySweep checks a sweep's witness, proof, record, delay, birth height,
// joint signature and SHRINCS payment signature. Legacy ECDSA signatures
// are checked by the normal P2PKH script path. birth is the creation height
// of the coin spent by input zero.
func VerifySweep(ctx Context, tx *wire.Tx, spent []SpentOutput, keys [][]byte, birth int64) (*Sweep, error) {
	if len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return nil, ErrWitness
	}
	for i := 1; i < len(tx.Vin); i++ {
		if len(tx.Vin[i].Witness) != 0 {
			return nil, ErrWitness
		}
	}
	w, err := ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return nil, err
	}
	recC, ok := ParseRecordScript(w.CarrierTx.Vout[w.Proof.Vout].PkScript)
	if !ok {
		return nil, fmt.Errorf("%w: output is not a PMKB record", ErrRecord)
	}
	h := int64(w.Proof.Height)
	if h >= ctx.Height {
		return nil, fmt.Errorf("%w: record height %d not below %d", ErrAnchor, h, ctx.Height)
	}
	if ctx.MerkleRootAt == nil {
		return nil, ErrAnchor
	}
	want, ok := ctx.MerkleRootAt(h)
	if !ok || AnchorRoot(w.Proof) != want {
		return nil, fmt.Errorf("%w: Merkle root mismatch at height %d", ErrAnchor, h)
	}
	first := h + ctx.Delay
	if ctx.ActivationHeight > first {
		first = ctx.ActivationHeight
	}
	if ctx.Height < first {
		return nil, fmt.Errorf("%w: record at %d qualifies at %d", ErrImmature, h, first)
	}
	if birth < 0 || birth >= h {
		return nil, fmt.Errorf("%w: birth %d, record %d", ErrBirth, birth, h)
	}
	root, err := MigrationRoot(w.PQKey)
	if err != nil {
		return nil, err
	}
	m := AuthorizationMessage(ctx.Genesis, root, Outpoint(tx.Vin[0].PrevHash, tx.Vin[0].PrevIdx), uint32(birth), keys)
	c := Record(m, w.S)
	if c != recC {
		return nil, fmt.Errorf("%w: commitment mismatch", ErrRecord)
	}
	if err := VerifyJoint(keys, m, w.S); err != nil {
		return nil, err
	}
	d := PaymentDigest(ctx.Genesis, tx, spent, w.Prefix)
	if !shrincs.Verify(w.PQKey[:], w.PaymentSig, d) {
		return nil, ErrPaymentSig
	}
	return &Sweep{Witness: w, Keys: keys, M: m, C: c}, nil
}
