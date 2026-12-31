// SPDX-License-Identifier: MIT
package pstb

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Published DIP-PSTB v3 serialization vector, not a live transaction.
// testdata/check_v3.py rebuilds every hash with the Python standard library.
//
//go:embed testdata/dip3.txt
var vector string

var update = flag.Bool("update", false, "rewrite testdata/dip3.txt")

const (
	vecDelay  = 1440
	vecAmount = 100000000
)

var vecGenesis = [32]byte{1}

type v3Fixture struct {
	tx     *wire.Tx
	spent  []SpentOutput
	keys   []*secp256k1.PrivateKey
	signer *p2mr.SHRINCSSigner
	m, c   [32]byte
	ctx    Context
}

func push(b []byte) []byte { return append([]byte{byte(len(b))}, b...) }

// signLegacy signs input i of tx with the given hash type.
func signLegacy(t *testing.T, tx *wire.Tx, i int, script []byte, k *secp256k1.PrivateKey, ht byte) []byte {
	t.Helper()
	h, err := wire.CalcSignatureHashLegacy(script, uint32(ht), tx, i)
	if err != nil {
		t.Fatal(err)
	}
	der := ecdsa.Sign(k, h[:]).Serialize()
	return append(push(append(der, ht)), push(k.PubKey().SerializeCompressed())...)
}

// newV3 builds a two-input sweep paying one P2MR output, as in the DIP.
// Order of work: plan and record, funding, legacy signatures, release.
func newV3(t *testing.T, refund *[32]byte) *v3Fixture {
	t.Helper()
	f := &v3Fixture{ctx: Context{Genesis: vecGenesis, Height: 1540, CommitHeight: 50, ActivationHeight: 50, Delay: vecDelay}}
	seed := sha256.Sum256([]byte("PSTB v3 test key only"))
	_, sk, err := shrincs.GenerateKey(append(seed[:], seed[:16]...))
	if err != nil {
		t.Fatal(err)
	}
	f.signer = &p2mr.SHRINCSSigner{Key: sk}
	pq := [PQKeySize]byte(f.signer.PublicKey())
	r, err := MigrationRoot(pq)
	if err != nil {
		t.Fatal(err)
	}
	tx := &wire.Tx{Version: 2, LockTime: uint32(f.ctx.ActivationHeight - 1)}
	var pubs [][]byte
	for i := 1; i <= 2; i++ {
		k := secp256k1.PrivKeyFromBytes([]byte{byte(i)})
		pub := k.PubKey().SerializeCompressed()
		h := chain.Hash160(pub)
		script := append(append([]byte{0x76, 0xa9, 20}, h...), 0x88, 0xac)
		var prev [32]byte
		for j := range prev {
			prev[j] = byte(i)
		}
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: prev, PrevIdx: uint32(i), Sequence: LegacySequence(tx.LockTime)})
		f.spent = append(f.spent, SpentOutput{Height: int64(i + 2), Value: 50 * vecAmount, PkScript: script})
		f.keys = append(f.keys, k)
		pubs = append(pubs, pub)
	}
	m, err := AuthorizationMessage(vecGenesis, r, vecAmount, vecDelay, tx, f.spent, pubs)
	if err != nil {
		t.Fatal(err)
	}
	f.m = BindRefund(m, refund)
	// The record needs no legacy signature. Fund it first.
	f.c = Record(f.m)
	body := FundingBody(f.c, vecDelay, refund)
	anchor := sha256.Sum256([]byte("test funding transaction"))
	f.spent = append(f.spent, SpentOutput{Height: 100, Value: vecAmount, PkScript: FundingScript(f.c, vecDelay, refund)})
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: anchor, Sequence: vecDelay, Witness: [][]byte{pq[:], frame, body, {Control}}})
	// Each legacy key signs SIGHASH_NONE over all three outpoints.
	for i := range f.keys {
		tx.Vin[i].Script = signLegacy(t, tx, i, f.spent[i].PkScript, f.keys[i], LegacyHash)
	}
	// The payment is picked last. Only the migration key signs it.
	pay := sha256.Sum256([]byte("example recipient"))
	tx.Vout = append(tx.Vout, wire.TxOut{Value: 100*vecAmount + 90000000, PkScript: p2mr.ScriptPubKey(pay)})
	f.tx = tx
	f.sign(t)
	return f
}

// legacyOK checks every legacy ECDSA signature the way OP_CHECKSIG does,
// with the hash type taken from the scriptSig.
func legacyOK(tx *wire.Tx, spent []SpentOutput) bool {
	for i := 0; i < len(tx.Vin)-1; i++ {
		sc := tx.Vin[i].Script
		if len(sc) < 2 || int(sc[0])+2 > len(sc) {
			return false
		}
		sig, err := ecdsa.ParseDERSignature(sc[1:sc[0]])
		if err != nil {
			return false
		}
		pub, err := secp256k1.ParsePubKey(sc[int(sc[0])+2:])
		if err != nil {
			return false
		}
		h, err := wire.CalcSignatureHashLegacy(spent[i].PkScript, uint32(sc[sc[0]]), tx, i)
		if err != nil || !sig.Verify(h[:], pub) {
			return false
		}
	}
	return true
}

func (f *v3Fixture) sign(t *testing.T) {
	t.Helper()
	d, err := ReleaseDigest(f.ctx, f.tx, f.spent)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := f.signer.Sign(d)
	if err != nil {
		t.Fatal(err)
	}
	f.tx.Vin[len(f.tx.Vin)-1].Witness[1] = sig
}

func cloneTx(tx *wire.Tx) *wire.Tx {
	c := *tx
	c.Vin = append([]wire.TxIn(nil), tx.Vin...)
	c.Vout = append([]wire.TxOut(nil), tx.Vout...)
	for i := range c.Vin {
		c.Vin[i].Witness = append([][]byte(nil), tx.Vin[i].Witness...)
	}
	return &c
}

func TestDIPVector(t *testing.T) {
	f := newV3(t, nil)
	y := SignedID(f.tx)
	d, err := ReleaseDigest(f.ctx, f.tx, f.spent)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	w := f.tx.Vin[2].Witness
	fields := []struct {
		name string
		b    []byte
	}{
		{"G", vecGenesis[:]}, {"P", w[0]}, {"S", w[1]}, {"TX", raw},
		{"M", f.m[:]}, {"C", f.c[:]}, {"ROOT", f.spent[2].PkScript[2:]}, {"Y", y[:]}, {"D", d[:]},
		{"PK0", f.spent[0].PkScript}, {"PK1", f.spent[1].PkScript},
	}
	for i := range f.keys {
		h, err := wire.CalcSignatureHashLegacy(f.spent[i].PkScript, LegacyHash, f.tx, i)
		if err != nil {
			t.Fatal(err)
		}
		fields = append(fields, struct {
			name string
			b    []byte
		}{fmt.Sprintf("H%d", i), h[:]})
	}
	var out strings.Builder
	for _, x := range fields {
		fmt.Fprintf(&out, "%s=%x\n", x.name, x.b)
	}
	if *update {
		if err := os.WriteFile("testdata/dip3.txt", []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if out.String() != vector {
		t.Fatalf("vector changed; run with -update and testdata/check_v3.py\n%s", out.String())
	}
	if !legacyOK(f.tx, f.spent) {
		t.Fatal("legacy signatures")
	}
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil {
		t.Fatal(err)
	}
	// A 0x02 signature covers no output: a new payment keeps it valid.
	other := cloneTx(f.tx)
	other.Vout[0].Value--
	if !legacyOK(other, f.spent) {
		t.Fatal("legacy signature should not cover the payment")
	}
	// It covers every outpoint, also the commitment outpoint.
	other = cloneTx(f.tx)
	other.Vin[2].PrevIdx++
	if legacyOK(other, f.spent) {
		t.Fatal("legacy signature survives a new commitment outpoint")
	}
}

func TestSweepRules(t *testing.T) {
	f := newV3(t, nil)
	ctx, tx, spent := f.ctx, f.tx, f.spent
	reject := func(name string, want error) {
		t.Helper()
		err := VerifySweep(ctx, tx, spent)
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("%s: got %v, want %v", name, err, want)
		}
	}
	ctx.Height--
	reject("early", ErrImmature)
	ctx.Height++
	spent[2].Height++
	reject("reorg", ErrImmature)
	spent[2].Height--
	ctx.ActivationHeight = 101
	reject("before activation", ErrAnchor)
	ctx.ActivationHeight = 50
	spent[0].Height = 0
	reject("unknown birth", nil)
	spent[0].Height = 3
	spent[1].Height++
	reject("changed birth", ErrRecord)
	spent[1].Height--
	spent[2].Value++
	reject("changed funding amount", ErrRecord)
	spent[2].Value--
	tx.Vin[2].PrevIdx++
	reject("release for another outpoint", ErrPaymentSig)
	tx.Vin[2].PrevIdx--
	tx.Vout[0].Value--
	reject("changed payment", ErrPaymentSig)
	tx.Vout[0].Value++
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	reject("changed order", ErrRecord)
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	for _, seq := range []uint32{0, 1439, 1441, 1440 | 1<<22, 1440 | 1<<31} {
		tx.Vin[2].Sequence = seq
		reject("sequence", nil)
	}
	tx.Vin[2].Sequence = 1440
	tx.Vin[2].Witness[1][10] ^= 1
	reject("modified signature", ErrPaymentSig)
	tx.Vin[2].Witness[1][10] ^= 1
	// The release signature covers the scriptSig bytes through the txid.
	sc := tx.Vin[0].Script
	tx.Vin[0].Script = signLegacy(t, tx, 0, spent[0].PkScript, f.keys[0], LegacyHash)
	tx.Vin[0].Script[5] ^= 1
	reject("changed scriptSig bytes", nil)
	tx.Vin[0].Script = sc
	if err := VerifySweep(ctx, tx, spent); err != nil {
		t.Fatal(err)
	}

	outs := tx.Vout
	tx.Vout = nil
	reject("zero outputs", ErrRecord)
	tx.Vout = append(append([]wire.TxOut{}, outs...), wire.TxOut{PkScript: []byte{0x6a, 1, 1}})
	reject("data output", ErrRecord)
	tx.Vout = append([]wire.TxOut{{PkScript: append([]byte{0x6a, 32}, f.m[:]...)}}, outs...)
	reject("authorization output", ErrRecord)
	tx.Vout = outs

	tx.LockTime = 0
	reject("locktime zero", nil)
	tx.LockTime = 48
	reject("other locktime", nil)
	tx.LockTime = 49
	if err := VerifySweep(ctx, tx, spent); err != nil {
		t.Fatal(err)
	}
}

// Other hash types cannot approve a v3 sweep, even with a valid signature.
func TestSweepHashType(t *testing.T) {
	for _, ht := range []byte{0x82, 0x83, 0x81, 0x01, 0x03} {
		f := newV3(t, nil)
		f.tx.Vin[0].Script = signLegacy(t, f.tx, 0, f.spent[0].PkScript, f.keys[0], ht)
		if !legacyOK(f.tx, f.spent) {
			t.Fatalf("hash type %x: test signature should be valid ECDSA", ht)
		}
		if err := VerifySweep(f.ctx, f.tx, f.spent); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("hash type %x: %v", ht, err)
		}
	}
}

// The owner may sign a new sweep with a higher fee for the same
// commitment. The legacy signatures stay. Only one sweep can confirm.
func TestSweepNewFeeSameCommitment(t *testing.T) {
	f := newV3(t, nil)
	first := cloneTx(f.tx)
	f.tx.Vout[0].Value -= 5000000
	f.sign(t)
	for _, tx := range []*wire.Tx{first, f.tx} {
		if err := VerifySweep(f.ctx, tx, f.spent); err != nil || !legacyOK(tx, f.spent) {
			t.Fatal(err)
		}
	}
	if first.TxHash() == f.tx.TxHash() || first.Vin[2].PrevHash != f.tx.Vin[2].PrevHash {
		t.Fatal("expected two conflicting sweeps")
	}
	// A new recipient also needs no new commitment or legacy signature.
	other := sha256.Sum256([]byte("another recipient"))
	f.tx.Vout[0].PkScript = p2mr.ScriptPubKey(other)
	f.sign(t)
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil || !legacyOK(f.tx, f.spent) {
		t.Fatal(err)
	}
}

func TestSweepRefundPlan(t *testing.T) {
	root := [32]byte{5}
	f := newV3(t, &root)
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil {
		t.Fatal(err)
	}
	if len(f.tx.Vin[2].Witness[2]) != refundBodySize {
		t.Fatal("refund body expected")
	}
}

func TestLegacyKeyFraming(t *testing.T) {
	// Structurally valid DER for (1,1). The script interpreter verifies ECDSA.
	s := append([]byte{9, 0x30, 6, 2, 1, 1, 2, 1, 1, LegacyHash, 33, 2}, make([]byte, 32)...)
	tx := &wire.Tx{Vin: []wire.TxIn{{Script: s}, {Script: s}}}
	if k, err := LegacyKeys(tx); err != nil || len(k) != 2 || !bytes.Equal(k[1], s[11:]) {
		t.Fatal(k, err)
	}
	// Keep the direct pushes, lengths and 0x02 unchanged. Check each
	// legacy input independently of ordinary BIP66 deployment and ECDSA.
	for i := range tx.Vin {
		for _, offset := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
			b := bytes.Clone(s)
			b[offset] = 0x80
			tx.Vin[i].Script = b
			if _, err := LegacyKeys(tx); !errors.Is(err, ErrScriptSig) {
				t.Fatalf("accepted malformed DER in input %d at %d", i, offset)
			}
		}
		tx.Vin[i].Script = s
	}
	for _, flag := range []byte{0, 3, 1, 0x41, 0x81, 0x82, 0x83} {
		b := bytes.Clone(s)
		b[9] = flag
		tx.Vin[1].Script = b
		if _, err := LegacyKeys(tx); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("accepted flag %x", flag)
		}
	}
	for _, bad := range [][]byte{nil, s[:10], s[:len(s)-1], append(bytes.Clone(s), 0), append([]byte{76}, s...), append(append(bytes.Clone(s[:10]), 76), s[10:]...)} {
		tx.Vin[1].Script = bad
		if _, err := LegacyKeys(tx); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("accepted script %x", bad)
		}
	}
}

func TestSweepCostV3(t *testing.T) {
	for _, tc := range []struct {
		n                   int
		stateless, stateful int64
	}{
		{1, 751, 201}, {2, 752, 202}, {11, 772, 222}, {695, 39670, 39120}, {697, 39782, 39232}, {698, 40536, 39986}, {699, 40593, 40043},
	} {
		tx := &wire.Tx{Vin: make([]wire.TxIn, tc.n+1)}
		q, r, err := SweepCost(tx, []byte{shrincs.StatelessIndicator})
		if err != nil || q+r != tc.stateless {
			t.Fatalf("%d inputs: stateless %d %v", tc.n, q+r, err)
		}
		q, r, err = SweepCost(tx, []byte{254})
		if err != nil || q+r != tc.stateful {
			t.Fatalf("%d inputs: stateful %d %v", tc.n, q+r, err)
		}
	}
}
