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
	for range tx.Vin {
		tx.Vout = append(tx.Vout, wire.TxOut{PkScript: AuthorizationScript(f.m)})
	}
	for i := range tx.Vin {
		tx.Vin[i].Script = signLegacy(t, tx, i, f.spent[i].PkScript, f.keys[i], LegacyHash)
	}
	f.c = Record(f.m, SignedID(tx))
	body := FundingBody(f.c, vecDelay, refund)
	anchor := sha256.Sum256([]byte("test funding transaction"))
	f.spent = append(f.spent, SpentOutput{Height: 100, Value: vecAmount, PkScript: FundingScript(f.c, vecDelay, refund)})
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	// The payment is picked only now, at release.
	pay := sha256.Sum256([]byte("example recipient"))
	tx.Vout = append(tx.Vout, wire.TxOut{Value: 100*vecAmount + 90000000, PkScript: p2mr.ScriptPubKey(pay)})
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: anchor, Sequence: vecDelay, Witness: [][]byte{pq[:], frame, body, {Control}}})
	f.tx = tx
	f.sign(t)
	return f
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
	t0 := cloneTx(f.tx)
	t0.Vin, t0.Vout = t0.Vin[:2], t0.Vout[:2]
	x, y := SignedID(t0), SignedID(f.tx)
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
		{"G", vecGenesis[:]}, {"P", w[0]}, {"S", w[1]}, {"TX", raw}, {"T0", t0.SerializeForHash()},
		{"M", f.m[:]}, {"X", x[:]}, {"C", f.c[:]}, {"ROOT", f.spent[2].PkScript[2:]}, {"Y", y[:]}, {"D", d[:]},
		{"PK0", f.spent[0].PkScript}, {"PK1", f.spent[1].PkScript},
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
	// Each 0x83 signature covers its own input and output i only. It
	// stays valid for the template, the final sweep and any payment.
	for i, k := range f.keys {
		sc := f.tx.Vin[i].Script
		sig, err := ecdsa.ParseDERSignature(sc[1:sc[0]])
		if err != nil {
			t.Fatal(err)
		}
		other := cloneTx(f.tx)
		other.Vout[2].Value--
		for _, candidate := range []*wire.Tx{t0, f.tx, other} {
			h, err := wire.CalcSignatureHashLegacy(f.spent[i].PkScript, LegacyHash, candidate, i)
			if err != nil || !sig.Verify(h[:], k.PubKey()) {
				t.Fatalf("input %d ECDSA mismatch: %v", i, err)
			}
		}
		// Another migration key needs other authorization outputs. The
		// copied legacy signature then fails.
		moved := cloneTx(f.tx)
		moved.Vout[i].PkScript = AuthorizationScript([32]byte{9})
		h, _ := wire.CalcSignatureHashLegacy(f.spent[i].PkScript, LegacyHash, moved, i)
		if sig.Verify(h[:], k.PubKey()) {
			t.Fatalf("input %d signature survives a new authorization output", i)
		}
	}
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil {
		t.Fatal(err)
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
	// The authorization outputs are valid but the payment changed: only
	// the migration key can pick the payment.
	tx.Vout[2].Value--
	reject("changed payment", ErrPaymentSig)
	tx.Vout[2].Value++
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	reject("changed order", nil)
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	for _, seq := range []uint32{0, 1439, 1441, 1440 | 1<<22, 1440 | 1<<31} {
		tx.Vin[2].Sequence = seq
		reject("sequence", nil)
	}
	tx.Vin[2].Sequence = 1440
	tx.Vin[2].Witness[1][10] ^= 1
	reject("modified signature", ErrPaymentSig)
	tx.Vin[2].Witness[1][10] ^= 1
	if err := VerifySweep(ctx, tx, spent); err != nil {
		t.Fatal(err)
	}

	outs := tx.Vout
	tx.Vout = outs[:2]
	reject("no payment", ErrRecord)
	tx.Vout = []wire.TxOut{outs[0], outs[2]}
	reject("too few outputs", ErrRecord)
	tx.Vout = []wire.TxOut{outs[0], outs[2], outs[1]}
	reject("authorization output moved", ErrRecord)
	tx.Vout = append([]wire.TxOut{outs[0], {PkScript: AuthorizationScript([32]byte{9})}}, outs[2])
	reject("mismatched authorization output", ErrRecord)
	tx.Vout = append([]wire.TxOut{outs[0], {Value: 1, PkScript: outs[1].PkScript}}, outs[2])
	reject("valued authorization output", ErrRecord)
	tx.Vout = append(append([]wire.TxOut{}, outs...), wire.TxOut{PkScript: []byte{0x6a, 1, 1}})
	reject("data payment", ErrRecord)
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

// Old hash types cannot approve a v3 sweep, even with a valid signature.
func TestSweepHashType(t *testing.T) {
	for _, ht := range []byte{0x81, 0x82, 0x01, 0x03} {
		f := newV3(t, nil)
		f.tx.Vin[0].Script = signLegacy(t, f.tx, 0, f.spent[0].PkScript, f.keys[0], ht)
		if err := VerifySweep(f.ctx, f.tx, f.spent); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("hash type %x: %v", ht, err)
		}
	}
}

// The owner may sign a new sweep with a higher fee for the same
// commitment. Both are valid alone. Only one can confirm.
func TestSweepNewFeeSameCommitment(t *testing.T) {
	f := newV3(t, nil)
	first := cloneTx(f.tx)
	f.tx.Vout[2].Value -= 5000000
	f.sign(t)
	if err := VerifySweep(f.ctx, first, f.spent); err != nil {
		t.Fatal(err)
	}
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil {
		t.Fatal(err)
	}
	if first.TxHash() == f.tx.TxHash() || first.Vin[2].PrevHash != f.tx.Vin[2].PrevHash {
		t.Fatal("expected two conflicting sweeps")
	}
	// A new recipient also needs no new commitment.
	other := sha256.Sum256([]byte("another recipient"))
	f.tx.Vout[2].PkScript = p2mr.ScriptPubKey(other)
	f.sign(t)
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil {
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
	// Keep the direct pushes, lengths and 0x83 unchanged. Check each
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
	for _, flag := range []byte{0, 2, 3, 1, 0x41, 0x81, 0x82} {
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
		n               int
		stateless, full int64
	}{
		{1, 751, 201}, {2, 752, 202}, {696, 9798, 9248}, {1466, 38866, 38316}, {1467, 40359, 39809},
	} {
		tx := &wire.Tx{Vin: make([]wire.TxIn, tc.n+1)}
		q, r, err := SweepCost(tx, []byte{shrincs.StatelessIndicator})
		if err != nil || q+r != tc.stateless {
			t.Fatalf("%d inputs: stateless %d %v", tc.n, q+r, err)
		}
		q, r, err = SweepCost(tx, []byte{254})
		if err != nil || q+r != tc.full {
			t.Fatalf("%d inputs: stateful %d %v", tc.n, q+r, err)
		}
	}
}
