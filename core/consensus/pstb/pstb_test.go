// SPDX-License-Identifier: MIT
package pstb

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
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

// Published DIP-PSTB serialization vector, not a live transaction.
// testdata/check.py rebuilds every hash with the Python standard library.
//
//go:embed testdata/dip.txt
var vector string

var update = flag.Bool("update", false, "rewrite testdata/dip.txt")

const (
	vecDelay  = 1440
	vecAmount = 100000000
)

var vecGenesis = [32]byte{1}

type fixture struct {
	tx     *wire.Tx
	spent  []SpentOutput
	keys   []*secp256k1.PrivateKey
	signer *p2mr.SHRINCSSigner
	pq     [PQKeySize]byte // P, the key in the body
	c, r   [32]byte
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

// newFixture builds a two-input sweep, as in the DIP. Order of work: the
// legacy keys sign T0 (which pays the migration address), then the record,
// the funding and the release.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{ctx: Context{Genesis: vecGenesis, Height: 1540, CommitHeight: 50, ActivationHeight: 50, Delay: vecDelay}}
	seed := sha256.Sum256([]byte("PSTB test key only"))
	_, sk, err := shrincs.GenerateKey(append(seed[:], seed[:16]...))
	if err != nil {
		t.Fatal(err)
	}
	f.signer = &p2mr.SHRINCSSigner{Key: sk}
	f.pq = [PQKeySize]byte(f.signer.PublicKey())
	if f.r, err = MigrationRoot(f.pq); err != nil {
		t.Fatal(err)
	}
	tx := &wire.Tx{Version: 2, LockTime: uint32(f.ctx.ActivationHeight - 1)}
	for i := 1; i <= 2; i++ {
		k := secp256k1.PrivKeyFromBytes([]byte{byte(i)})
		h := chain.Hash160(k.PubKey().SerializeCompressed())
		script := append(append([]byte{0x76, 0xa9, 20}, h...), 0x88, 0xac)
		var prev [32]byte
		for j := range prev {
			prev[j] = byte(i)
		}
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: prev, PrevIdx: uint32(i), Sequence: LegacySequence})
		f.spent = append(f.spent, SpentOutput{Height: int64(i + 2), Value: 50 * vecAmount, PkScript: script})
		f.keys = append(f.keys, k)
	}
	// The one output hands every coin to the migration key's own address.
	tx.Vout = []wire.TxOut{{Value: 100*vecAmount + 90000000, PkScript: p2mr.ScriptPubKey(f.r)}}
	// Proof of possession: each legacy key signs T0 with ALL|ANYONECANPAY.
	for i := range f.keys {
		tx.Vin[i].Script = signLegacy(t, tx, i, f.spent[i].PkScript, f.keys[i], LegacyHash)
	}
	f.tx = tx
	f.spent = append(f.spent, SpentOutput{Height: 100, Value: vecAmount})
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	anchor := sha256.Sum256([]byte("test funding transaction"))
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: anchor, Sequence: vecDelay, Witness: [][]byte{frame, nil, {Control}}})
	f.commit()
	f.sign(t)
	return f
}

// commit makes the record for the current T0 and funds exactly it. A test
// uses it to model somebody who makes a new commitment for a changed T0.
func (f *fixture) commit() {
	n := len(f.tx.Vin) - 1
	f.c = Record(f.ctx.Genesis, SignedID(Template(f.tx)))
	f.tx.Vin[n].Witness[1] = FundingBody(f.c, f.pq)
	f.spent[n].PkScript = FundingScript(f.c, f.pq)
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

func (f *fixture) sign(t *testing.T) {
	t.Helper()
	d, err := ReleaseDigest(f.ctx, f.tx, f.spent)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := f.signer.Sign(d)
	if err != nil {
		t.Fatal(err)
	}
	f.tx.Vin[len(f.tx.Vin)-1].Witness[0] = sig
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
	f := newFixture(t)
	base := Template(f.tx)
	x, y := SignedID(base), SignedID(f.tx)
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
		{"G", vecGenesis[:]}, {"P", f.pq[:]}, {"S", w[0]}, {"BODY", w[1]}, {"TX", raw}, {"T0", base.SerializeForHash()},
		{"X", x[:]}, {"C", f.c[:]}, {"R", f.r[:]}, {"ROOT", f.spent[2].PkScript[2:]}, {"Y", y[:]}, {"D", d[:]},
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
		if err := os.WriteFile("testdata/dip.txt", []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if out.String() != vector {
		t.Fatalf("vector changed; run with -update and testdata/check.py\n%s", out.String())
	}
	if !legacyOK(f.tx, f.spent) || !legacyOK2(base, f.spent[:2]) {
		t.Fatal("legacy signatures")
	}
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil {
		t.Fatal(err)
	}
	// A 0x81 signature covers the output: another value or script breaks it.
	other := cloneTx(f.tx)
	other.Vout[0].Value--
	if legacyOK(other, f.spent) {
		t.Fatal("legacy signature should cover the output value")
	}
	other = cloneTx(f.tx)
	other.Vout[0].PkScript = p2mr.ScriptPubKey([32]byte{9})
	if legacyOK(other, f.spent) {
		t.Fatal("legacy signature should cover the output script")
	}
	// It does not cover the other inputs, so it is valid in T0 and in the
	// sweep, next to any commitment outpoint.
	other = cloneTx(f.tx)
	other.Vin[2].PrevIdx++
	if !legacyOK(other, f.spent) {
		t.Fatal("ANYONECANPAY signature should not cover the commitment outpoint")
	}
}

// legacyOK2 checks every input of a template (no commitment input).
func legacyOK2(tx *wire.Tx, spent []SpentOutput) bool {
	x := *tx
	x.Vin = append(append([]wire.TxIn(nil), tx.Vin...), wire.TxIn{})
	return legacyOK(&x, spent)
}

func TestSweepRules(t *testing.T) {
	f := newFixture(t)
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
	reject("unknown birth", ErrBirth)
	spent[0].Height = 100
	reject("coin as young as the commitment", ErrBirth)
	spent[0].Height = 3
	// The funding value is free, but the release signature covers it.
	spent[2].Value++
	reject("changed funding amount", ErrPaymentSig)
	spent[2].Value = 0
	reject("zero funding", ErrRecord)
	spent[2].Value = vecAmount
	tx.Vin[2].PrevIdx++
	reject("release for another outpoint", ErrPaymentSig)
	tx.Vin[2].PrevIdx--
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	reject("changed order", ErrRecord)
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	tx.Vin[0].PrevIdx++
	reject("changed legacy outpoint", ErrRecord)
	tx.Vin[0].PrevIdx--
	for _, seq := range []uint32{0, 1439, 1441, 1440 | 1<<22, 1440 | 1<<31} {
		tx.Vin[2].Sequence = seq
		reject("sequence", nil)
	}
	tx.Vin[2].Sequence = 1440
	tx.Vin[2].Witness[0][10] ^= 1
	reject("modified signature", ErrPaymentSig)
	tx.Vin[2].Witness[0][10] ^= 1
	// The record holds the exact scriptSig bytes.
	sc := tx.Vin[0].Script
	tx.Vin[0].Script = bytes.Clone(sc)
	tx.Vin[0].Script[len(sc)-1] ^= 1 // another public key byte
	reject("changed scriptSig bytes", nil)
	tx.Vin[0].Script = sc
	if err := VerifySweep(ctx, tx, spent); err != nil {
		t.Fatal(err)
	}

	// Exactly one output, paying the migration key's own root.
	out := tx.Vout[0]
	for name, outs := range map[string][]wire.TxOut{
		"zero outputs":    nil,
		"two outputs":     {out, {Value: 1, PkScript: out.PkScript}},
		"data output":     {out, {PkScript: []byte{0x6a, 1, 1}}},
		"only data":       {{PkScript: append([]byte{0x6a, 32}, f.c[:]...)}},
		"other root":      {{Value: out.Value, PkScript: p2mr.ScriptPubKey([32]byte{9})}},
		"P2PKH output":    {{Value: out.Value, PkScript: spent[0].PkScript}},
		"zero value":      {{Value: 0, PkScript: out.PkScript}},
		"negative value":  {{Value: -1, PkScript: out.PkScript}},
		"other value":     {{Value: out.Value - 1, PkScript: out.PkScript}},
		"script too long": {{Value: out.Value, PkScript: append(bytes.Clone(out.PkScript), 0x51)}},
	} {
		tx.Vout = outs
		reject(name, ErrRecord)
	}
	tx.Vout = []wire.TxOut{out}

	tx.LockTime = 0
	reject("locktime zero", nil)
	tx.LockTime = 48
	reject("other locktime", nil)
	tx.LockTime = 49
	if err := VerifySweep(ctx, tx, spent); err != nil {
		t.Fatal(err)
	}
}

// Other hash types cannot approve a sweep, even with a valid signature
// and a record made for exactly that signature.
func TestSweepHashType(t *testing.T) {
	for _, ht := range []byte{0x02, 0x82, 0x83, 0x01, 0x03} {
		f := newFixture(t)
		f.tx.Vin[0].Script = signLegacy(t, f.tx, 0, f.spent[0].PkScript, f.keys[0], ht)
		if !legacyOK(f.tx, f.spent) {
			t.Fatalf("hash type %x: test signature should be valid ECDSA", ht)
		}
		f.commit()
		if err := VerifySweep(f.ctx, f.tx, f.spent); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("hash type %x: %v", ht, err)
		}
	}
}

// Nobody can change the fee or the recipient after the legacy keys
// signed: not the migration key, and not with a new commitment.
func TestSweepOutputIsFixed(t *testing.T) {
	f := newFixture(t)
	f.tx.Vout[0].Value -= 5000000
	if err := VerifySweep(f.ctx, f.tx, f.spent); !errors.Is(err, ErrRecord) {
		t.Fatalf("new fee, old commitment: %v", err)
	}
	// A new commitment for the changed T0 passes the sweep rules, but the
	// legacy signatures no longer verify.
	f.commit()
	f.sign(t)
	if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil || legacyOK(f.tx, f.spent) {
		t.Fatalf("new fee, new commitment: %v, ECDSA valid %t", err, legacyOK(f.tx, f.spent))
	}
}

// The body is C || P (80 bytes) and the witness is [sig, body, d7]. R is
// derived from P, and the output pays that root.
func TestSweepBody(t *testing.T) {
	f := newFixture(t)
	w := f.tx.Vin[2].Witness
	if len(w) != 3 || len(w[1]) != 80 || !bytes.Equal(w[1][:32], f.c[:]) || !bytes.Equal(w[1][32:], f.pq[:]) {
		t.Fatal("80-byte body C || P expected")
	}
	// Old forms: a 72-byte body ("PSTB" || N || C || R) and the old
	// 4-item witness [P, sig, body, d7].
	old72 := append(append(binary.LittleEndian.AppendUint32([]byte("PSTB"), vecDelay), f.c[:]...), f.r[:]...)
	forms := map[string][][]byte{
		"72-byte body":       {w[0], old72, {Control}},
		"4-item witness":     {f.pq[:], w[0], w[1], {Control}},
		"annex":              {w[0], w[1], {Control}, {0x50}},
		"short body":         {w[0], w[1][:79], {Control}},
		"long body":          {w[0], append(bytes.Clone(w[1]), 0), {Control}},
		"other control byte": {w[0], w[1], {LeafVersion}},
	}
	for name, wit := range forms {
		for _, funded := range []bool{false, true} {
			tx, spent := cloneTx(f.tx), append([]SpentOutput(nil), f.spent...)
			tx.Vin[2].Witness = wit
			if funded {
				for _, item := range wit {
					if len(item) == 72 || len(item) == 79 || len(item) == 81 || (len(item) == 80 && name != "4-item witness") {
						spent[2].PkScript = p2mr.ScriptPubKey(p2mr.LeafHash(LeafVersion, item))
					}
				}
			}
			if err := VerifySweep(f.ctx, tx, spent); !errors.Is(err, ErrWitness) {
				t.Fatalf("%s (funded=%t): %v", name, funded, err)
			}
		}
	}
	// Another key P' in the body, with its own commitment for the same T0:
	// the output still pays the first key, so the sweep rules refuse it.
	_, sk, err := shrincs.GenerateKey(bytes.Repeat([]byte{3}, 48))
	if err != nil {
		t.Fatal(err)
	}
	thief := &p2mr.SHRINCSSigner{Key: sk}
	g := newFixture(t)
	g.pq = [PQKeySize]byte(thief.PublicKey())
	g.commit()
	if err := VerifySweep(g.ctx, g.tx, g.spent); !errors.Is(err, ErrRecord) {
		t.Fatalf("other key, output to the first key: %v", err)
	}
	// A T0 that pays PolicyB(P') with body C' || P', but signed by P: the
	// rules pass and the signature fails, because P' must sign.
	h := newFixture(t)
	r2, _ := MigrationRoot([PQKeySize]byte(thief.PublicKey()))
	h.tx.Vout[0].PkScript = p2mr.ScriptPubKey(r2)
	for i := range h.keys {
		h.tx.Vin[i].Script = signLegacy(t, h.tx, i, h.spent[i].PkScript, h.keys[i], LegacyHash)
	}
	h.pq = [PQKeySize]byte(thief.PublicKey())
	h.commit()
	h.sign(t) // the fixture signer is P, not P'
	if err := VerifySweep(h.ctx, h.tx, h.spent); !errors.Is(err, ErrPaymentSig) {
		t.Fatalf("body key differs from the signing key: %v", err)
	}
}

// The body holds no N. The sequence must be exactly the network delay.
func TestSweepNetworkDelay(t *testing.T) {
	for _, n := range []int64{1, vecDelay - 1, vecDelay + 1, 65535} {
		f := newFixture(t)
		f.tx.Vin[2].Sequence = uint32(n)
		if err := VerifySweep(f.ctx, f.tx, f.spent); !errors.Is(err, ErrAnchor) {
			t.Fatalf("sequence %d accepted: %v", n, err)
		}
	}
}

// The funding value is free. A smaller or larger commitment gives a valid
// sweep for the same T0, and the difference is the fee.
func TestSweepAnyFundingValue(t *testing.T) {
	for _, value := range []int64{90000001, vecAmount / 2 * 3, 7 * vecAmount} {
		f := newFixture(t)
		f.spent[2].Value = value
		if err := VerifySweep(f.ctx, f.tx, f.spent); !errors.Is(err, ErrPaymentSig) {
			t.Fatalf("old release signature for value %d: %v", value, err)
		}
		f.sign(t)
		if err := VerifySweep(f.ctx, f.tx, f.spent); err != nil || !legacyOK(f.tx, f.spent) {
			t.Fatalf("value %d: %v", value, err)
		}
	}
}

func TestLegacyKeyFraming(t *testing.T) {
	// Structurally valid DER for (1,1). The script interpreter verifies ECDSA.
	s := append([]byte{9, 0x30, 6, 2, 1, 1, 2, 1, 1, LegacyHash, 33, 2}, make([]byte, 32)...)
	tx := &wire.Tx{Vin: []wire.TxIn{{Script: s}, {Script: s}}}
	framed := func() bool { return legacyScriptOK(tx.Vin[0].Script) && legacyScriptOK(tx.Vin[1].Script) }
	if !framed() {
		t.Fatal("valid framing refused")
	}
	// Keep the direct pushes, lengths and 0x81 unchanged. Check each
	// legacy input independently of ordinary BIP66 deployment and ECDSA.
	for i := range tx.Vin {
		for _, offset := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
			b := bytes.Clone(s)
			b[offset] = 0x80
			tx.Vin[i].Script = b
			if framed() {
				t.Fatalf("accepted malformed DER in input %d at %d", i, offset)
			}
		}
		tx.Vin[i].Script = s
	}
	for _, flag := range []byte{0, 3, 1, 2, 0x41, 0x80, 0x82, 0x83} {
		b := bytes.Clone(s)
		b[9] = flag
		tx.Vin[1].Script = b
		if framed() {
			t.Fatalf("accepted flag %x", flag)
		}
	}
	for _, bad := range [][]byte{nil, s[:10], s[:len(s)-1], append(bytes.Clone(s), 0), append([]byte{76}, s...), append(append(bytes.Clone(s[:10]), 76), s[10:]...)} {
		tx.Vin[1].Script = bad
		if framed() {
			t.Fatalf("accepted script %x", bad)
		}
	}
}

func TestSweepCost(t *testing.T) {
	for _, n := range []int{1, 2, 11, 1467, 6000, 39250} {
		tx := &wire.Tx{Vin: make([]wire.TxIn, n+1)}
		q, r, err := SweepCost(tx, []byte{shrincs.StatelessIndicator})
		if err != nil || q+r != int64(750+n) {
			t.Fatalf("%d inputs: stateless %d %v", n, q+r, err)
		}
		q, r, err = SweepCost(tx, []byte{254})
		if err != nil || q+r != int64(200+n) {
			t.Fatalf("%d inputs: stateful %d %v", n, q+r, err)
		}
	}
}
