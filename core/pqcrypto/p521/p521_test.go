// SPDX-License-Identifier: MIT

package p521

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/asn1"
	"math/big"
	"testing"
)

func newKey(t testing.TB) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := CompressPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func randDigest(t testing.TB) []byte {
	d := make([]byte, DigestSize)
	if _, err := rand.Read(d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSizes(t *testing.T) {
	if PublicKeySize != 67 || SignatureSize != 132 {
		t.Fatal("size constants")
	}
}

func TestSignVerifyRoundtrip(t *testing.T) {
	for i := 0; i < 32; i++ {
		priv, pub := newKey(t)
		d := randDigest(t)
		sig, err := Sign(priv, d, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != SignatureSize || len(pub) != PublicKeySize {
			t.Fatal("bad lengths")
		}
		s := new(big.Int).SetBytes(sig[66:])
		if s.Cmp(halfOrder) > 0 {
			t.Fatal("Sign produced high-S")
		}
		if !Verify(pub, d, sig) {
			t.Fatal("valid signature rejected")
		}
		d2 := append([]byte(nil), d...)
		d2[0] ^= 1
		if Verify(pub, d2, sig) {
			t.Fatal("signature verified for wrong digest")
		}
		_, other := newKey(t)
		if Verify(other, d, sig) {
			t.Fatal("signature verified for wrong key")
		}
	}
}

// The fixed-width signature must verify with the stdlib after DER
// conversion, using SHA-512(digest) as the hash.
func TestStdlibCrossCheck(t *testing.T) {
	for i := 0; i < 16; i++ {
		priv, pub := newKey(t)
		d := randDigest(t)
		sig, err := Sign(priv, d, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := asn1.Marshal(struct{ R, S *big.Int }{
			new(big.Int).SetBytes(sig[:66]), new(big.Int).SetBytes(sig[66:]),
		})
		if err != nil {
			t.Fatal(err)
		}
		h := sha512.Sum512(d)
		if !ecdsa.VerifyASN1(&priv.PublicKey, h[:], der) {
			t.Fatal("stdlib VerifyASN1 rejected our signature")
		}
		pk, err := ParsePublicKey(pub)
		if err != nil || !ecdsa.VerifyASN1(pk, h[:], der) {
			t.Fatal("stdlib VerifyASN1 rejected with parsed key")
		}
		// And a stdlib signature (normalized to low-S) verifies with ours.
		r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		if s.Cmp(halfOrder) > 0 {
			s.Sub(orderN, s)
		}
		fixed := make([]byte, SignatureSize)
		r.FillBytes(fixed[:66])
		s.FillBytes(fixed[66:])
		if !Verify(pub, d, fixed) {
			t.Fatal("stdlib signature rejected")
		}
	}
}

func TestCompressionRoundtrip(t *testing.T) {
	seen := map[byte]int{}
	for i := 0; i < 200; i++ {
		priv, pub := newKey(t)
		seen[pub[0]]++
		pk, err := ParsePublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if pk.X.Cmp(priv.X) != 0 || pk.Y.Cmp(priv.Y) != 0 {
			t.Fatal("decompression mismatch")
		}
		// Cross-check with the stdlib decompressor.
		x, y := elliptic.UnmarshalCompressed(elliptic.P521(), pub)
		if x == nil || x.Cmp(pk.X) != 0 || y.Cmp(pk.Y) != 0 {
			t.Fatal("stdlib UnmarshalCompressed disagrees")
		}
		// Flipping the prefix yields the negated point.
		flip := append([]byte(nil), pub...)
		flip[0] ^= 1
		nk, err := ParsePublicKey(flip)
		if err != nil {
			t.Fatal(err)
		}
		if nk.X.Cmp(pk.X) != 0 || new(big.Int).Add(nk.Y, pk.Y).Cmp(fieldP) != 0 {
			t.Fatal("prefix flip is not negation")
		}
		re, _ := CompressPublicKey(pk)
		if !bytes.Equal(re, pub) {
			t.Fatal("recompression mismatch")
		}
	}
	if seen[0x02] == 0 || seen[0x03] == 0 {
		t.Fatalf("both parities should occur: %v", seen)
	}
}

func validSig(t *testing.T) (pub, d, sig []byte) {
	priv, pub := newKey(t)
	d = randDigest(t)
	sig, err := Sign(priv, d, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, d, sig
}

func put(sig []byte, off int, v *big.Int) []byte {
	out := append([]byte(nil), sig...)
	v.FillBytes(out[off : off+66])
	return out
}

func TestNegative(t *testing.T) {
	pub, d, sig := validSig(t)
	if !Verify(pub, d, sig) {
		t.Fatal("baseline")
	}
	s := new(big.Int).SetBytes(sig[66:])
	highS := new(big.Int).Sub(orderN, s)
	cases := map[string]struct{ pub, d, sig []byte }{
		"high-S":      {pub, d, put(sig, 66, highS)},
		"r=0":         {pub, d, put(sig, 0, big.NewInt(0))},
		"s=0":         {pub, d, put(sig, 66, big.NewInt(0))},
		"r=n":         {pub, d, put(sig, 0, orderN)},
		"r=n+r":       {pub, d, put(sig, 0, new(big.Int).Add(orderN, new(big.Int).SetBytes(sig[:66])))},
		"s=n":         {pub, d, put(sig, 66, orderN)},
		"s=n/2+1":     {pub, d, put(sig, 66, new(big.Int).Add(halfOrder, big.NewInt(1)))},
		"short sig":   {pub, d, sig[:131]},
		"long sig":    {pub, d, append(append([]byte(nil), sig...), 0)},
		"short pub":   {pub[:66], d, sig},
		"long pub":    {append(append([]byte(nil), pub...), 0), d, sig},
		"short dgst":  {pub, d[:31], sig},
		"long dgst":   {pub, append(append([]byte(nil), d...), 0), sig},
		"nil all":     {nil, nil, nil},
		"prefix 0x04": {append([]byte{0x04}, pub[1:]...), d, sig},
		"prefix 0x00": {append([]byte{0x00}, pub[1:]...), d, sig},
		"prefix 0x06": {append([]byte{0x06}, pub[1:]...), d, sig},
		"x = p":       {append([]byte{0x02}, fieldP.FillBytes(make([]byte, 66))...), d, sig},
		"x all ff":    {append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 66)...), d, sig},
	}
	// High-S of a valid signature is mathematically valid ECDSA: make sure
	// the stdlib accepts it, so the rejection is due to the low-S rule.
	pk, _ := ParsePublicKey(pub)
	h := sha512.Sum512(d)
	if !ecdsa.Verify(pk, h[:], new(big.Int).SetBytes(sig[:66]), highS) {
		t.Fatal("high-S variant should be stdlib-valid")
	}
	// Find an X that is not on the curve.
	for i := int64(0); ; i++ {
		b := append([]byte{0x02}, big.NewInt(i).FillBytes(make([]byte, 66))...)
		if _, err := ParsePublicKey(b); err != nil {
			cases["x not on curve"] = struct{ pub, d, sig []byte }{b, d, sig}
			if x, _ := elliptic.UnmarshalCompressed(elliptic.P521(), b); x != nil {
				t.Fatal("stdlib accepts x we reject")
			}
			break
		}
	}
	for name, c := range cases {
		if Verify(c.pub, c.d, c.sig) {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePublicKey(append([]byte{0x03}, fieldP.FillBytes(make([]byte, 66))...)); err == nil {
		t.Fatal("x=p accepted")
	}
}

func TestSignRejectsBadInput(t *testing.T) {
	priv, _ := newKey(t)
	if _, err := Sign(priv, make([]byte, 31), rand.Reader); err == nil {
		t.Fatal("short digest accepted")
	}
	if _, err := Sign(nil, make([]byte, 32), rand.Reader); err == nil {
		t.Fatal("nil key accepted")
	}
	if _, err := CompressPublicKey(&ecdsa.PublicKey{Curve: elliptic.P521(), X: big.NewInt(1), Y: big.NewInt(1)}); err == nil {
		t.Fatal("off-curve key compressed")
	}
	if _, err := CompressPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: priv.X, Y: priv.Y}); err == nil {
		t.Fatal("wrong curve accepted")
	}
}

func FuzzVerify(f *testing.F) {
	priv, _ := GenerateKey(rand.Reader)
	pub, _ := CompressPublicKey(&priv.PublicKey)
	d := make([]byte, 32)
	sig, _ := Sign(priv, d, rand.Reader)
	f.Add(pub, d, sig)
	f.Add(make([]byte, 67), make([]byte, 32), make([]byte, 132))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, pub, d, sig []byte) {
		_ = Verify(pub, d, sig)
		_, _ = ParsePublicKey(pub)
	})
}

func BenchmarkVerify(b *testing.B) {
	priv, pub := newKey(b)
	d := randDigest(b)
	sig, err := Sign(priv, d, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(pub, d, sig) {
			b.Fatal("verify failed")
		}
	}
}

func BenchmarkParsePublicKey(b *testing.B) {
	_, pub := newKey(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ParsePublicKey(pub); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	priv, _ := newKey(b)
	d := randDigest(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(priv, d, rand.Reader); err != nil {
			b.Fatal(err)
		}
	}
}
