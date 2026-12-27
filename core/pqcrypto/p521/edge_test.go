// SPDX-License-Identifier: MIT

package p521

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
)

func encX(prefix byte, x *big.Int) []byte {
	return append([]byte{prefix}, x.FillBytes(make([]byte, CoordinateSize))...)
}

// isAbscissa reports whether x^3 - 3x + b is a square mod p (Euler).
func isAbscissa(x *big.Int) bool {
	rhs := new(big.Int).Exp(x, three, fieldP)
	rhs.Sub(rhs, new(big.Int).Mul(three, x))
	rhs.Add(rhs, curveB)
	rhs.Mod(rhs, fieldP)
	if rhs.Sign() == 0 {
		return true
	}
	e := new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 1)
	return new(big.Int).Exp(rhs, e, fieldP).Cmp(big.NewInt(1)) == 0
}

// TestCompressedKeyEdges checks boundary abscissae against the Euler
// criterion and the standard library's decompressor, for both prefixes.
func TestCompressedKeyEdges(t *testing.T) {
	pm1 := new(big.Int).Sub(fieldP, big.NewInt(1))
	nm1 := new(big.Int).Sub(orderN, big.NewInt(1))
	xs := map[string]*big.Int{
		"x=0":   big.NewInt(0),
		"x=1":   big.NewInt(1),
		"x=2":   big.NewInt(2),
		"x=p-1": pm1,
		"x=p-2": new(big.Int).Sub(fieldP, big.NewInt(2)),
		"x=n-1": nm1,
		"x=n":   orderN,
	}
	for name, x := range xs {
		want := isAbscissa(x)
		for _, prefix := range []byte{0x02, 0x03} {
			b := encX(prefix, x)
			pk, err := ParsePublicKey(b)
			if (err == nil) != want {
				t.Errorf("%s prefix %x: parse err=%v, residue=%v", name, prefix, err, want)
				continue
			}
			sx, sy := elliptic.UnmarshalCompressed(elliptic.P521(), b)
			if (sx != nil) != want {
				t.Errorf("%s prefix %x: stdlib disagrees", name, prefix)
			}
			if err != nil {
				continue
			}
			if !curve.IsOnCurve(pk.X, pk.Y) || pk.Y.Bit(0) != uint(prefix&1) ||
				pk.X.Cmp(sx) != 0 || pk.Y.Cmp(sy) != 0 {
				t.Errorf("%s prefix %x: wrong point", name, prefix)
			}
			re, err := CompressPublicKey(pk)
			if err != nil || !bytes.Equal(re, b) {
				t.Errorf("%s prefix %x: recompression", name, prefix)
			}
		}
		// Uncompressed / hybrid / zero prefixes are never accepted.
		for _, prefix := range []byte{0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0x82, 0x83, 0xff} {
			if _, err := ParsePublicKey(encX(prefix, x)); err == nil {
				t.Errorf("%s: prefix %x accepted", name, prefix)
			}
		}
	}
	// x >= p in every form.
	for _, x := range []*big.Int{fieldP, new(big.Int).Add(fieldP, big.NewInt(1)), new(big.Int).Lsh(big.NewInt(1), 527)} {
		if _, err := ParsePublicKey(encX(0x02, x)); err == nil {
			t.Errorf("x=%x accepted", x)
		}
	}
	// A run of small x values: Euler criterion and parse agree, and at
	// least one non-residue is seen and rejected.
	nonres := 0
	for i := int64(0); i < 64; i++ {
		x := big.NewInt(i)
		_, err := ParsePublicKey(encX(0x03, x))
		if (err == nil) != isAbscissa(x) {
			t.Fatalf("x=%d: parse/Euler mismatch", i)
		}
		if err != nil {
			nonres++
		}
	}
	if nonres == 0 {
		t.Fatal("no non-residue x found")
	}
	// The uncompressed form of a real key (0x04 || X || Y) and the 67-byte
	// prefix of it are rejected.
	priv, _ := newKey(t)
	unc := elliptic.Marshal(elliptic.P521(), priv.X, priv.Y)
	if _, err := ParsePublicKey(unc); err == nil {
		t.Error("uncompressed key accepted")
	}
	if _, err := ParsePublicKey(unc[:PublicKeySize]); err == nil {
		t.Error("0x04-prefixed 67 bytes accepted")
	}
}

// forge returns a public key for which (r, s) is a valid ECDSA signature
// of digest: given R with x(R) mod n = r, Q = r^-1 (sR - eG).
func forge(t *testing.T, rx *big.Int, s *big.Int, digest []byte) (pub []byte, ok bool) {
	t.Helper()
	rb := encX(0x02, rx)
	R, err := ParsePublicKey(rb)
	if err != nil {
		return nil, false
	}
	r := new(big.Int).Mod(rx, orderN)
	e := new(big.Int).SetBytes(hashDigest(digest)) // 512 bits < 521: no truncation
	sRx, sRy := curve.ScalarMult(R.X, R.Y, s.Bytes())
	eGx, eGy := curve.ScalarBaseMult(new(big.Int).Mod(e, orderN).Bytes())
	negEGy := new(big.Int).Sub(fieldP, eGy)
	x, y := curve.Add(sRx, sRy, eGx, negEGy)
	rInv := new(big.Int).ModInverse(r, orderN)
	qx, qy := curve.ScalarMult(x, y, rInv.Bytes())
	pub, err = CompressPublicKey(&ecdsa.PublicKey{Curve: curve, X: qx, Y: qy})
	if err != nil {
		t.Fatal(err)
	}
	return pub, true
}

func sigOf(r, s *big.Int) []byte {
	out := make([]byte, SignatureSize)
	r.FillBytes(out[:CoordinateSize])
	s.FillBytes(out[CoordinateSize:])
	return out
}

// TestLowSBoundary: s = floor(n/2) is accepted and its mirror
// n - floor(n/2) = floor(n/2)+1 is rejected, though both are valid ECDSA.
func TestLowSBoundary(t *testing.T) {
	d := randDigest(t)
	// Any curve point serves as R; use a fresh public key's x.
	var pub []byte
	var rx *big.Int
	for pub == nil {
		priv, _ := newKey(t)
		rx = priv.X
		if rx.Cmp(orderN) >= 0 {
			continue
		}
		pub, _ = forge(t, rx, halfOrder, d)
	}
	pk, _ := ParsePublicKey(pub)
	h := hashDigest(d)
	low := sigOf(rx, halfOrder)
	highS := new(big.Int).Sub(orderN, halfOrder)
	if highS.Cmp(new(big.Int).Add(halfOrder, big.NewInt(1))) != 0 {
		t.Fatal("n is odd: n - floor(n/2) = floor(n/2)+1")
	}
	high := sigOf(rx, highS)
	if !ecdsa.Verify(pk, h, rx, halfOrder) || !ecdsa.Verify(pk, h, rx, highS) {
		t.Fatal("forged boundary signatures are not valid ECDSA")
	}
	if !Verify(pub, d, low) {
		t.Fatal("s = floor(n/2) rejected")
	}
	if Verify(pub, d, high) {
		t.Fatal("s = floor(n/2)+1 accepted")
	}
	if _, _, ok := ParseSignature(low); !ok {
		t.Fatal("ParseSignature rejected s = floor(n/2)")
	}
	if _, _, ok := ParseSignature(high); ok {
		t.Fatal("ParseSignature accepted s = floor(n/2)+1")
	}
	// Zero and out-of-range scalars.
	for name, sig := range map[string][]byte{
		"r=0":       sigOf(big.NewInt(0), halfOrder),
		"s=0":       sigOf(rx, big.NewInt(0)),
		"r=0,s=0":   make([]byte, SignatureSize),
		"r=n":       sigOf(orderN, halfOrder),
		"s=n":       sigOf(rx, orderN),
		"s=n-1":     sigOf(rx, new(big.Int).Sub(orderN, big.NewInt(1))),
		"r=2^528-1": append(bytes.Repeat([]byte{0xff}, CoordinateSize), low[CoordinateSize:]...),
	} {
		if Verify(pub, d, sig) {
			t.Errorf("%s accepted", name)
		}
		if _, _, ok := ParseSignature(sig); ok {
			t.Errorf("%s parsed", name)
		}
	}
	// s = 1 is in range.
	if _, _, ok := ParseSignature(sigOf(rx, big.NewInt(1))); !ok {
		t.Error("s = 1 out of range")
	}
}

// TestRMaxValid: r = n-1 is inside [1, n-1]. If n-1 is the abscissa of a
// curve point, a signature with r = n-1 is constructed and must verify.
func TestRMaxValid(t *testing.T) {
	nm1 := new(big.Int).Sub(orderN, big.NewInt(1))
	d := randDigest(t)
	if _, _, ok := ParseSignature(sigOf(nm1, big.NewInt(1))); !ok {
		t.Fatal("r = n-1 out of range")
	}
	if _, _, ok := ParseSignature(sigOf(orderN, big.NewInt(1))); ok {
		t.Fatal("r = n in range")
	}
	// Small s keeps it low-S.
	s := big.NewInt(12345)
	pub, ok := forge(t, nm1, s, d)
	if !ok {
		// n-1 is not an abscissa on P-521, so r = n-1 cannot come from a
		// point with x < n. Exercise the other end of the reduction
		// instead: R with n <= x(R) < p, so r = x(R) - n is small.
		if isAbscissa(nm1) {
			t.Fatal("forge failed for an abscissa")
		}
		for k := int64(1); ; k++ {
			x := new(big.Int).Add(orderN, big.NewInt(k))
			if x.Cmp(fieldP) >= 0 {
				t.Fatal("no abscissa in [n, p)")
			}
			p, ok := forge(t, x, s, d)
			if !ok {
				continue
			}
			r := big.NewInt(k)
			if !Verify(p, d, sigOf(r, s)) {
				t.Fatalf("r = x(R) - n = %d rejected", k)
			}
			if Verify(p, d, sigOf(x, s)) {
				t.Fatal("unreduced r = x(R) >= n accepted")
			}
			return
		}
	}
	if !Verify(pub, d, sigOf(nm1, s)) {
		t.Fatal("valid signature with r = n-1 rejected")
	}
	if Verify(pub, d, sigOf(new(big.Int).Sub(nm1, big.NewInt(1)), s)) {
		t.Fatal("r = n-2 accepted for the r = n-1 key")
	}
	// The low-S mirror of the r = n-1 signature is valid ECDSA but rejected.
	pk, _ := ParsePublicKey(pub)
	hi := new(big.Int).Sub(orderN, s)
	if !ecdsa.Verify(pk, hashDigest(d), nm1, hi) || Verify(pub, d, sigOf(nm1, hi)) {
		t.Fatal("high-S mirror of r = n-1")
	}
}

// TestSignAlwaysLowS signs many times and checks every s is at most n/2.
func TestSignAlwaysLowS(t *testing.T) {
	priv, pub := newKey(t)
	d := randDigest(t)
	for i := 0; i < 64; i++ {
		sig, err := Sign(priv, d, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s := new(big.Int).SetBytes(sig[CoordinateSize:])
		if s.Cmp(halfOrder) > 0 || s.Sign() == 0 || !Verify(pub, d, sig) {
			t.Fatalf("signature %d: s out of range or rejected", i)
		}
	}
}
