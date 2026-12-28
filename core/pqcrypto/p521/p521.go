// SPDX-License-Identifier: MIT

// Package p521 implements strict ECDSA over NIST P-521 with the fixed
// encodings required by the consensus spec:
//
//   - public key: 67-byte compressed SEC1 point (0x02/0x03 || 66-byte X);
//   - signature: 132 bytes, r || s, each a fixed-width 66-byte big-endian
//     integer, with 1 <= r,s <= n-1 and low-S (s <= n/2);
//   - message: the caller supplies a 32-byte "signer digest"; the ECDSA hash
//     input is e = SHA-512(digest) with standard crypto/ecdsa semantics
//     (the 512-bit hash is shorter than the 521-bit order, so no truncation
//     occurs).
//
// All curve arithmetic is done by the Go standard library (crypto/ecdsa,
// backed by the constant-time crypto/internal/nistec). Only point
// decompression is implemented here, with math/big, on public data.
package p521

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"errors"
	"io"
	"math/big"
)

const (
	// CoordinateSize is the byte length of a field element / scalar.
	CoordinateSize = 66
	// PublicKeySize is the size of a compressed SEC1 public key.
	PublicKeySize = 1 + CoordinateSize
	// SignatureSize is the size of a fixed-width r || s signature.
	SignatureSize = 2 * CoordinateSize
	// DigestSize is the size of the signer digest passed to Sign/Verify.
	DigestSize = 32
)

var (
	ErrInvalidPublicKey = errors.New("p521: invalid public key")
	ErrInvalidDigest    = errors.New("p521: digest must be 32 bytes")
	ErrInvalidKey       = errors.New("p521: invalid private key")
)

var (
	curve     = elliptic.P521()
	params    = curve.Params()
	fieldP    = params.P // 2^521 - 1
	curveB    = params.B
	orderN    = params.N
	halfOrder = new(big.Int).Rsh(orderN, 1) // floor(n/2)
	// sqrtExp = (p+1)/4; valid because p = 2^521-1 ≡ 3 (mod 4).
	sqrtExp = new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(1)), 2)
	three   = big.NewInt(3)
)

// Curve returns the P-521 curve.
func Curve() elliptic.Curve { return curve }

// hashDigest returns SHA-512(digest), the ECDSA hash input.
func hashDigest(digest []byte) []byte {
	h := sha512.Sum512(digest)
	return h[:]
}

// GenerateKey generates a P-521 key pair using rand.
func GenerateKey(rand io.Reader) (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(curve, rand)
}

// CompressPublicKey returns the 67-byte compressed SEC1 encoding of pub.
func CompressPublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve == nil || pub.Curve.Params().Name != params.Name ||
		pub.X == nil || pub.Y == nil ||
		pub.X.Sign() < 0 || pub.Y.Sign() < 0 ||
		pub.X.Cmp(fieldP) >= 0 || pub.Y.Cmp(fieldP) >= 0 ||
		!curve.IsOnCurve(pub.X, pub.Y) {
		return nil, ErrInvalidPublicKey
	}
	out := make([]byte, PublicKeySize)
	out[0] = 0x02 | byte(pub.Y.Bit(0))
	pub.X.FillBytes(out[1:])
	return out, nil
}

// ParsePublicKey decodes a 67-byte compressed SEC1 P-521 public key,
// rejecting wrong lengths, prefixes other than 0x02/0x03, X >= p, and X
// values that are not the abscissa of a curve point.
func ParsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != PublicKeySize || (b[0] != 0x02 && b[0] != 0x03) {
		return nil, ErrInvalidPublicKey
	}
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(fieldP) >= 0 {
		return nil, ErrInvalidPublicKey
	}
	// rhs = x^3 - 3x + b mod p
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	t := new(big.Int).Mul(three, x)
	rhs.Sub(rhs, t)
	rhs.Add(rhs, curveB)
	rhs.Mod(rhs, fieldP)
	// y = rhs^((p+1)/4); a square root exists iff y^2 == rhs.
	y := new(big.Int).Exp(rhs, sqrtExp, fieldP)
	chk := new(big.Int).Mul(y, y)
	chk.Mod(chk, fieldP)
	if chk.Cmp(rhs) != 0 {
		return nil, ErrInvalidPublicKey
	}
	wantOdd := uint(b[0] & 1)
	if y.Bit(0) != wantOdd {
		if y.Sign() == 0 {
			// y = 0 has no odd counterpart (does not occur on P-521, whose
			// group order is odd, but be explicit).
			return nil, ErrInvalidPublicKey
		}
		y.Sub(fieldP, y)
	}
	if !curve.IsOnCurve(x, y) {
		return nil, ErrInvalidPublicKey
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// Sign signs the 32-byte signer digest (ECDSA over SHA-512(digest)) and
// returns a 132-byte low-S signature. rand is used by crypto/ecdsa for its
// hedged nonce generation and must not be nil.
func Sign(priv *ecdsa.PrivateKey, digest []byte, rand io.Reader) ([]byte, error) {
	if len(digest) != DigestSize {
		return nil, ErrInvalidDigest
	}
	if priv == nil || priv.D == nil || priv.Curve == nil || priv.Curve.Params().Name != params.Name ||
		priv.D.Sign() <= 0 || priv.D.Cmp(orderN) >= 0 {
		return nil, ErrInvalidKey
	}
	r, s, err := ecdsa.Sign(rand, priv, hashDigest(digest))
	if err != nil {
		return nil, err
	}
	if s.Cmp(halfOrder) > 0 {
		s = new(big.Int).Sub(orderN, s)
	}
	sig := make([]byte, SignatureSize)
	r.FillBytes(sig[:CoordinateSize])
	s.FillBytes(sig[CoordinateSize:])
	return sig, nil
}

// ParseSignature splits a 132-byte signature into r and s, enforcing
// 1 <= r <= n-1 and 1 <= s <= n/2 (low-S).
func ParseSignature(sig []byte) (r, s *big.Int, ok bool) {
	if len(sig) != SignatureSize {
		return nil, nil, false
	}
	r = new(big.Int).SetBytes(sig[:CoordinateSize])
	s = new(big.Int).SetBytes(sig[CoordinateSize:])
	if r.Sign() <= 0 || r.Cmp(orderN) >= 0 {
		return nil, nil, false
	}
	if s.Sign() <= 0 || s.Cmp(halfOrder) > 0 {
		return nil, nil, false
	}
	return r, s, true
}

// Verify strictly verifies a 132-byte signature by the 67-byte compressed
// public key over the 32-byte signer digest. It never panics and returns
// false for any malformed input: wrong lengths, bad prefix, X not on the
// curve, r or s outside [1, n-1], or high-S (s > n/2).
func Verify(pub, digest, sig []byte) bool {
	if len(pub) != PublicKeySize || len(digest) != DigestSize || len(sig) != SignatureSize {
		return false
	}
	r, s, ok := ParseSignature(sig)
	if !ok {
		return false
	}
	pk, err := ParsePublicKey(pub)
	if err != nil {
		return false
	}
	return ecdsa.Verify(pk, hashDigest(digest), r, s)
}
