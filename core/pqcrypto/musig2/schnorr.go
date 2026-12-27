// SPDX-License-Identifier: MIT

package musig2

import (
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// VerifySchnorr verifies a BIP 340 signature over a message of arbitrary
// length (BIP 340 as amended to allow variable-length messages; callers in
// this repo always pass 32 bytes). It never panics and returns false on any
// malformed input.
func VerifySchnorr(xonly [32]byte, msg []byte, sig [64]byte) bool {
	P, ok := liftX(xonly[:])
	if !ok {
		return false
	}
	var r secp.FieldVal
	if overflow := r.SetByteSlice(sig[:32]); overflow {
		return false
	}
	s, ok := scalarFromBytesChecked(sig[32:])
	if !ok {
		return false
	}
	e := scalarFromHash(taggedHash("BIP0340/challenge", sig[:32], xonly[:], msg))
	e.Negate()
	R := pointAdd(baseMul(&s), pointMul(P, &e))
	if R.inf || !hasEvenY(R) {
		return false
	}
	return R.j.X.Equals(&r)
}

// SignSchnorr produces a BIP 340 signature with the given 32-byte auxiliary
// randomness (use fresh random bytes in production; the official vectors use
// fixed values). The result is verified before being returned.
func SignSchnorr(seckey [32]byte, msg []byte, auxRand [32]byte) ([64]byte, error) {
	var sig [64]byte
	d0, ok := scalarFromBytesChecked(seckey[:])
	if !ok || d0.IsZero() {
		return sig, errors.New("musig2: secret key must be in range 1..n-1")
	}
	P := baseMul(&d0)
	d := d0
	if !hasEvenY(P) {
		d.Negate()
	}
	dBytes := d.Bytes()
	t := xorBytes32(dBytes[:], taggedHash("BIP0340/aux", auxRand[:]))
	px := xbytes(P)
	k0 := scalarFromHash(taggedHash("BIP0340/nonce", t[:], px[:], msg))
	if k0.IsZero() {
		return sig, errors.New("musig2: derived nonce is zero")
	}
	R := baseMul(&k0)
	k := k0
	if !hasEvenY(R) {
		k.Negate()
	}
	rx := xbytes(R)
	e := scalarFromHash(taggedHash("BIP0340/challenge", rx[:], px[:], msg))
	var s secp.ModNScalar
	s.Mul2(&e, &d).Add(&k)
	copy(sig[:32], rx[:])
	sb := s.Bytes()
	copy(sig[32:], sb[:])
	if !VerifySchnorr(px, msg, sig) {
		return [64]byte{}, errors.New("musig2: produced signature failed verification")
	}
	return sig, nil
}

// XOnlyPubKey returns the BIP 340 x-only public key for a secret key.
func XOnlyPubKey(seckey [32]byte) ([32]byte, error) {
	d, ok := scalarFromBytesChecked(seckey[:])
	if !ok || d.IsZero() {
		return [32]byte{}, errors.New("musig2: secret key must be in range 1..n-1")
	}
	return xbytes(baseMul(&d)), nil
}

// IndividualPubKey returns the 33-byte compressed ("plain") public key for a
// secret key, as used as MuSig2 input (BIP 327 IndividualPubkey).
func IndividualPubKey(seckey [32]byte) ([33]byte, error) {
	d, ok := scalarFromBytesChecked(seckey[:])
	if !ok || d.IsZero() {
		return [33]byte{}, errors.New("The secret key must be an integer in the range 1..n-1.")
	}
	return cbytes(baseMul(&d)), nil
}
