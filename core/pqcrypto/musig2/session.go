// SPDX-License-Identifier: MIT

package musig2

import (
	"encoding/binary"
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Session is the BIP 327 Session Context together with the derived session
// values (Q, gacc, tacc, b, R, e).
type Session struct {
	aggnonce AggNonce
	keyagg   *KeyAggContext
	msg      []byte

	b secp.ModNScalar
	r point
	e secp.ModNScalar
}

// NewSession builds a session from the aggregate nonce, the ordered signer
// keys, optional tweaks and the message (arbitrary length). Errors are
// *InvalidContributionError (bad pubkey / aggnonce) or tweak value errors.
func NewSession(aggnonce AggNonce, pubkeys [][33]byte, tweaks [][32]byte, isXOnly []bool, msg []byte) (*Session, error) {
	ka, err := KeyAggAndTweak(pubkeys, tweaks, isXOnly)
	if err != nil {
		return nil, err
	}
	s := &Session{aggnonce: aggnonce, keyagg: ka, msg: append([]byte(nil), msg...)}
	qx := xbytes(ka.q)
	s.b = scalarFromHash(taggedHash("MuSig/noncecoef", aggnonce[:], qx[:], msg))
	R1, ok1 := cpointExt(aggnonce[0:33])
	R2, ok2 := cpointExt(aggnonce[33:66])
	if !ok1 || !ok2 {
		return nil, &InvalidContributionError{Signer: NoSigner, Contrib: "aggnonce"}
	}
	R := pointAdd(R1, pointMul(R2, &s.b))
	if R.inf {
		var one secp.ModNScalar
		one.SetInt(1)
		R = baseMul(&one)
	}
	s.r = R
	rx := xbytes(R)
	s.e = scalarFromHash(taggedHash("BIP0340/challenge", rx[:], qx[:], msg))
	return s, nil
}

// KeyAggContext returns the (tweaked) key aggregation context of the session.
func (s *Session) KeyAggContext() *KeyAggContext { return s.keyagg }

func (s *Session) coeffFor(P point) (secp.ModNScalar, error) {
	pk := cbytes(P)
	found := false
	for _, k := range s.keyagg.pubkeys {
		if k == pk {
			found = true
			break
		}
	}
	if !found {
		return secp.ModNScalar{}, ErrSignerNotInList
	}
	return keyAggCoeffInternal(s.keyagg.l, pk, s.keyagg.pk2), nil
}

// Sign produces a partial signature (BIP 327 Sign). The secret nonce is
// zeroed before any other check so it can never be used twice; see SecNonce.
func (s *Session) Sign(secnonce *SecNonce, sk [32]byte) ([32]byte, error) {
	var psig [32]byte
	if secnonce == nil {
		return psig, ErrSecNonce1Range
	}
	k1raw, ok1 := scalarFromBytesChecked(secnonce[0:32])
	k2raw, ok2 := scalarFromBytesChecked(secnonce[32:64])
	var noncePK [33]byte
	copy(noncePK[:], secnonce[64:97])
	// Overwrite k1 || k2 so that a second Sign with this secnonce fails.
	for i := 0; i < 64; i++ {
		secnonce[i] = 0
	}
	if !ok1 || k1raw.IsZero() {
		return psig, ErrSecNonce1Range
	}
	if !ok2 || k2raw.IsZero() {
		return psig, ErrSecNonce2Range
	}
	k1, k2 := k1raw, k2raw
	if !hasEvenY(s.r) {
		k1.Negate()
		k2.Negate()
	}
	d0, ok := scalarFromBytesChecked(sk[:])
	if !ok || d0.IsZero() {
		return psig, ErrSecKeyRange
	}
	P := baseMul(&d0)
	pk := cbytes(P)
	if pk != noncePK {
		return psig, ErrPubKeyMismatch
	}
	a, err := s.coeffFor(P)
	if err != nil {
		return psig, err
	}
	var d secp.ModNScalar
	d.Mul2(&s.keyagg.gacc, &d0)
	if !hasEvenY(s.keyagg.q) {
		d.Negate()
	}
	// s = k1 + b*k2 + e*a*d
	var sv, t secp.ModNScalar
	t.Mul2(&s.b, &k2)
	sv.Add2(&k1, &t)
	t.Mul2(&s.e, &a).Mul(&d)
	sv.Add(&t)
	psig = sv.Bytes()

	var pub PubNonce
	r1, r2 := cbytes(baseMul(&k1raw)), cbytes(baseMul(&k2raw))
	copy(pub[:33], r1[:])
	copy(pub[33:], r2[:])
	if ok, err := s.PartialSigVerify(psig, pub, pk); err != nil || !ok {
		return [32]byte{}, errors.New("musig2: produced partial signature failed verification")
	}
	return psig, nil
}

// PartialSigVerify checks one signer's partial signature within the session
// (BIP 327 PartialSigVerifyInternal). Invalid pubnonce / pubkey encodings are
// reported as errors; a well-formed but wrong signature returns false, nil.
func (s *Session) PartialSigVerify(psig [32]byte, pubnonce PubNonce, pk [33]byte) (bool, error) {
	sv, ok := scalarFromBytesChecked(psig[:])
	if !ok {
		return false, nil
	}
	R1, ok1 := cpoint(pubnonce[0:33])
	R2, ok2 := cpoint(pubnonce[33:66])
	if !ok1 || !ok2 {
		return false, &InvalidContributionError{Signer: NoSigner, Contrib: "pubnonce"}
	}
	Re := pointAdd(R1, pointMul(R2, &s.b))
	if !hasEvenY(s.r) {
		Re = pointNegate(Re)
	}
	P, ok := cpoint(pk[:])
	if !ok {
		return false, &InvalidContributionError{Signer: NoSigner, Contrib: "pubkey"}
	}
	a, err := s.coeffFor(P)
	if err != nil {
		return false, err
	}
	var g secp.ModNScalar
	g.Set(&s.keyagg.gacc)
	if !hasEvenY(s.keyagg.q) {
		g.Negate()
	}
	var k secp.ModNScalar
	k.Mul2(&s.e, &a).Mul(&g)
	return pointEqual(baseMul(&sv), pointAdd(Re, pointMul(P, &k))), nil
}

// PartialSigVerify is the stand-alone BIP 327 PartialSigVerify: it aggregates
// the nonces, builds the session and verifies signer i's partial signature.
func PartialSigVerify(psig [32]byte, pubnonces []PubNonce, pubkeys [][33]byte, tweaks [][32]byte, isXOnly []bool, msg []byte, i int) (bool, error) {
	if len(pubnonces) != len(pubkeys) {
		return false, ErrNonceLenMismatch
	}
	if len(tweaks) != len(isXOnly) {
		return false, ErrTweakLenMismatch
	}
	if i < 0 || i >= len(pubkeys) {
		return false, errors.New("musig2: signer index out of range")
	}
	aggnonce, err := NonceAgg(pubnonces)
	if err != nil {
		return false, err
	}
	sess, err := NewSession(aggnonce, pubkeys, tweaks, isXOnly, msg)
	if err != nil {
		return false, err
	}
	ok, err := sess.PartialSigVerify(psig, pubnonces[i], pubkeys[i])
	if ice, isICE := err.(*InvalidContributionError); isICE {
		ice.Signer = i
	}
	return ok, err
}

// PartialSigAgg sums partial signatures into a BIP 340 signature valid for
// the session's (tweaked) aggregate x-only key (BIP 327 PartialSigAgg).
// It does not verify the partial signatures; call PartialSigVerify on each
// first to identify a misbehaving signer.
func (s *Session) PartialSigAgg(psigs [][32]byte) ([64]byte, error) {
	var sig [64]byte
	var sum secp.ModNScalar
	for i := range psigs {
		si, ok := scalarFromBytesChecked(psigs[i][:])
		if !ok {
			return sig, &InvalidContributionError{Signer: i, Contrib: "psig"}
		}
		sum.Add(&si)
	}
	var g secp.ModNScalar
	g.SetInt(1)
	if !hasEvenY(s.keyagg.q) {
		g.Negate()
	}
	var t secp.ModNScalar
	t.Mul2(&s.e, &g).Mul(&s.keyagg.tacc)
	sum.Add(&t)
	rx := xbytes(s.r)
	copy(sig[:32], rx[:])
	sb := sum.Bytes()
	copy(sig[32:], sb[:])
	return sig, nil
}

func detNonceHash(sk []byte, aggothernonce AggNonce, aggpk [32]byte, msg []byte, i byte) [32]byte {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(msg)))
	return taggedHash("MuSig/deterministic/nonce", sk, aggothernonce[:], aggpk[:], l[:], msg, []byte{i})
}

// DeterministicSign implements BIP 327 DeterministicSign for a stateless
// signer that contributes its nonce last. rand may be nil. Returns the
// signer's public nonce and partial signature.
func DeterministicSign(sk [32]byte, aggothernonce AggNonce, pubkeys [][33]byte, tweaks [][32]byte, isXOnly []bool, msg []byte, rand []byte) (PubNonce, [32]byte, error) {
	skp := sk[:]
	if rand != nil {
		if len(rand) != 32 {
			return PubNonce{}, [32]byte{}, errors.New("musig2: rand must be 32 bytes")
		}
		x := xorBytes32(sk[:], taggedHash("MuSig/aux", rand))
		skp = x[:]
	}
	ka, err := KeyAggAndTweak(pubkeys, tweaks, isXOnly)
	if err != nil {
		return PubNonce{}, [32]byte{}, err
	}
	aggpk := ka.XOnly()
	k1 := scalarFromHash(detNonceHash(skp, aggothernonce, aggpk, msg, 0))
	k2 := scalarFromHash(detNonceHash(skp, aggothernonce, aggpk, msg, 1))
	if k1.IsZero() || k2.IsZero() {
		return PubNonce{}, [32]byte{}, errors.New("musig2: derived nonce is zero")
	}
	var pub PubNonce
	r1, r2 := cbytes(baseMul(&k1)), cbytes(baseMul(&k2))
	copy(pub[:33], r1[:])
	copy(pub[33:], r2[:])
	pk, err := IndividualPubKey(sk)
	if err != nil {
		return PubNonce{}, [32]byte{}, err
	}
	sec := new(SecNonce)
	b1, b2 := k1.Bytes(), k2.Bytes()
	copy(sec[0:32], b1[:])
	copy(sec[32:64], b2[:])
	copy(sec[64:], pk[:])
	var other PubNonce
	copy(other[:], aggothernonce[:])
	aggnonce, err := NonceAgg([]PubNonce{pub, other})
	if err != nil {
		return PubNonce{}, [32]byte{}, &InvalidContributionError{Signer: NoSigner, Contrib: "aggothernonce"}
	}
	sess, err := NewSession(aggnonce, pubkeys, tweaks, isXOnly, msg)
	if err != nil {
		return PubNonce{}, [32]byte{}, err
	}
	psig, err := sess.Sign(sec, sk)
	if err != nil {
		return PubNonce{}, [32]byte{}, err
	}
	return pub, psig, nil
}
