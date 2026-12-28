package falcon

// Exported primitives for the standard randomized Falcon scheme with
// the round-3 "padded" signature encoding (PQClean / liboqs
// falcon-padded-512 / falcon-padded-1024). This file only wraps
// internals of this package (keygen, hash-to-point, Fast Fourier
// sampling, compressed codec, raw verification) that are byte-for-byte
// identical to the reference code PQClean ships; the signature layout
// (header byte, nonce placement, total length) is left to the caller.
//
// Added for dogego/pqcrypto/falconpadded; not part of upstream
// go-falcon.

import "io"

func paddedLogn(logn uint) bool { return logn == 9 || logn == 10 }

// PaddedGenerateKey runs Falcon key generation for degree 2^logn
// (logn 9 or 10) with the keygen RNG read from SHAKE256(seed), exactly
// as PQClean crypto_sign_keypair does after drawing its 48-byte seed.
// It returns the reference encodings: public key header 0x00+logn
// followed by 14-bit packed h; private key header 0x50+logn followed
// by trimmed f, g, F.
func PaddedGenerateKey(logn uint, seed []byte) (pub, priv []byte, err error) {
	if !paddedLogn(logn) {
		return nil, nil, ErrFormat
	}
	return generateKeyInner(logn, seed)
}

// PaddedSignBody computes the compressed s2 of a signature of msg under
// nonce, writing it into body and zero-filling the rest of body. It
// mirrors PQClean do_sign after the nonce is drawn: c = HashToPoint(
// SHAKE256(nonce || msg)); 48 bytes are read from rng to seed a
// SHAKE256 stream; sign_dyn is repeated on that stream until the
// compressed s2 fits in len(body) bytes.
func PaddedSignBody(logn uint, priv, nonce, msg []byte, rng io.Reader, body []byte) error {
	if !paddedLogn(logn) {
		return ErrFormat
	}
	n := 1 << logn
	if len(priv) != privateKeySize(logn) || priv[0] != byte(0x50+logn) {
		return ErrFormat
	}
	f := make([]int8, n)
	g := make([]int8, n)
	F := make([]int8, n)
	G := make([]int8, n)
	defer wipe(f)
	defer wipe(g)
	defer wipe(F)
	defer wipe(G)
	u := 1
	v := trimI8Decode(f, logn, maxFgBits[logn], priv[u:])
	if v == 0 {
		return ErrFormat
	}
	u += v
	v = trimI8Decode(g, logn, maxFgBits[logn], priv[u:])
	if v == 0 {
		return ErrFormat
	}
	u += v
	v = trimI8Decode(F, logn, 8, priv[u:])
	if v == 0 {
		return ErrFormat
	}
	u += v
	if u != len(priv) {
		return ErrFormat
	}
	if !completePrivate(G, f, g, F, logn) {
		return ErrFormat
	}

	hm := make([]uint16, n)
	hashToPointBytes(logn, nonce, msg, hm)

	var seed [48]byte
	if _, err := io.ReadFull(rng, seed[:]); err != nil {
		return err
	}
	sh := newShake(seed[:])
	wipe(seed[:])
	defer sh.Reset()

	sv := make([]int16, n)
	defer wipe(sv)
	for attempt := 0; attempt < 1024; attempt++ {
		if err := signDyn(sv, sh, f, g, F, G, hm, logn); err != nil {
			return err
		}
		if w := compEncode(body, sv, logn); w != 0 {
			clear(body[w:])
			return nil
		}
	}
	return ErrSignFail
}

// PaddedVerifyBody checks a signature body (the compressed s2 followed
// by zero padding) for nonce and msg under the public key pub. It is
// strict: the public key must be canonical (header 0x00+logn, every
// coefficient < q, exact length), the compressed s2 must decode
// canonically, every byte after it must be zero, and (s1, s2) must
// satisfy the norm bound. It never panics on malformed input.
func PaddedVerifyBody(logn uint, pub, nonce, msg, body []byte) bool {
	if !paddedLogn(logn) {
		return false
	}
	n := 1 << logn
	if len(pub) != publicKeySize(logn) || pub[0] != byte(logn) {
		return false
	}
	h := make([]uint16, n)
	if modqDecode(h, logn, pub[1:]) != len(pub)-1 {
		return false
	}
	if len(body) == 0 {
		return false
	}
	sv := make([]int16, n)
	v := compDecode(sv, logn, body)
	if v == 0 {
		return false
	}
	for _, b := range body[v:] {
		if b != 0 {
			return false
		}
	}
	toNttMonty(h, logn)
	hm := make([]uint16, n)
	hashToPointBytes(logn, nonce, msg, hm)
	return verifyRaw(hm, sv, h, logn)
}
