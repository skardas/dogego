// SPDX-License-Identifier: MIT

package musig2

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

// SecNonce is a BIP 327 secret nonce: k1 || k2 || signer's compressed pubkey.
//
// SECURITY: a SecNonce must be used for at most ONE call to Session.Sign.
// Signing two different messages (or the same message in two sessions with
// different co-signer nonces) with the same SecNonce reveals the secret key.
// Never persist, copy, or reuse a SecNonce. Session.Sign zeroes the nonce it
// is given so that an accidental second call fails.
type SecNonce [97]byte

// PubNonce is a BIP 327 public nonce: two 33-byte compressed points.
type PubNonce [66]byte

// AggNonce is a BIP 327 aggregate nonce; either half may be 33 zero bytes
// encoding the point at infinity.
type AggNonce [66]byte

// Zero overwrites the secret nonce.
func (s *SecNonce) Zero() {
	for i := range s {
		s[i] = 0
	}
}

// NonceGenOptions holds the optional NonceGen inputs. Supplying SecretKey,
// AggPubKey and Msg is recommended as defence in depth against bad
// randomness, but fresh randomness is always required.
type NonceGenOptions struct {
	SecretKey []byte // nil or 32 bytes
	AggPubKey []byte // nil or 32 bytes (x-only aggregate key)
	Msg       []byte // message; only used if HasMsg is true
	HasMsg    bool   // distinguishes "no message" from an empty message
	ExtraIn   []byte // arbitrary extra input; nil == empty
}

// NonceGen implements BIP 327 NonceGen, drawing 32 bytes from randSrc
// (crypto/rand.Reader if nil). See SecNonce for the reuse warning.
func NonceGen(randSrc io.Reader, pk [33]byte, opts *NonceGenOptions) (*SecNonce, PubNonce, error) {
	if opts == nil {
		opts = &NonceGenOptions{}
	}
	if opts.SecretKey != nil && len(opts.SecretKey) != 32 {
		return nil, PubNonce{}, errors.New("The optional byte array sk must have length 32.")
	}
	if opts.AggPubKey != nil && len(opts.AggPubKey) != 32 {
		return nil, PubNonce{}, errors.New("The optional byte array aggpk must have length 32.")
	}
	if randSrc == nil {
		randSrc = rand.Reader
	}
	var r [32]byte
	if _, err := io.ReadFull(randSrc, r[:]); err != nil {
		return nil, PubNonce{}, err
	}
	return nonceGenInternal(r, opts.SecretKey, pk, opts.AggPubKey, opts.Msg, opts.HasMsg, opts.ExtraIn)
}

func nonceHash(rnd []byte, pk [33]byte, aggpk, msgPrefixed, extraIn []byte, i byte) [32]byte {
	var lenExtra [4]byte
	binary.BigEndian.PutUint32(lenExtra[:], uint32(len(extraIn)))
	return taggedHash("MuSig/nonce",
		rnd,
		[]byte{byte(len(pk))}, pk[:],
		[]byte{byte(len(aggpk))}, aggpk,
		msgPrefixed,
		lenExtra[:], extraIn,
		[]byte{i})
}

func nonceGenInternal(rand32 [32]byte, sk []byte, pk [33]byte, aggpk, msg []byte, hasMsg bool, extraIn []byte) (*SecNonce, PubNonce, error) {
	rnd := rand32[:]
	if sk != nil {
		x := xorBytes32(sk, taggedHash("MuSig/aux", rand32[:]))
		rnd = x[:]
	}
	var msgPrefixed []byte
	if !hasMsg {
		msgPrefixed = []byte{0x00}
	} else {
		msgPrefixed = make([]byte, 9, 9+len(msg))
		msgPrefixed[0] = 0x01
		binary.BigEndian.PutUint64(msgPrefixed[1:], uint64(len(msg)))
		msgPrefixed = append(msgPrefixed, msg...)
	}
	k1 := scalarFromHash(nonceHash(rnd, pk, aggpk, msgPrefixed, extraIn, 0))
	k2 := scalarFromHash(nonceHash(rnd, pk, aggpk, msgPrefixed, extraIn, 1))
	if k1.IsZero() || k2.IsZero() {
		return nil, PubNonce{}, errors.New("musig2: derived nonce is zero")
	}
	var pub PubNonce
	r1, r2 := cbytes(baseMul(&k1)), cbytes(baseMul(&k2))
	copy(pub[:33], r1[:])
	copy(pub[33:], r2[:])
	sec := new(SecNonce)
	b1, b2 := k1.Bytes(), k2.Bytes()
	copy(sec[0:32], b1[:])
	copy(sec[32:64], b2[:])
	copy(sec[64:], pk[:])
	return sec, pub, nil
}

// NonceAgg implements BIP 327 NonceAgg. An invalid public nonce yields an
// *InvalidContributionError naming its index.
func NonceAgg(pubnonces []PubNonce) (AggNonce, error) {
	var agg AggNonce
	for j := 0; j < 2; j++ {
		R := infinity
		for i := range pubnonces {
			Rij, ok := cpoint(pubnonces[i][j*33 : (j+1)*33])
			if !ok {
				return AggNonce{}, &InvalidContributionError{Signer: i, Contrib: "pubnonce"}
			}
			R = pointAdd(R, Rij)
		}
		b := cbytesExt(R)
		copy(agg[j*33:], b[:])
	}
	return agg, nil
}
