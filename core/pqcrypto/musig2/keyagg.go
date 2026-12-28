// SPDX-License-Identifier: MIT

package musig2

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// NoSigner is the Signer value of an InvalidContributionError that blames the
// aggregator (e.g. an invalid aggregate nonce) instead of an indexed signer.
const NoSigner = -1

// InvalidContributionError reports a misbehaving participant, mirroring the
// BIP 327 reference implementation. Contrib is one of "pubkey", "pubnonce",
// "aggnonce", "aggothernonce" or "psig".
type InvalidContributionError struct {
	Signer  int
	Contrib string
}

func (e *InvalidContributionError) Error() string {
	if e.Signer == NoSigner {
		return fmt.Sprintf("musig2: invalid contribution %q", e.Contrib)
	}
	return fmt.Sprintf("musig2: invalid contribution %q from signer %d", e.Contrib, e.Signer)
}

// Value errors with the exact messages used by the BIP 327 reference code.
var (
	ErrTweakRange       = errors.New("The tweak must be less than n.")
	ErrTweakInfinity    = errors.New("The result of tweaking cannot be infinity.")
	ErrSignerNotInList  = errors.New("The signer's pubkey must be included in the list of pubkeys.")
	ErrSecNonce1Range   = errors.New("first secnonce value is out of range.")
	ErrSecNonce2Range   = errors.New("second secnonce value is out of range.")
	ErrSecKeyRange      = errors.New("secret key value is out of range.")
	ErrPubKeyMismatch   = errors.New("Public key does not match nonce_gen argument")
	ErrTweakLenMismatch = errors.New("The `tweaks` and `is_xonly` arrays must have the same length.")
	ErrNonceLenMismatch = errors.New("The `pubnonces` and `pubkeys` arrays must have the same length.")
	ErrNoPubKeys        = errors.New("musig2: at least one public key is required")
	ErrAggInfinity      = errors.New("musig2: aggregate key is the point at infinity")
)

// KeyAggContext is the BIP 327 KeyAgg Context (Q, gacc, tacc) plus the
// key list it was derived from.
type KeyAggContext struct {
	q       point
	gacc    secp.ModNScalar
	tacc    secp.ModNScalar
	pubkeys [][33]byte
	pk2     [33]byte
	l       [32]byte // HashKeys(pubkeys)
}

// KeySort sorts compressed public keys lexicographically (BIP 327 KeySort).
// The input slice is not modified.
func KeySort(pubkeys [][33]byte) [][33]byte {
	out := append([][33]byte(nil), pubkeys...)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}

func hashKeys(pubkeys [][33]byte) [32]byte {
	parts := make([][]byte, len(pubkeys))
	for i := range pubkeys {
		parts[i] = pubkeys[i][:]
	}
	return taggedHash("KeyAgg list", parts...)
}

func getSecondKey(pubkeys [][33]byte) [33]byte {
	for j := 1; j < len(pubkeys); j++ {
		if pubkeys[j] != pubkeys[0] {
			return pubkeys[j]
		}
	}
	return [33]byte{}
}

func keyAggCoeffInternal(l [32]byte, pk, pk2 [33]byte) secp.ModNScalar {
	if pk == pk2 {
		var one secp.ModNScalar
		one.SetInt(1)
		return one
	}
	return scalarFromHash(taggedHash("KeyAgg coefficient", l[:], pk[:]))
}

// KeyAgg performs untweaked BIP 327 key aggregation over compressed keys in
// the order given (callers that want order independence must KeySort first).
// The second distinct key gets coefficient 1; with a single key (or all keys
// equal) every coefficient is the hash value. An invalid key yields an
// *InvalidContributionError naming its index.
func KeyAgg(pubkeys [][33]byte) (aggXOnly [32]byte, ctx *KeyAggContext, err error) {
	if len(pubkeys) == 0 {
		return aggXOnly, nil, ErrNoPubKeys
	}
	keys := append([][33]byte(nil), pubkeys...)
	pk2 := getSecondKey(keys)
	l := hashKeys(keys)
	q := infinity
	for i := range keys {
		P, ok := cpoint(keys[i][:])
		if !ok {
			return aggXOnly, nil, &InvalidContributionError{Signer: i, Contrib: "pubkey"}
		}
		a := keyAggCoeffInternal(l, keys[i], pk2)
		q = pointAdd(q, pointMul(P, &a))
	}
	if q.inf {
		// Negligible probability; cannot be forced without breaking the hash.
		return aggXOnly, nil, ErrAggInfinity
	}
	ctx = &KeyAggContext{q: q, pubkeys: keys, pk2: pk2, l: l}
	ctx.gacc.SetInt(1)
	return xbytes(q), ctx, nil
}

// XOnly returns the x-only aggregate (possibly tweaked) public key.
func (c *KeyAggContext) XOnly() [32]byte { return xbytes(c.q) }

// PlainPubKey returns the 33-byte compressed aggregate public key.
func (c *KeyAggContext) PlainPubKey() [33]byte { return cbytes(c.q) }

// PubKeys returns a copy of the key list the context was built from.
func (c *KeyAggContext) PubKeys() [][33]byte { return append([][33]byte(nil), c.pubkeys...) }

// Coefficient returns the KeyAgg coefficient of pk within this key list.
func (c *KeyAggContext) Coefficient(pk [33]byte) [32]byte {
	a := keyAggCoeffInternal(c.l, pk, c.pk2)
	return a.Bytes()
}

func (c *KeyAggContext) clone() *KeyAggContext {
	n := *c
	n.pubkeys = append([][33]byte(nil), c.pubkeys...)
	return &n
}

// ApplyTweak returns a new context with a plain (isXOnly=false) or x-only
// (isXOnly=true, BIP 341 style) tweak applied (BIP 327 ApplyTweak).
func (c *KeyAggContext) ApplyTweak(tweak [32]byte, isXOnly bool) (*KeyAggContext, error) {
	var g secp.ModNScalar
	g.SetInt(1)
	if isXOnly && !hasEvenY(c.q) {
		g.Negate()
	}
	t, ok := scalarFromBytesChecked(tweak[:])
	if !ok {
		return nil, ErrTweakRange
	}
	q := pointAdd(pointMul(c.q, &g), baseMul(&t))
	if q.inf {
		return nil, ErrTweakInfinity
	}
	n := c.clone()
	n.q = q
	n.gacc.Mul2(&g, &c.gacc)
	var gt secp.ModNScalar
	gt.Mul2(&g, &c.tacc)
	n.tacc.Add2(&t, &gt)
	return n, nil
}

// KeyAggAndTweak runs KeyAgg followed by the given tweaks.
func KeyAggAndTweak(pubkeys [][33]byte, tweaks [][32]byte, isXOnly []bool) (*KeyAggContext, error) {
	if len(tweaks) != len(isXOnly) {
		return nil, ErrTweakLenMismatch
	}
	_, ctx, err := KeyAgg(pubkeys)
	if err != nil {
		return nil, err
	}
	for i := range tweaks {
		if ctx, err = ctx.ApplyTweak(tweaks[i], isXOnly[i]); err != nil {
			return nil, err
		}
	}
	return ctx, nil
}
