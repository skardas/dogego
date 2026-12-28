// SPDX-License-Identifier: MIT

package shrincs

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// SegwitP2MRContext is the context string the Dogecoin prototype pins for
// SHRINCS in SegWit P2MR (suite 0x04) and PMKB. Sign*/Verify without an
// explicit context use it.
const SegwitP2MRContext = "dogecoin/segwit-p2mr/v1"

// SignatureSize returns the exact signature length implied by an indicator byte.
func SignatureSize(indicator byte) int {
	if indicator == StatelessIndicator {
		return StatelessSignatureSize
	}
	depth := fxmssHeight - int(indicator)
	return 17 + indexWidth(depth) + 2 + wotsCBytes + 16*depth
}

// IsStateful reports whether the indicator byte denotes a stateful signature.
func IsStateful(indicator byte) bool { return indicator != StatelessIndicator }

// indexWidth is the leaf-index field width, ceil(min(depth, 64) / 8).
func indexWidth(depth int) int {
	return (min(depth, fxmssIndexBits) + 7) / 8
}

// contextualize returns 0x00 || len(ctx) || ctx || parts...
func contextualize(ctx []byte, parts ...[]byte) []byte {
	n := 2 + len(ctx)
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n)
	b = append(b, 0, byte(len(ctx)))
	b = append(b, ctx...)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func leafBytes(height uint8, index uint64) (l [9]byte) {
	l[0] = height
	binary.BigEndian.PutUint64(l[1:], index)
	return l
}

// hMsg is the outer/inner message hash shared by H_msg_sf and H_msg_sl:
// SHA-256(R || pk_seed || SHA-256(R || pk_seed || root || leaf || m) || suffix).
func hMsg(r, pkSeed, root *node, leaf []byte, m []byte, suffix []byte) (d [32]byte) {
	h := sha256.New()
	h.Write(r[:])
	h.Write(pkSeed[:])
	h.Write(root[:])
	h.Write(leaf)
	h.Write(m)
	var inner [32]byte
	h.Sum(inner[:0])
	h.Reset()
	h.Write(r[:])
	h.Write(pkSeed[:])
	h.Write(inner[:])
	h.Write(suffix)
	h.Sum(d[:0])
	return d
}

func hmac16(key []byte, parts ...[]byte) (n node) {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	var s [32]byte
	m.Sum(s[:0])
	return trunc(s)
}

// SignStateful signs msg on the stateful (FXMSS) path with the leaf selected by
// counter, under SegwitP2MRContext.
//
// SECURITY: a counter must never be used for two different messages. This
// method refuses a counter the same in-memory key has already used
// (ErrCounterReused), but it cannot know about signatures made by other
// processes or before a restart: persisting the counter is the caller's job.
// Use StatefulSigner for a helper that reserves and persists counters.
// ErrStateExhausted is returned once counter >= Structure().Capacity(); the
// caller should then sign statelessly.
func (sk *PrivateKey) SignStateful(msg [32]byte, counter uint64) ([]byte, error) {
	return sk.SignStatefulContext([]byte(SegwitP2MRContext), msg, counter)
}

// SignStatefulContext is SignStateful with an explicit context (at most 255 bytes).
func (sk *PrivateKey) SignStatefulContext(ctx []byte, msg [32]byte, counter uint64) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, ErrContextTooLong
	}
	index, depth, ok := sk.structure.Leaf(counter)
	if !ok {
		return nil, ErrStateExhausted
	}
	sk.mu.Lock()
	if _, dup := sk.used[counter]; dup {
		sk.mu.Unlock()
		return nil, ErrCounterReused
	}
	if sk.used == nil {
		sk.used = make(map[uint64]struct{})
	}
	sk.used[counter] = struct{}{}
	sk.mu.Unlock()
	return sk.signLeaf(ctx, msg, index, depth)
}

func (sk *PrivateKey) signLeaf(ctx []byte, msg [32]byte, index uint64, depth uint8) ([]byte, error) {
	height := uint8(fxmssHeight - int(depth))
	leaf := leafBytes(height, index)
	bound := contextualize(ctx, sk.slRoot[:], msg[:])

	var key [64]byte
	copy(key[:16], sk.skPrf[:])
	for i := 16; i < 64; i++ {
		key[i] = 0xff
	}
	r := hmac16(key[:], sk.pkSeed[:], leaf[:], bound)
	digest := hMsg(&r, &sk.pkSeed, &sk.sfRoot, leaf[:], bound, leaf[:])

	w := indexWidth(int(depth))
	sig := make([]byte, SignatureSize(height))
	sig[0] = height
	copy(sig[1:17], r[:])
	var ib [8]byte
	binary.BigEndian.PutUint64(ib[:], index)
	copy(sig[17:17+w], ib[8-w:])
	off := 17 + w

	t := newTweak(&sk.pkSeed)
	s := sk.structure
	if err := t.wotsCSign(sig[off:], &digest, &sk.skSeed, height, index, s); err != nil {
		return nil, err
	}
	off += 2 + wotsCBytes
	for level := 0; level < int(depth); level++ {
		sib := sk.fxmssNode((index>>uint(level))^1, int(depth)-level)
		copy(sig[off:], sib[:])
		off += 16
	}
	return sig, nil
}

// SignStateless signs msg on the stateless (SLH-DSA) path under SegwitP2MRContext.
// With optRand == nil the signature is deterministic (opt_rand = pk_seed, as in
// the reference); otherwise optRand must be 16 bytes (hedged variant).
// Stateless signing is safe to repeat and needs no state, but it is slower
// and the signature is 5,777 bytes.
func (sk *PrivateKey) SignStateless(msg [32]byte, optRand []byte) ([]byte, error) {
	return sk.SignStatelessContext([]byte(SegwitP2MRContext), msg, optRand)
}

// SignStatelessContext is SignStateless with an explicit context (at most 255 bytes).
func (sk *PrivateKey) SignStatelessContext(ctx []byte, msg [32]byte, optRand []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, ErrContextTooLong
	}
	if optRand == nil {
		optRand = sk.pkSeed[:]
	} else if len(optRand) != 16 {
		return nil, ErrInvalidRandomness
	}
	cmsg := contextualize(ctx, sk.sfRoot[:], msg[:])
	r := hmac16(sk.skPrf[:], optRand, cmsg)
	digest := hMsg(&r, &sk.pkSeed, &sk.slRoot, nil, cmsg, make([]byte, 4))
	sig := make([]byte, StatelessSignatureSize)
	sig[0] = StatelessIndicator
	t := newTweak(&sk.pkSeed)
	t.sphxSign(sig[1:], &r, &digest, &sk.skSeed)
	return sig, nil
}
