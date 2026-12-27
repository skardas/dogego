// SPDX-License-Identifier: MIT

package shrincs

import (
	"crypto/sha256"
	"encoding/binary"
	"runtime"
	"sync"
)

// node is an n = 16 byte hash value (tree node, chain value or secret preimage).
type node [16]byte

// Address type bytes (SHRINCS v0.2.0 "ADRS type flags").
const (
	adrsWotsTwHash  = 0
	adrsWotsTwPk    = 1
	adrsXmssTree    = 2
	adrsForsTree    = 3
	adrsForsRoots   = 4
	adrsWotsTwPrf   = 5
	adrsForsPrf     = 6
	adrsWotsCHash   = 16
	adrsWotsCPk     = 17
	adrsFxmssTree   = 18
	adrsWotsCPrf    = 21
	adrsWotsCGrind  = 22
	addressSize     = 22
	grindAddrPrefix = 10 // H_grind hashes only the leading 10 address bytes
)

// address is the 22-byte serialized ADRS:
// height(1) || index(8) || type(1) || word1(4) || word2(4) || word3(4), all big-endian.
type address [addressSize]byte

func mkAddr(height uint8, index uint64, typ uint8, w1, w2, w3 uint32) address {
	var a address
	a[0] = height
	binary.BigEndian.PutUint64(a[1:9], index)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], w1)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	return a
}

// tweak evaluates the tweakable hash functions F, H, PRF, T_l and H_grind,
// all of which are SHA-256(pk_seed || 0^48 || ADRS || M) truncated to 16 bytes.
// It keeps a scratch buffer and is therefore not safe for concurrent use;
// copy the value to give each goroutine its own.
type tweak struct {
	buf [64 + addressSize + 32 + 2 + 8]byte
}

func newTweak(pkSeed *node) tweak {
	var t tweak
	copy(t.buf[:16], pkSeed[:])
	return t
}

func trunc(s [32]byte) (n node) {
	copy(n[:], s[:16])
	return n
}

// h1 is F and PRF: a single 16-byte input.
func (t *tweak) h1(a *address, m *node) node {
	copy(t.buf[64:86], a[:])
	copy(t.buf[86:102], m[:])
	return trunc(sha256.Sum256(t.buf[:102]))
}

// h2 is H: two 16-byte children, left then right.
func (t *tweak) h2(a *address, l, r *node) node {
	copy(t.buf[64:86], a[:])
	copy(t.buf[86:102], l[:])
	copy(t.buf[102:118], r[:])
	return trunc(sha256.Sum256(t.buf[:118]))
}

// hl is T_sl, T_sf and T_k: an arbitrary-length concatenation of nodes.
func (t *tweak) hl(a *address, m []byte) node {
	h := sha256.New()
	h.Write(t.buf[:64])
	h.Write(a[:])
	h.Write(m)
	var s [32]byte
	h.Sum(s[:0])
	return trunc(s)
}

// grind is H_grind(pk_seed, ADRS[:10], digest, counter).
func (t *tweak) grind(height uint8, index uint64, digest *[32]byte, counter uint16) node {
	a := mkAddr(height, index, adrsWotsCGrind, 0, 0, 0)
	copy(t.buf[64:74], a[:grindAddrPrefix])
	copy(t.buf[74:106], digest[:])
	clear(t.buf[106:114])
	binary.BigEndian.PutUint16(t.buf[114:116], counter)
	return trunc(sha256.Sum256(t.buf[:116]))
}

// parallelFor runs f over [0, n) split into contiguous chunks, one tweak per worker.
func parallelFor(n int, t *tweak, f func(lo, hi int, t *tweak)) {
	workers := runtime.GOMAXPROCS(0)
	if workers > n/64 {
		workers = n / 64
	}
	if workers <= 1 {
		f(0, n, t)
		return
	}
	var wg sync.WaitGroup
	chunk := (n + workers - 1) / workers
	for lo := 0; lo < n; lo += chunk {
		hi := min(lo+chunk, n)
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			tw := *t
			f(lo, hi, &tw)
		}(lo, hi)
	}
	wg.Wait()
}
