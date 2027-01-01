// SPDX-License-Identifier: MIT

package node

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"sync"

	"dogego/bloom"
)

// rollingBloom is a port of Dogecoin Core's CRollingBloomFilter (bloom.cpp,
// e979efe06). It remembers roughly the last nElements inserted keys with the
// given false positive rate. Core uses it for recentRejects (120000, 1e-6)
// and for each peer's filterInventoryKnown (50000, 1e-6).
type rollingBloom struct {
	mu                     sync.Mutex
	nEntriesPerGeneration  uint32
	nEntriesThisGeneration uint32
	nGeneration            uint32
	nHashFuncs             int
	nTweak                 uint32
	data                   []uint64
}

func newRollingBloom(nElements uint32, fpRate float64) *rollingBloom {
	logFpRate := math.Log(fpRate)
	// Core: nHashFuncs = max(1, min(round(logFpRate / log(0.5)), 50)).
	n := int(math.Round(logFpRate / math.Log(0.5)))
	if n > 50 {
		n = 50
	}
	if n < 1 {
		n = 1
	}
	r := &rollingBloom{nHashFuncs: n, nEntriesPerGeneration: (nElements + 1) / 2}
	nMaxElements := r.nEntriesPerGeneration * 3
	nFilterBits := uint32(math.Ceil(-1.0 * float64(n) * float64(nMaxElements) / math.Log(1.0-math.Exp(logFpRate/float64(n)))))
	r.data = make([]uint64, ((nFilterBits+63)/64)<<1)
	r.resetLocked()
	return r
}

func rollingBloomHash(n int, tweak uint32, key []byte) uint32 {
	return bloom.MurmurHash3(uint32(n)*0xFBA4C795+tweak, key)
}

func (r *rollingBloom) resetLocked() {
	var b [4]byte
	_, _ = rand.Read(b[:])
	r.nTweak = binary.LittleEndian.Uint32(b[:])
	r.nEntriesThisGeneration = 0
	r.nGeneration = 1
	for i := range r.data {
		r.data[i] = 0
	}
}

// Reset forgets every key (Core CRollingBloomFilter::reset).
func (r *rollingBloom) Reset() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.resetLocked()
	r.mu.Unlock()
}

// Insert adds key (Core CRollingBloomFilter::insert).
func (r *rollingBloom) Insert(key []byte) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nEntriesThisGeneration == r.nEntriesPerGeneration {
		r.nEntriesThisGeneration = 0
		r.nGeneration++
		if r.nGeneration == 4 {
			r.nGeneration = 1
		}
		mask1 := -uint64(r.nGeneration & 1)
		mask2 := -uint64(r.nGeneration >> 1)
		// Wipe old entries that used this generation number.
		for p := 0; p < len(r.data); p += 2 {
			p1, p2 := r.data[p], r.data[p+1]
			mask := (p1 ^ mask1) | (p2 ^ mask2)
			r.data[p] = p1 & mask
			r.data[p+1] = p2 & mask
		}
	}
	r.nEntriesThisGeneration++
	size := uint32(len(r.data))
	for n := 0; n < r.nHashFuncs; n++ {
		h := rollingBloomHash(n, r.nTweak, key)
		bit := h & 0x3F
		pos := (h >> 6) % size
		lo, hi := pos&^1, pos|1
		r.data[lo] = (r.data[lo] &^ (uint64(1) << bit)) | uint64(r.nGeneration&1)<<bit
		r.data[hi] = (r.data[hi] &^ (uint64(1) << bit)) | uint64(r.nGeneration>>1)<<bit
	}
}

// Contains reports whether key was inserted (with the filter's false
// positive rate; Core CRollingBloomFilter::contains).
func (r *rollingBloom) Contains(key []byte) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	size := uint32(len(r.data))
	for n := 0; n < r.nHashFuncs; n++ {
		h := rollingBloomHash(n, r.nTweak, key)
		bit := h & 0x3F
		pos := (h >> 6) % size
		if ((r.data[pos&^1]|r.data[pos|1])>>bit)&1 == 0 {
			return false
		}
	}
	return true
}

// InsertHash and ContainsHash take a txid in wire (little-endian) order,
// which is the byte order of Core's uint256.
func (r *rollingBloom) InsertHash(h [32]byte) { r.Insert(h[:]) }

func (r *rollingBloom) ContainsHash(h [32]byte) bool { return r.Contains(h[:]) }
