// SPDX-License-Identifier: MIT

package shrincs

const (
	wotsW       = 16 // 4-bit chains
	wotsMax     = wotsW - 1
	wotsTwLen1  = 32
	wotsTwLen   = 35 // 32 message digits + 3 checksum digits
	wotsTwBytes = wotsTwLen * 16
	wotsCLen    = 32
	wotsCBytes  = wotsCLen * 16
	wotsCSum    = 240 // WOTS_C_CONSTANT_SUM
	wotsTwCsMax = wotsTwLen1 * wotsMax
)

// nibble returns the i-th 4-bit digit of b, most significant nibble first.
func nibble(b []byte, i int) uint8 {
	return (b[i/2] >> (4 * uint(1-i%2))) & 15
}

// chain iterates a Winternitz chain from start to stop. For WOTS-TW typ is
// adrsWotsTwHash and kp the keypair index; for WOTS+C typ is adrsWotsCHash and kp is 0.
func (t *tweak) chain(n node, start, stop uint8, height uint8, index uint64, typ uint8, kp, ci uint32) node {
	for j := start; j < stop; j++ {
		a := mkAddr(height, index, typ, kp, ci, uint32(j))
		n = t.h1(&a, &n)
	}
	return n
}

// ---- WOTS-TW (stateless path) ----

func wotsTwDigits(m *node) (d [wotsTwLen]uint8) {
	sum := 0
	for i := 0; i < wotsTwLen1; i++ {
		d[i] = nibble(m[:], i)
		sum += int(d[i])
	}
	cs := wotsTwCsMax - sum
	d[32] = uint8(cs>>8) & 15
	d[33] = uint8(cs>>4) & 15
	d[34] = uint8(cs) & 15
	return d
}

func (t *tweak) wotsTwSecret(skSeed *node, layer uint8, tree uint64, kp, i uint32) node {
	a := mkAddr(layer, tree, adrsWotsTwPrf, kp, i, 0)
	return t.h1(&a, skSeed)
}

func (t *tweak) wotsTwPkGen(skSeed *node, layer uint8, tree uint64, kp uint32) node {
	var tips [wotsTwBytes]byte
	for i := uint32(0); i < wotsTwLen; i++ {
		n := t.chain(t.wotsTwSecret(skSeed, layer, tree, kp, i), 0, wotsMax, layer, tree, adrsWotsTwHash, kp, i)
		copy(tips[i*16:], n[:])
	}
	a := mkAddr(layer, tree, adrsWotsTwPk, kp, 0, 0)
	return t.hl(&a, tips[:])
}

func (t *tweak) wotsTwSign(dst []byte, m *node, skSeed *node, layer uint8, tree uint64, kp uint32) {
	d := wotsTwDigits(m)
	for i := uint32(0); i < wotsTwLen; i++ {
		n := t.chain(t.wotsTwSecret(skSeed, layer, tree, kp, i), 0, d[i], layer, tree, adrsWotsTwHash, kp, i)
		copy(dst[i*16:], n[:])
	}
}

// wotsTwPkFromSig requires len(sig) >= wotsTwBytes.
func (t *tweak) wotsTwPkFromSig(sig []byte, m *node, layer uint8, tree uint64, kp uint32) node {
	d := wotsTwDigits(m)
	var tips [wotsTwBytes]byte
	for i := uint32(0); i < wotsTwLen; i++ {
		var n node
		copy(n[:], sig[i*16:])
		n = t.chain(n, d[i], wotsMax, layer, tree, adrsWotsTwHash, kp, i)
		copy(tips[i*16:], n[:])
	}
	a := mkAddr(layer, tree, adrsWotsTwPk, kp, 0, 0)
	return t.hl(&a, tips[:])
}

// ---- WOTS+C (stateful path) ----

func (t *tweak) wotsCSecret(skSeed *node, height uint8, index uint64, s Structure, i uint32) node {
	a := mkAddr(height, index, adrsWotsCPrf, uint32(s.Shape)<<24|uint32(s.Depth)<<16, i, 0)
	return t.h1(&a, skSeed)
}

func (t *tweak) wotsCPkGen(skSeed *node, height uint8, index uint64, s Structure) node {
	var tips [wotsCBytes]byte
	for i := uint32(0); i < wotsCLen; i++ {
		n := t.chain(t.wotsCSecret(skSeed, height, index, s, i), 0, wotsMax, height, index, adrsWotsCHash, 0, i)
		copy(tips[i*16:], n[:])
	}
	a := mkAddr(height, index, adrsWotsCPk, 0, 0, 0)
	return t.hl(&a, tips[:])
}

// wotsCDigits maps (digest, counter) to chain digits; ok is false unless they sum to wotsCSum.
func (t *tweak) wotsCDigits(digest *[32]byte, height uint8, index uint64, counter uint16) (d [wotsCLen]uint8, ok bool) {
	h := t.grind(height, index, digest, counter)
	sum := 0
	for i := 0; i < wotsCLen; i++ {
		d[i] = nibble(h[:], i)
		sum += int(d[i])
	}
	return d, sum == wotsCSum
}

// wotsCSign writes counter(2) || 32 chain values into dst (len >= 2+wotsCBytes).
func (t *tweak) wotsCSign(dst []byte, digest *[32]byte, skSeed *node, height uint8, index uint64, s Structure) error {
	for c := 0; c < 1<<16; c++ {
		d, ok := t.wotsCDigits(digest, height, index, uint16(c))
		if !ok {
			continue
		}
		dst[0], dst[1] = byte(c>>8), byte(c)
		for i := uint32(0); i < wotsCLen; i++ {
			n := t.chain(t.wotsCSecret(skSeed, height, index, s, i), 0, d[i], height, index, adrsWotsCHash, 0, i)
			copy(dst[2+i*16:], n[:])
		}
		return nil
	}
	return ErrGrindExhausted
}

// wotsCPkFromSig requires len(sig) >= 2+wotsCBytes.
func (t *tweak) wotsCPkFromSig(sig []byte, digest *[32]byte, height uint8, index uint64) (node, bool) {
	d, ok := t.wotsCDigits(digest, height, index, uint16(sig[0])<<8|uint16(sig[1]))
	if !ok {
		return node{}, false
	}
	var tips [wotsCBytes]byte
	for i := uint32(0); i < wotsCLen; i++ {
		var n node
		copy(n[:], sig[2+i*16:])
		n = t.chain(n, d[i], wotsMax, height, index, adrsWotsCHash, 0, i)
		copy(tips[i*16:], n[:])
	}
	a := mkAddr(height, index, adrsWotsCPk, 0, 0, 0)
	return t.hl(&a, tips[:]), true
}
