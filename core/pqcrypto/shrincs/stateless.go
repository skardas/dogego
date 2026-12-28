// SPDX-License-Identifier: MIT

package shrincs

import "encoding/binary"

// Stateless (SLH-DSA-like) parameters.
const (
	layers        = 5
	xmssHeight    = 9
	xmssLeaves    = 1 << xmssHeight
	xmssSigBytes  = wotsTwBytes + 16*xmssHeight // 704
	forsHeight    = 13
	forsLeaves    = 1 << forsHeight
	forsCount     = 10
	forsDigest    = 17                                // ceil(10*13/8)
	forsSigBytes  = 16 * forsCount * (forsHeight + 1) // 2240
	treeIndexBits = xmssHeight * (layers - 1)         // 36
	sphxSigBytes  = 16 + forsSigBytes + layers*xmssSigBytes
)

// ---- XMSS (one hypertree layer) ----

// xmssSign signs m with leaf kp of tree (layer, tree), writing the WOTS-TW
// signature and authentication path to dst, and returns the tree root.
func (t *tweak) xmssSign(dst []byte, m *node, skSeed *node, layer uint8, tree uint64, kp uint32) node {
	level := make([]node, xmssLeaves)
	parallelFor(xmssLeaves, t, func(lo, hi int, t *tweak) {
		for i := lo; i < hi; i++ {
			level[i] = t.wotsTwPkGen(skSeed, layer, tree, uint32(i))
		}
	})
	t.wotsTwSign(dst, m, skSeed, layer, tree, kp)
	return t.merkleAuth(dst[wotsTwBytes:], level, kp, func(h, i uint32) address {
		return mkAddr(layer, tree, adrsXmssTree, 0, h, i)
	})
}

// merkleAuth reduces a full level of leaves to its root, writing the
// authentication path of leaf idx to dst. addr(h, i) gives the address of the
// parent at height h and index i within the level.
func (t *tweak) merkleAuth(dst []byte, level []node, idx uint32, addr func(h, i uint32) address) node {
	for h := uint32(1); len(level) > 1; h++ {
		copy(dst[(h-1)*16:], level[idx^1][:])
		next := level[:len(level)/2]
		for i := range next {
			a := addr(h, uint32(i))
			next[i] = t.h2(&a, &level[2*i], &level[2*i+1])
		}
		level = next
		idx >>= 1
	}
	return level[0]
}

// xmssRoot computes the root of an XMSS tree (used for sl_root at key generation).
func (t *tweak) xmssRoot(skSeed *node, layer uint8, tree uint64) node {
	var scratch [xmssSigBytes]byte
	var zero node
	return t.xmssSign(scratch[:], &zero, skSeed, layer, tree, 0)
}

// xmssPkFromSig requires len(sig) >= xmssSigBytes.
func (t *tweak) xmssPkFromSig(sig []byte, m *node, layer uint8, tree uint64, kp uint32) node {
	n := t.wotsTwPkFromSig(sig, m, layer, tree, kp)
	auth := sig[wotsTwBytes:]
	for k := uint32(0); k < xmssHeight; k++ {
		var sib node
		copy(sib[:], auth[k*16:])
		a := mkAddr(layer, tree, adrsXmssTree, 0, k+1, kp>>(k+1))
		if (kp>>k)&1 == 1 {
			n = t.h2(&a, &sib, &n)
		} else {
			n = t.h2(&a, &n, &sib)
		}
	}
	return n
}

// ---- FORS ----

func forsIndices(d []byte) (idx [forsCount]uint32) {
	for i := 0; i < forsCount; i++ {
		var v uint32
		for bit := i * forsHeight; bit < (i+1)*forsHeight; bit++ {
			v = v<<1 | uint32(d[bit/8]>>(7-bit%8))&1
		}
		idx[i] = v
	}
	return idx
}

func forsAddr(tree uint64, kp, h, i uint32) address {
	return mkAddr(0, tree, adrsForsTree, kp, h, i)
}

// forsSign writes the FORS signature of digest d to dst and returns the FORS public key.
func (t *tweak) forsSign(dst []byte, d []byte, skSeed *node, tree uint64, kp uint32) node {
	idx := forsIndices(d)
	var roots [forsCount * 16]byte
	level := make([]node, forsLeaves)
	for i := uint32(0); i < forsCount; i++ {
		base := i * forsLeaves
		parallelFor(forsLeaves, t, func(lo, hi int, t *tweak) {
			for j := lo; j < hi; j++ {
				pa := mkAddr(0, tree, adrsForsPrf, kp, 0, base+uint32(j))
				sk := t.h1(&pa, skSeed)
				la := forsAddr(tree, kp, 0, base+uint32(j))
				level[j] = t.h1(&la, &sk)
			}
		})
		off := i * 16 * (forsHeight + 1)
		pa := mkAddr(0, tree, adrsForsPrf, kp, 0, base+idx[i])
		sk := t.h1(&pa, skSeed)
		copy(dst[off:], sk[:])
		root := t.merkleAuth(dst[off+16:], level, idx[i], func(h, n uint32) address {
			return forsAddr(tree, kp, h, i<<(forsHeight-h)+n)
		})
		copy(roots[i*16:], root[:])
	}
	a := mkAddr(0, tree, adrsForsRoots, kp, 0, 0)
	return t.hl(&a, roots[:])
}

// forsPkFromSig requires len(sig) >= forsSigBytes.
func (t *tweak) forsPkFromSig(sig []byte, d []byte, tree uint64, kp uint32) node {
	idx := forsIndices(d)
	var roots [forsCount * 16]byte
	for i := uint32(0); i < forsCount; i++ {
		off := i * 16 * (forsHeight + 1)
		pos := i<<forsHeight | idx[i]
		var n node
		copy(n[:], sig[off:])
		la := forsAddr(tree, kp, 0, pos)
		n = t.h1(&la, &n)
		for j := uint32(0); j < forsHeight; j++ {
			var sib node
			copy(sib[:], sig[off+16*(j+1):])
			a := forsAddr(tree, kp, j+1, pos>>(j+1))
			if (pos>>j)&1 == 1 {
				n = t.h2(&a, &sib, &n)
			} else {
				n = t.h2(&a, &n, &sib)
			}
		}
		copy(roots[i*16:], n[:])
	}
	a := mkAddr(0, tree, adrsForsRoots, kp, 0, 0)
	return t.hl(&a, roots[:])
}

// ---- SLH-DSA wrapper ----

// splitDigest extracts the FORS digest, bottom-layer tree index and FORS keypair index.
func splitDigest(d *[32]byte) (fors []byte, tree uint64, kp uint32) {
	var b [8]byte
	copy(b[3:], d[forsDigest:forsDigest+5])
	tree = binary.BigEndian.Uint64(b[:]) & (1<<treeIndexBits - 1)
	kp = uint32(binary.BigEndian.Uint16(d[forsDigest+5:forsDigest+7])) & (xmssLeaves - 1)
	return d[:forsDigest], tree, kp
}

// sphxSign writes R || FORS || hypertree (sphxSigBytes) to dst.
func (t *tweak) sphxSign(dst []byte, r *node, digest *[32]byte, skSeed *node) {
	copy(dst, r[:])
	fd, tree, kp := splitDigest(digest)
	root := t.forsSign(dst[16:], fd, skSeed, tree, kp)
	off := 16 + forsSigBytes
	for layer := uint8(0); layer < layers; layer++ {
		root = t.xmssSign(dst[off:], &root, skSeed, layer, tree, kp)
		off += xmssSigBytes
		kp = uint32(tree & (xmssLeaves - 1))
		tree >>= xmssHeight
	}
}

// sphxRoot recovers the hypertree root from sig (len >= sphxSigBytes-16, after R).
func (t *tweak) sphxRoot(sig []byte, digest *[32]byte) node {
	fd, tree, kp := splitDigest(digest)
	root := t.forsPkFromSig(sig, fd, tree, kp)
	off := forsSigBytes
	for layer := uint8(0); layer < layers; layer++ {
		root = t.xmssPkFromSig(sig[off:], &root, layer, tree, kp)
		off += xmssSigBytes
		kp = uint32(tree & (xmssLeaves - 1))
		tree >>= xmssHeight
	}
	return root
}
