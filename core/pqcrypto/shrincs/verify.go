// SPDX-License-Identifier: MIT

package shrincs

import (
	"crypto/subtle"
	"encoding/binary"
)

// Verify reports whether sig is a valid stateful or stateless SHRINCS signature
// on msg under pk with SegwitP2MRContext, matching VerifyShrincs of the
// Dogecoin prototype. It rejects any public key that is not 48 bytes and any
// signature whose length differs from SignatureSize(sig[0]) (so trailing bytes
// are rejected). It never panics.
func Verify(pk []byte, sig []byte, msg [32]byte) bool {
	return VerifyContext([]byte(SegwitP2MRContext), pk, sig, msg)
}

// VerifyContext is Verify with an explicit context (at most 255 bytes).
func VerifyContext(ctx []byte, pk []byte, sig []byte, msg [32]byte) bool {
	if len(ctx) > 255 || len(pk) != PublicKeySize || len(sig) == 0 || len(sig) != SignatureSize(sig[0]) {
		return false
	}
	var pkSeed, slRoot, sfRoot, r node
	copy(pkSeed[:], pk[0:16])
	copy(slRoot[:], pk[16:32])
	copy(sfRoot[:], pk[32:48])
	copy(r[:], sig[1:17])
	t := newTweak(&pkSeed)

	if sig[0] == StatelessIndicator {
		cmsg := contextualize(ctx, sfRoot[:], msg[:])
		digest := hMsg(&r, &pkSeed, &slRoot, nil, cmsg, make([]byte, 4))
		root := t.sphxRoot(sig[17:], &digest)
		return subtle.ConstantTimeCompare(root[:], slRoot[:]) == 1
	}

	height := sig[0]
	depth := fxmssHeight - int(height)
	w := indexWidth(depth)
	var ib [8]byte
	copy(ib[8-w:], sig[17:17+w])
	index := binary.BigEndian.Uint64(ib[:])
	if depth < fxmssIndexBits && index>>uint(depth) != 0 {
		return false
	}
	leaf := leafBytes(height, index)
	bound := contextualize(ctx, slRoot[:], msg[:])
	digest := hMsg(&r, &pkSeed, &sfRoot, leaf[:], bound, leaf[:])

	body := sig[17+w:]
	n, ok := t.wotsCPkFromSig(body, &digest, height, index)
	if !ok {
		return false
	}
	auth := body[2+wotsCBytes:]
	for level := 0; level < depth; level++ {
		var sib node
		copy(sib[:], auth[level*16:])
		anc := index >> uint(level)
		a := mkAddr(height+uint8(level)+1, anc>>1, adrsFxmssTree, 0, 0, 0)
		if anc&1 == 0 {
			n = t.h2(&a, &n, &sib)
		} else {
			n = t.h2(&a, &sib, &n)
		}
	}
	return subtle.ConstantTimeCompare(n[:], sfRoot[:]) == 1
}
