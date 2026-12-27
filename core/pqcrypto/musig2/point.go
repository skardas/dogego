// SPDX-License-Identifier: MIT

// Package musig2 implements BIP 340 Schnorr signatures and BIP 327 MuSig2
// (key aggregation, nonce generation/aggregation, partial signing, partial
// signature verification and aggregation) over secp256k1.
//
// Arithmetic is delegated to github.com/decred/dcrd/dcrec/secp256k1/v4, which
// the module already requires. Verification paths use variable-time
// arithmetic, which is fine for public data. Signing paths also use the
// variable-time scalar multiplication of that library; they are intended for
// wallet and test use and are not hardened against local timing side channels.
package musig2

import (
	"crypto/sha256"
	"sync"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// point is an affine secp256k1 point or the point at infinity.
type point struct {
	j   secp.JacobianPoint // affine (Z = 1, normalized) when !inf
	inf bool
}

var infinity = point{inf: true}

func (p point) toJacobian() secp.JacobianPoint {
	if p.inf {
		return secp.JacobianPoint{} // X=Y=Z=0: decred treats it as infinity
	}
	return p.j
}

func fromJacobian(j *secp.JacobianPoint) point {
	if j.Z.IsZero() || (j.X.IsZero() && j.Y.IsZero()) {
		return infinity
	}
	j.ToAffine()
	if j.X.IsZero() && j.Y.IsZero() {
		return infinity
	}
	return point{j: *j}
}

func pointAdd(a, b point) point {
	if a.inf {
		return b
	}
	if b.inf {
		return a
	}
	ja, jb := a.toJacobian(), b.toJacobian()
	var r secp.JacobianPoint
	secp.AddNonConst(&ja, &jb, &r)
	return fromJacobian(&r)
}

func pointMul(p point, k *secp.ModNScalar) point {
	if p.inf || k.IsZero() {
		return infinity
	}
	jp := p.toJacobian()
	var r secp.JacobianPoint
	secp.ScalarMultNonConst(k, &jp, &r)
	return fromJacobian(&r)
}

func baseMul(k *secp.ModNScalar) point {
	if k.IsZero() {
		return infinity
	}
	var r secp.JacobianPoint
	secp.ScalarBaseMultNonConst(k, &r)
	return fromJacobian(&r)
}

func pointNegate(p point) point {
	if p.inf {
		return p
	}
	q := p
	q.j.Y.Negate(1).Normalize()
	return q
}

func pointEqual(a, b point) bool {
	if a.inf || b.inf {
		return a.inf == b.inf
	}
	return a.j.X.Equals(&b.j.X) && a.j.Y.Equals(&b.j.Y)
}

func hasEvenY(p point) bool { return !p.j.Y.IsOdd() }

func xbytes(p point) [32]byte { return *p.j.X.Bytes() }

func cbytes(p point) [33]byte {
	var out [33]byte
	out[0] = 0x02
	if p.j.Y.IsOdd() {
		out[0] = 0x03
	}
	x := p.j.X.Bytes()
	copy(out[1:], x[:])
	return out
}

func cbytesExt(p point) [33]byte {
	if p.inf {
		return [33]byte{}
	}
	return cbytes(p)
}

// liftX implements BIP 340 lift_x: the point with the given X and even Y.
func liftX(b []byte) (point, bool) {
	if len(b) != 32 {
		return infinity, false
	}
	var x, y secp.FieldVal
	if overflow := x.SetByteSlice(b); overflow {
		return infinity, false
	}
	if !secp.DecompressY(&x, false, &y) {
		return infinity, false
	}
	y.Normalize()
	var one secp.FieldVal
	one.SetInt(1)
	return point{j: secp.MakeJacobianPoint(&x, &y, &one)}, true
}

// cpoint parses a 33-byte compressed point (BIP 327 cpoint).
func cpoint(b []byte) (point, bool) {
	if len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return infinity, false
	}
	p, ok := liftX(b[1:])
	if !ok {
		return infinity, false
	}
	if b[0] == 0x03 {
		p = pointNegate(p)
	}
	return p, true
}

// cpointExt is cpoint that additionally maps 33 zero bytes to infinity.
func cpointExt(b []byte) (point, bool) {
	if len(b) == 33 {
		allZero := true
		for _, c := range b {
			if c != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return infinity, true
		}
	}
	return cpoint(b)
}

// scalarFromBytesChecked parses a big-endian 32-byte integer and reports
// whether it is < n.
func scalarFromBytesChecked(b []byte) (secp.ModNScalar, bool) {
	var s secp.ModNScalar
	var b32 [32]byte
	copy(b32[:], b)
	overflow := s.SetBytes(&b32)
	return s, overflow == 0
}

// scalarFromHash reduces a 32-byte hash modulo n.
func scalarFromHash(h [32]byte) secp.ModNScalar {
	var s secp.ModNScalar
	s.SetBytes(&h)
	return s
}

var (
	tagMu    sync.Mutex
	tagCache = map[string][32]byte{}
)

func tagPrefix(tag string) [32]byte {
	tagMu.Lock()
	defer tagMu.Unlock()
	if h, ok := tagCache[tag]; ok {
		return h
	}
	h := sha256.Sum256([]byte(tag))
	tagCache[tag] = h
	return h
}

// taggedHash computes SHA256(SHA256(tag) || SHA256(tag) || parts...).
func taggedHash(tag string, parts ...[]byte) [32]byte {
	th := tagPrefix(tag)
	h := sha256.New()
	h.Write(th[:])
	h.Write(th[:])
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func xorBytes32(a []byte, b [32]byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}
