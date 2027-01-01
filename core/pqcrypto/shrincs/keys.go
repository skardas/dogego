// SPDX-License-Identifier: MIT

package shrincs

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
)

// Sizes and limits.
const (
	// PublicKeySize is the size of a SHRINCS public key: pk_seed || sl_root || sf_root.
	PublicKeySize = 48
	// PrivateKeySize is the size of the serialized secret key of the reference
	// implementation: sk_seed || sk_prf || pk_seed || sl_root || shape || depth || sf_root.
	PrivateKeySize = 82
	// SeedSize is the size of the key-generation seed: sk_seed || sk_prf || pk_seed.
	SeedSize = 48
	// MessageSize is the size of the messages this package signs (DogePQ sighashes).
	MessageSize = 32
	// StatelessIndicator is the first signature byte of a stateless signature
	// (FXMSS_HEIGHT). Any other value b is a stateful signature at depth 255-b.
	StatelessIndicator = 255
	// StatelessSignatureSize is the size of every stateless signature.
	StatelessSignatureSize = 1 + sphxSigBytes // 5777
	// MaxBalancedDepth is this implementation's limit on the depth of a balanced
	// FXMSS tree. The specification allows up to 32, but key generation costs
	// 2^depth WOTS+C key generations and this implementation caches the whole tree.
	MaxBalancedDepth = 20

	fxmssHeight = 255
	// fxmssIndexBits is FXMSS_INDEX_BITS of BIP-363: the leaf index field
	// holds at most 32 bits.
	fxmssIndexBits = 32
)

// Errors.
var (
	ErrInvalidSeed       = errors.New("shrincs: seed must be 48 bytes")
	ErrInvalidStructure  = errors.New("shrincs: invalid FXMSS structure")
	ErrInvalidPrivateKey = errors.New("shrincs: malformed private key")
	ErrContextTooLong    = errors.New("shrincs: context longer than 255 bytes")
	ErrInvalidRandomness = errors.New("shrincs: optional randomness must be 16 bytes")
	ErrStateExhausted    = errors.New("shrincs: no stateful leaf left for this counter")
	ErrCounterReused     = errors.New("shrincs: stateful counter already used by this key")
	ErrGrindExhausted    = errors.New("shrincs: WOTS+C grinding exhausted")
)

// Shape selects the FXMSS tree shape.
type Shape uint8

const (
	// Unbalanced is the default "chain" shape: depth d gives d+1 stateful
	// signatures, the k-th (counter k < d) at depth k+1 and the last at depth d.
	Unbalanced Shape = 0
	// Balanced is a full binary tree: depth d gives 2^d signatures, all at depth d.
	Balanced Shape = 1
)

// Structure is the 2-byte FXMSS structure (shape, depth) fixed at key generation.
type Structure struct {
	Shape Shape
	Depth uint8
}

// DefaultStructure is the structure used by GenerateKey: an unbalanced tree
// of depth 8, as used by the Dogecoin segwit-p2mr regtest prototype.
var DefaultStructure = Structure{Shape: Unbalanced, Depth: 8}

// Validate reports whether s is supported (see MaxBalancedDepth).
func (s Structure) Validate() error {
	switch {
	case s.Depth == 0:
		return ErrInvalidStructure
	case s.Shape == Unbalanced:
		return nil
	case s.Shape == Balanced && s.Depth <= MaxBalancedDepth:
		return nil
	}
	return ErrInvalidStructure
}

// Capacity is the number of stateful signatures the structure provides.
func (s Structure) Capacity() uint64 {
	if s.Shape == Unbalanced {
		return uint64(s.Depth) + 1
	}
	return 1 << s.Depth
}

// Leaf maps a state counter to the FXMSS leaf (index, depth) it signs with
// (shrincs_sf_leaf_select). ok is false once the counter is exhausted.
func (s Structure) Leaf(counter uint64) (index uint64, depth uint8, ok bool) {
	if s.Validate() != nil || counter >= s.Capacity() {
		return 0, 0, false
	}
	if s.Shape == Unbalanced {
		if counter == uint64(s.Depth) {
			return 0, s.Depth, true
		}
		return 1, uint8(counter) + 1, true
	}
	return counter, s.Depth, true
}

// PublicKey is a 48-byte SHRINCS public key.
type PublicKey [PublicKeySize]byte

// PrivateKey is a SHRINCS secret key together with cached FXMSS tree nodes.
// It also remembers, in memory only, which stateful counters it has signed
// with and refuses to reuse them; that record is lost when the process exits,
// so durable state must be kept by the caller (see StatefulSigner).
type PrivateKey struct {
	skSeed, skPrf, pkSeed, slRoot, sfRoot node
	structure                             Structure

	// Unbalanced tree: right[k] is leaf (index 1, depth k), left[k] is node
	// (index 0, depth k); left[0] is the root.
	right, left []node
	// Balanced tree: levels[k] holds the 2^k nodes at depth k.
	levels [][]node

	mu   sync.Mutex
	used map[uint64]struct{}
}

// GenerateKey derives a key pair from a 48-byte seed with DefaultStructure.
// The seed must come from a CSPRNG; it is split as sk_seed || sk_prf || pk_seed
// exactly as in shrincs_keygen of the reference implementation.
func GenerateKey(seed []byte) (PublicKey, *PrivateKey, error) {
	return GenerateKeyWithStructure(seed, DefaultStructure)
}

// GenerateKeyWithStructure is GenerateKey with an explicit FXMSS structure.
func GenerateKeyWithStructure(seed []byte, s Structure) (PublicKey, *PrivateKey, error) {
	if len(seed) != SeedSize {
		return PublicKey{}, nil, ErrInvalidSeed
	}
	if err := s.Validate(); err != nil {
		return PublicKey{}, nil, err
	}
	sk := &PrivateKey{structure: s}
	copy(sk.skSeed[:], seed[0:16])
	copy(sk.skPrf[:], seed[16:32])
	copy(sk.pkSeed[:], seed[32:48])
	t := newTweak(&sk.pkSeed)
	sk.slRoot = t.xmssRoot(&sk.skSeed, layers-1, 0)
	sk.sfRoot = sk.buildFxmss()
	return sk.Public(), sk, nil
}

// ParsePrivateKey decodes the 82-byte reference serialization, recomputes the
// roots and checks them against the stored ones.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	s := Structure{Shape: Shape(b[64]), Depth: b[65]}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	pk, sk, err := GenerateKeyWithStructure(b[:48], s)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(pk[16:32], b[48:64]) != 1 || subtle.ConstantTimeCompare(pk[32:48], b[66:82]) != 1 {
		return nil, fmt.Errorf("%w: stored roots do not match the seeds", ErrInvalidPrivateKey)
	}
	return sk, nil
}

// Bytes returns the 82-byte reference serialization of the secret key.
// It does not include the in-memory record of used counters.
func (sk *PrivateKey) Bytes() []byte {
	b := make([]byte, 0, PrivateKeySize)
	b = append(b, sk.skSeed[:]...)
	b = append(b, sk.skPrf[:]...)
	b = append(b, sk.pkSeed[:]...)
	b = append(b, sk.slRoot[:]...)
	b = append(b, byte(sk.structure.Shape), sk.structure.Depth)
	return append(b, sk.sfRoot[:]...)
}

// Public returns the public key pk_seed || sl_root || sf_root.
func (sk *PrivateKey) Public() PublicKey {
	var pk PublicKey
	copy(pk[0:16], sk.pkSeed[:])
	copy(pk[16:32], sk.slRoot[:])
	copy(pk[32:48], sk.sfRoot[:])
	return pk
}

// Structure returns the FXMSS structure of the key.
func (sk *PrivateKey) Structure() Structure { return sk.structure }

// buildFxmss computes and caches the FXMSS tree and returns its root.
func (sk *PrivateKey) buildFxmss() node {
	s := sk.structure
	d := int(s.Depth)
	t := newTweak(&sk.pkSeed)
	if s.Shape == Unbalanced {
		sk.right = make([]node, d+1)
		sk.left = make([]node, d+1)
		parallelFor(d, &t, func(lo, hi int, t *tweak) {
			for k := lo + 1; k <= hi; k++ {
				sk.right[k] = t.wotsCPkGen(&sk.skSeed, uint8(fxmssHeight-k), 1, s)
			}
		})
		sk.left[d] = t.wotsCPkGen(&sk.skSeed, uint8(fxmssHeight-d), 0, s)
		for k := d - 1; k >= 0; k-- {
			a := mkAddr(uint8(fxmssHeight-k), 0, adrsFxmssTree, 0, 0, 0)
			sk.left[k] = t.h2(&a, &sk.left[k+1], &sk.right[k+1])
		}
		return sk.left[0]
	}
	sk.levels = make([][]node, d+1)
	leaves := make([]node, 1<<d)
	parallelFor(len(leaves), &t, func(lo, hi int, t *tweak) {
		for i := lo; i < hi; i++ {
			leaves[i] = t.wotsCPkGen(&sk.skSeed, uint8(fxmssHeight-d), uint64(i), s)
		}
	})
	sk.levels[d] = leaves
	for k := d - 1; k >= 0; k-- {
		lvl := make([]node, 1<<k)
		child := sk.levels[k+1]
		for i := range lvl {
			a := mkAddr(uint8(fxmssHeight-k), uint64(i), adrsFxmssTree, 0, 0, 0)
			lvl[i] = t.h2(&a, &child[2*i], &child[2*i+1])
		}
		sk.levels[k] = lvl
	}
	return sk.levels[0][0]
}

// fxmssNode returns the cached FXMSS node at (index, depth).
func (sk *PrivateKey) fxmssNode(index uint64, depth int) node {
	if sk.structure.Shape == Unbalanced {
		if index == 1 {
			return sk.right[depth]
		}
		return sk.left[depth]
	}
	return sk.levels[depth][index]
}
