// SPDX-License-Identifier: MIT

// Package p2mr implements the Pay-to-Merkle-Root rules of DIP-P2MR
// ("Post-AI and post-quantum migration for Dogecoin").
//
// A P2MR output is a native witness version 2 program that commits to the
// 32-byte root of exactly one leaf:
//
//	scriptPubKey = OP_2 PUSH32 <R>    (52 20 <32 bytes>)
//
// The first deployment activates leaf version 0xd2 with four policies:
//
//	A = [P-521]   B = [SHRINCS]   C = [Falcon-padded-1024]   D = [SHRINCS, Falcon]
//
// Leaf versions 0xd4..0xfe (even) are reserved for later soft forks and are
// accepted without interpretation while inactive. So are 0xc0 (Bitcoin
// tapscript) and 0xc2 (Waystone / Wayscript), the leaf versions of the
// Bitcoin drafts. All other versions are invalid.
//
// The package has no dependency on the consensus package so that consensus,
// mempool, wallet and RPC code can all use it.
package p2mr

import (
	"crypto/sha256"
	"errors"
)

// Leaf versions.
const (
	// LeafVersion is the only leaf version enforced by the first deployment.
	LeafVersion byte = 0xd2
	// FirstReservedLeafVersion and LastReservedLeafVersion bound the even
	// versions reserved for later soft forks.
	FirstReservedLeafVersion byte = 0xd4
	LastReservedLeafVersion  byte = 0xfe
	// TapscriptLeafVersion and WayscriptLeafVersion are reserved too, so a
	// later soft fork can give them the meaning they have in Bitcoin.
	TapscriptLeafVersion byte = 0xc0
	WayscriptLeafVersion byte = 0xc2
)

// Signature suites.
//
// DogeGo interoperability profile v1. Changing IDs changes leaf roots.
// Keep this mapping stable until an explicitly versioned deployment.
// The upstream draft has no network-wide P-521 or Falcon allocation.
const (
	SuiteSHRINCS byte = 0x04
	SuiteP521    byte = 0x05
	SuiteFalcon  byte = 0x06
)

// Size limits.
const (
	// MaxWitnessItem bounds every P2MR witness stack item (bytes).
	MaxWitnessItem = 8192
	// ProgramSize is the witness program length of a P2MR output.
	ProgramSize = 32
	// WitnessVersion is the native witness version of P2MR outputs.
	WitnessVersion = 2
)

// Shared verification budget (units). These limits apply alongside weight,
// stripped size and legacy signature-operation limits.
const (
	MaxInputCost int64 = 16_000
	MaxTxCost    int64 = 40_000
	// MaxBlockCost is the block limit for the verification cost of all spends.
	MaxBlockCost int64 = 400_000

	CostP521             int64 = 2_650
	CostFalcon           int64 = 350
	CostSHRINCSStateful  int64 = 200
	CostSHRINCSStateless int64 = 750
)

// Key and signature sizes per suite.
const (
	P521PublicKeySize      = 67
	P521SignatureSize      = 132
	SHRINCSPublicKeySize   = 48
	FalconPublicKeySize    = 1793
	FalconSignatureSize    = 1280
	shrincsStatelessIndex  = 255
	shrincsStatelessLength = 5777
)

// Policy identifies one of the four first-deployment policies.
type Policy byte

const (
	PolicyA Policy = 'A' // P-521
	PolicyB Policy = 'B' // SHRINCS
	PolicyC Policy = 'C' // Falcon-padded-1024
	PolicyD Policy = 'D' // SHRINCS and Falcon-padded-1024
)

// Suites returns the ordered suite list of a policy.
func (p Policy) Suites() []byte {
	switch p {
	case PolicyA:
		return []byte{SuiteP521}
	case PolicyB:
		return []byte{SuiteSHRINCS}
	case PolicyC:
		return []byte{SuiteFalcon}
	case PolicyD:
		return []byte{SuiteSHRINCS, SuiteFalcon}
	}
	return nil
}

// String returns the policy letter.
func (p Policy) String() string {
	switch p {
	case PolicyA, PolicyB, PolicyC, PolicyD:
		return string(rune(p))
	}
	return "?"
}

// ParsePolicy maps "A".."D" (case-insensitive) to a Policy.
func ParsePolicy(s string) (Policy, error) {
	if len(s) == 1 {
		c := s[0] &^ 0x20
		switch Policy(c) {
		case PolicyA, PolicyB, PolicyC, PolicyD:
			return Policy(c), nil
		}
	}
	return 0, errors.New("p2mr: policy must be A, B, C or D")
}

// policyForSuites returns the policy whose ordered suite list equals suites.
func policyForSuites(suites []byte) (Policy, bool) {
	switch {
	case len(suites) == 1 && suites[0] == SuiteP521:
		return PolicyA, true
	case len(suites) == 1 && suites[0] == SuiteSHRINCS:
		return PolicyB, true
	case len(suites) == 1 && suites[0] == SuiteFalcon:
		return PolicyC, true
	case len(suites) == 2 && suites[0] == SuiteSHRINCS && suites[1] == SuiteFalcon:
		return PolicyD, true
	}
	return 0, false
}

// IsReservedLeafVersion reports whether v is a version reserved for a later
// soft fork: the even versions 0xd4..0xfe, and 0xc0 and 0xc2.
func IsReservedLeafVersion(v byte) bool {
	if v == TapscriptLeafVersion || v == WayscriptLeafVersion {
		return true
	}
	return v >= FirstReservedLeafVersion && v <= LastReservedLeafVersion && v&1 == 0
}

// TaggedHash is SHA256(SHA256(tag) || SHA256(tag) || data).
func TaggedHash(tag string, data ...[]byte) [32]byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	for _, d := range data {
		h.Write(d)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// appendCompactSize appends a canonical CompactSize.
func appendCompactSize(b []byte, n uint64) []byte {
	switch {
	case n < 253:
		return append(b, byte(n))
	case n <= 0xffff:
		return append(b, 253, byte(n), byte(n>>8))
	case n <= 0xffffffff:
		return append(b, 254, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	default:
		return append(b, 255, byte(n), byte(n>>8), byte(n>>16), byte(n>>24),
			byte(n>>32), byte(n>>40), byte(n>>48), byte(n>>56))
	}
}

// lengthPrefixed returns V(x) = CompactSize(len(x)) || x.
func lengthPrefixed(x []byte) []byte {
	return append(appendCompactSize(make([]byte, 0, len(x)+9), uint64(len(x))), x...)
}

// KeyCommitment is K(s, pk) = T("DogePQ/SegWitKey/v1", s || V(pk)).
func KeyCommitment(suite byte, pk []byte) [32]byte {
	return TaggedHash("DogePQ/SegWitKey/v1", []byte{suite}, lengthPrefixed(pk))
}

// LeafHash is T("TapLeaf", version || V(body)).
func LeafHash(version byte, body []byte) [32]byte {
	return TaggedHash("TapLeaf", []byte{version}, lengthPrefixed(body))
}

// BuildBody encodes body = 00 || clause_count || clauses, one clause
// s || 01 || 01 || K(s, pk) per (suite, key) pair, in order.
func BuildBody(suites []byte, pubkeys [][]byte) ([]byte, error) {
	if len(suites) != len(pubkeys) || len(suites) == 0 || len(suites) > 255 {
		return nil, errors.New("p2mr: suites and keys must be non-empty and equal in number")
	}
	body := make([]byte, 0, 2+len(suites)*35)
	body = append(body, 0x00, byte(len(suites)))
	for i, s := range suites {
		k := KeyCommitment(s, pubkeys[i])
		body = append(body, s, 0x01, 0x01)
		body = append(body, k[:]...)
	}
	return body, nil
}

// PolicyLeaf builds the d2 leaf body and root for policy p with the given
// public keys (in the policy's suite order).
func PolicyLeaf(p Policy, pubkeys ...[]byte) (body []byte, root [32]byte, err error) {
	suites := p.Suites()
	if suites == nil {
		return nil, root, errors.New("p2mr: unknown policy")
	}
	if len(pubkeys) != len(suites) {
		return nil, root, errors.New("p2mr: wrong number of public keys for policy")
	}
	for i, s := range suites {
		if n := PublicKeySize(s); n == 0 || len(pubkeys[i]) != n {
			return nil, root, errors.New("p2mr: wrong public key length for suite")
		}
	}
	body, err = BuildBody(suites, pubkeys)
	if err != nil {
		return nil, root, err
	}
	return body, LeafHash(LeafVersion, body), nil
}

// ScriptPubKey returns OP_2 PUSH32 <root>.
func ScriptPubKey(root [32]byte) []byte {
	out := make([]byte, 0, 34)
	out = append(out, 0x52, 0x20)
	return append(out, root[:]...)
}

// ParseScriptPubKey reports whether spk is a native P2MR output and returns
// its root.
func ParseScriptPubKey(spk []byte) (root [32]byte, ok bool) {
	if len(spk) != 34 || spk[0] != 0x52 || spk[1] != 0x20 {
		return root, false
	}
	copy(root[:], spk[2:])
	return root, true
}

// PublicKeySize returns the public-key length of an enforced suite, or 0.
func PublicKeySize(suite byte) int {
	switch suite {
	case SuiteP521:
		return P521PublicKeySize
	case SuiteSHRINCS:
		return SHRINCSPublicKeySize
	case SuiteFalcon:
		return FalconPublicKeySize
	}
	return 0
}

// SHRINCSSignatureSize returns the SHRINCS signature length implied by its
// leading indicator byte (stateless 255 = 5,777 B; stateful depth 255-i).
func SHRINCSSignatureSize(indicator byte) int {
	if indicator == shrincsStatelessIndex {
		return shrincsStatelessLength
	}
	depth := 255 - int(indicator)
	idx := (min(depth, 32) + 7) / 8 // BIP-363 leaf index field
	return 17 + idx + 514 + 16*depth
}

// SignatureCost returns the budget charge of one signature. For SHRINCS the
// indicator (first signature byte) selects stateful or stateless pricing.
func SignatureCost(suite byte, sig []byte) (int64, bool) {
	switch suite {
	case SuiteP521:
		return CostP521, true
	case SuiteFalcon:
		return CostFalcon, true
	case SuiteSHRINCS:
		if len(sig) == 0 {
			return 0, false
		}
		if sig[0] == shrincsStatelessIndex {
			return CostSHRINCSStateless, true
		}
		return CostSHRINCSStateful, true
	}
	return 0, false
}

// AddCost adds c to *total with overflow and limit checks. Equality passes.
func AddCost(total *int64, c, limit int64) bool {
	if c < 0 || *total > limit || c > limit-*total {
		return false
	}
	*total += c
	return true
}
