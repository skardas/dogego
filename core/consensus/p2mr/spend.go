// SPDX-License-Identifier: MIT

package p2mr

import (
	"errors"
	"fmt"
)

// Errors returned by spend parsing and verification. Callers may wrap them.
var (
	ErrWitnessItemSize = errors.New("p2mr-witness-item-too-large")
	ErrWitnessStack    = errors.New("p2mr-bad-witness-stack")
	ErrControl         = errors.New("p2mr-bad-control")
	ErrLeafVersion     = errors.New("p2mr-unknown-leaf-version")
	ErrRoot            = errors.New("p2mr-root-mismatch")
	ErrBody            = errors.New("p2mr-bad-leaf-body")
	ErrPolicy          = errors.New("p2mr-policy-not-allowed")
	ErrHashType        = errors.New("p2mr-bad-hash-type")
	ErrSigner          = errors.New("p2mr-bad-signer-item")
	ErrCommitment      = errors.New("p2mr-key-commitment-mismatch")
	ErrInputBudget     = errors.New("p2mr-input-budget-exceeded")
	ErrSignature       = errors.New("p2mr-bad-signature")
	ErrScriptSig       = errors.New("p2mr-scriptsig-not-empty")
	ErrProgram         = errors.New("p2mr-bad-program")
)

// Signer is one parsed signer item of a d2 spend.
type Signer struct {
	ClauseIndex byte
	Suite       byte
	Commitment  [32]byte
	PublicKey   []byte
	Signature   []byte
	Cost        int64
}

// Spend is a parsed P2MR witness.
type Spend struct {
	// Annex is the optional annex (starting 0x50), or nil.
	Annex []byte
	// LeafVersion is the control byte with its low bit cleared.
	LeafVersion byte
	LeafHash    [32]byte
	Root        [32]byte
	// Reserved is true for an inactive reserved leaf version: the body and
	// arguments are not interpreted and the spend costs zero units.
	Reserved bool
	// Policy and Signers are set for leaf version 0xd2.
	Policy  Policy
	Signers []Signer
	// Cost is the sum of the signature charges (0 when Reserved).
	Cost int64
}

// ParseSpend checks the framing, leaf version, root and (for 0xd2) the body
// and signer items of a P2MR witness against the output root, and prices
// the signatures. It verifies no signature. activeReserved reports whether
// a reserved leaf version has been activated by a later soft fork; pass nil
// for the first deployment (all reserved versions inactive).
//
// The same function is used by the block-wide budget precheck and by full
// spend verification so both apply identical rules.
func ParseSpend(witness [][]byte, root [32]byte, activeReserved func(byte) bool) (*Spend, error) {
	for _, item := range witness {
		if len(item) > MaxWitnessItem {
			return nil, ErrWitnessItemSize
		}
	}
	stack := witness
	sp := &Spend{Root: root}
	if len(stack) >= 3 {
		if last := stack[len(stack)-1]; len(last) > 0 && last[0] == 0x50 {
			sp.Annex = last
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) < 2 {
		return nil, ErrWitnessStack
	}
	control := stack[len(stack)-1]
	body := stack[len(stack)-2]
	// One control byte: no sibling hashes are allowed (Merkle depth zero).
	if len(control) != 1 {
		return nil, ErrControl
	}
	if control[0]&1 != 1 {
		return nil, ErrControl
	}
	sp.LeafVersion = control[0] &^ 1
	sp.LeafHash = LeafHash(sp.LeafVersion, body)
	if sp.LeafHash != root {
		return nil, ErrRoot
	}
	switch {
	case sp.LeafVersion == LeafVersion:
	case IsReservedLeafVersion(sp.LeafVersion):
		if activeReserved == nil || !activeReserved(sp.LeafVersion) {
			sp.Reserved = true
			return sp, nil
		}
		// A later soft fork must supply its own rules; this build knows none.
		return nil, ErrLeafVersion
	default:
		return nil, ErrLeafVersion
	}

	suites, commits, err := parseBody(body)
	if err != nil {
		return nil, err
	}
	pol, ok := policyForSuites(suites)
	if !ok {
		return nil, ErrPolicy
	}
	sp.Policy = pol

	args := stack[:len(stack)-2]
	// [hash_type, signer_items...]
	if len(args) != 1+len(suites) {
		return nil, ErrWitnessStack
	}
	// The initial draft signs the full transaction with an empty hash-type item.
	if len(args[0]) != 0 {
		return nil, ErrHashType
	}
	sp.Signers = make([]Signer, 0, len(suites))
	for i, suite := range suites {
		item := args[1+i]
		s, err := parseSigner(byte(i), suite, item)
		if err != nil {
			return nil, err
		}
		if s.Commitment != commits[i] {
			return nil, ErrCommitment
		}
		if !AddCost(&sp.Cost, s.Cost, MaxInputCost) {
			return nil, ErrInputBudget
		}
		sp.Signers = append(sp.Signers, s)
	}
	return sp, nil
}

// parseBody decodes 00 || count || (s || 01 || 01 || K)*count.
func parseBody(body []byte) (suites []byte, commits [][32]byte, err error) {
	if len(body) < 2 || body[0] != 0x00 {
		return nil, nil, ErrBody
	}
	n := int(body[1])
	if n < 1 || len(body) != 2+35*n {
		return nil, nil, ErrBody
	}
	p := body[2:]
	for i := 0; i < n; i++ {
		c := p[35*i : 35*(i+1)]
		if c[1] != 0x01 || c[2] != 0x01 {
			return nil, nil, ErrBody
		}
		if PublicKeySize(c[0]) == 0 {
			return nil, nil, ErrPolicy
		}
		var k [32]byte
		copy(k[:], c[3:])
		suites = append(suites, c[0])
		commits = append(commits, k)
	}
	return suites, commits, nil
}

// parseSigner decodes 00 || pk || sig with suite-defined lengths.
func parseSigner(clause, suite byte, item []byte) (Signer, error) {
	s := Signer{ClauseIndex: clause, Suite: suite}
	pkLen := PublicKeySize(suite)
	if len(item) < 1+pkLen+1 || item[0] != 0x00 {
		return s, ErrSigner
	}
	sig := item[1+pkLen:]
	var want int
	switch suite {
	case SuiteP521:
		want = P521SignatureSize
	case SuiteFalcon:
		want = FalconSignatureSize
	case SuiteSHRINCS:
		want = SHRINCSSignatureSize(sig[0])
	default:
		return s, ErrPolicy
	}
	if len(sig) != want {
		return s, fmt.Errorf("%w: signature length %d, want %d", ErrSigner, len(sig), want)
	}
	cost, ok := SignatureCost(suite, sig)
	if !ok {
		return s, ErrSigner
	}
	s.PublicKey = item[1 : 1+pkLen]
	s.Signature = sig
	s.Cost = cost
	s.Commitment = KeyCommitment(suite, s.PublicKey)
	return s, nil
}
