// SPDX-License-Identifier: MIT
package p2mrkeys

// DogePQ seed v1: P2MR keys from a BIP39 seed, shared with Dogecoin Core
// (src/wallet/dipseed.h). The same mnemonic gives the same addresses in both.
//
//	anchor = BIP32(seed) at m/44'/3'/account'/5'/policy'/purpose'/index'/clause'
//	         policy A..D = 0..3; purpose receive 0, change 1,
//	         pstb-migration 3 (2 and 4 are reserved); clause = position in
//	         the policy
//	stream = HMAC-SHA512(anchor, "DogePQ/CoreWallet/v1" || suite || be32(block)) ...
//	P-521  = first 66-byte draw from stream(0x05) with bit 520 and above
//	         cleared that lies in [1, n)
//	SHRINCS, Falcon = first 48 bytes of stream(0x04), stream(0x06)

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"dogego/consensus/p2mr"
	"dogego/pqcrypto/p521"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	hardened   = 0x80000000
	coinType   = 3
	p2mrBranch = 5
	streamTag  = "DogePQ/CoreWallet/v1"
)

var (
	seedPolicies = []string{"A", "B", "C", "D"}
	// 2 was used by PMKB; do not reuse. 4 was used by an older PSTB draft;
	// do not reuse. An empty name keeps a slot, so the other indexes do not
	// move.
	seedPurposes = []string{"receive", "change", "", "pstb-migration", ""}
)

// SeedNode is a hardened-only BIP32 private node.
type SeedNode struct {
	Key       [32]byte
	ChainCode [32]byte
}

func seedMaster(seed []byte) (SeedNode, error) {
	if len(seed) < 16 || len(seed) > 64 {
		return SeedNode{}, fmt.Errorf("p2mr seed: length %d out of range", len(seed))
	}
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(seed)
	return nodeFromI(mac.Sum(nil))
}

func nodeFromI(I []byte) (SeedNode, error) {
	var n SeedNode
	var k secp256k1.ModNScalar
	if overflow := k.SetByteSlice(I[:32]); overflow || k.IsZero() {
		return n, errors.New("p2mr seed: invalid BIP32 key")
	}
	copy(n.Key[:], I[:32])
	copy(n.ChainCode[:], I[32:])
	return n, nil
}

// Child derives hardened child i (the hardened bit is added).
func (n SeedNode) Child(i uint32) (SeedNode, error) {
	if i >= hardened {
		return SeedNode{}, errors.New("p2mr seed: index out of range")
	}
	data := make([]byte, 0, 37)
	data = append(data, 0)
	data = append(data, n.Key[:]...)
	data = binary.BigEndian.AppendUint32(data, i|hardened)
	mac := hmac.New(sha512.New, n.ChainCode[:])
	mac.Write(data)
	I := mac.Sum(nil)
	var il, parent secp256k1.ModNScalar
	if overflow := il.SetByteSlice(I[:32]); overflow {
		return SeedNode{}, errors.New("p2mr seed: invalid child")
	}
	parent.SetBytes(&n.Key)
	il.Add(&parent)
	if il.IsZero() {
		return SeedNode{}, errors.New("p2mr seed: invalid child")
	}
	var out SeedNode
	il.PutBytes(&out.Key)
	copy(out.ChainCode[:], I[32:])
	return out, nil
}

// AccountNode returns m/44'/3'/account'/5' of a BIP39 seed.
func AccountNode(seed []byte, account uint32) (SeedNode, error) {
	n, err := seedMaster(seed)
	if err != nil {
		return n, err
	}
	for _, i := range []uint32{44, coinType, account, p2mrBranch} {
		if n, err = n.Child(i); err != nil {
			return n, err
		}
	}
	return n, nil
}

func policyCode(policy string) int {
	for i, p := range seedPolicies {
		if p == policy {
			return i
		}
	}
	return -1
}

func purposeCode(purpose string) int {
	for i, p := range seedPurposes {
		if p != "" && p == purpose {
			return i
		}
	}
	return -1
}

// SeedPath is the derivation path of an entry, without the clause.
func SeedPath(account uint32, policy, purpose string, index uint32) string {
	return fmt.Sprintf("m/44'/3'/%d'/5'/%d'/%d'/%d'", account, policyCode(policy), purposeCode(purpose), index)
}

// Anchor returns the anchor private key of a clause below an account node.
func (n SeedNode) Anchor(policy, purpose string, index uint32, clause int) ([32]byte, error) {
	p, u := policyCode(policy), purposeCode(purpose)
	if p < 0 || u < 0 {
		return [32]byte{}, fmt.Errorf("p2mr seed: no path for %s/%s", policy, purpose)
	}
	k := n
	var err error
	for _, i := range []uint32{uint32(p), uint32(u), index, uint32(clause)} {
		if k, err = k.Child(i); err != nil {
			return [32]byte{}, err
		}
	}
	return k.Key, nil
}

type stream struct {
	key   [32]byte
	label byte
	block uint32
	buf   []byte
}

func (s *stream) read(n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		if len(s.buf) == 0 {
			mac := hmac.New(sha512.New, s.key[:])
			mac.Write([]byte(streamTag))
			var ctr [5]byte
			ctr[0] = s.label
			binary.BigEndian.PutUint32(ctr[1:], s.block)
			s.block++
			mac.Write(ctr[:])
			s.buf = mac.Sum(nil)
		}
		m := min(n-len(out), len(s.buf))
		out = append(out, s.buf[:m]...)
		s.buf = s.buf[m:]
	}
	return out
}

// ClauseSecret derives the stored secret of one clause from its anchor: a
// 66-byte P-521 scalar or a 48-byte SHRINCS or Falcon seed.
func ClauseSecret(suite byte, anchor [32]byte) ([]byte, error) {
	st := &stream{key: anchor, label: suite}
	switch suite {
	case p2mr.SuiteP521:
		order := p521.Curve().Params().N
		for range 64 {
			raw := st.read(66)
			raw[0] &= 0x01
			d := new(big.Int).SetBytes(raw)
			if d.Sign() == 0 || d.Cmp(order) >= 0 {
				continue
			}
			return raw, nil
		}
		return nil, errors.New("p2mr seed: no P-521 scalar")
	case p2mr.SuiteSHRINCS, p2mr.SuiteFalcon:
		return st.read(48), nil
	}
	return nil, fmt.Errorf("p2mr seed: unknown suite 0x%02x", suite)
}
