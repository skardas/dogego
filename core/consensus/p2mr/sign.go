// SPDX-License-Identifier: MIT

package p2mr

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"io"
	"math/big"

	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/p521"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// KeySigner signs P2MR signer digests for one suite.
type KeySigner interface {
	Suite() byte
	PublicKey() []byte
	Sign(msg [32]byte) ([]byte, error)
}

// P521Signer signs with an ECDSA P-521 key (low-S, SHA-512 over the digest).
type P521Signer struct {
	Key  *ecdsa.PrivateKey
	Rand io.Reader
}

func (s *P521Signer) Suite() byte { return SuiteP521 }
func (s *P521Signer) PublicKey() []byte {
	pk, err := p521.CompressPublicKey(&s.Key.PublicKey)
	if err != nil {
		return nil
	}
	return pk
}
func (s *P521Signer) Sign(msg [32]byte) ([]byte, error) {
	r := s.Rand
	if r == nil {
		r = rand.Reader
	}
	return p521.Sign(s.Key, msg[:], r)
}

// P521PrivateKeyFromScalar rebuilds a P-521 key from its 66-byte scalar.
func P521PrivateKeyFromScalar(d []byte) (*ecdsa.PrivateKey, error) {
	c := p521.Curve()
	k := new(big.Int).SetBytes(d)
	if k.Sign() == 0 || k.Cmp(c.Params().N) >= 0 {
		return nil, errors.New("p2mr: invalid P-521 scalar")
	}
	priv := &ecdsa.PrivateKey{D: k}
	priv.PublicKey.Curve = c
	priv.PublicKey.X, priv.PublicKey.Y = c.ScalarBaseMult(d)
	return priv, nil
}

// P521Scalar returns the fixed-width 66-byte private scalar.
func P521Scalar(k *ecdsa.PrivateKey) []byte {
	out := make([]byte, 66)
	k.D.FillBytes(out)
	return out
}

// FalconSigner signs with a Falcon-padded-1024 key.
type FalconSigner struct {
	Public, Private []byte
	Rand            io.Reader
}

func (s *FalconSigner) Suite() byte       { return SuiteFalcon }
func (s *FalconSigner) PublicKey() []byte { return s.Public }
func (s *FalconSigner) Sign(msg [32]byte) ([]byte, error) {
	return falconpadded.Sign(s.Private, msg[:], s.Rand)
}

// SHRINCSSigner signs with SHRINCS. Stateless signing is the default.
// Stateful signing requires State, which persists the next position before
// each signature so a position is never reused.
type SHRINCSSigner struct {
	Key   *shrincs.PrivateKey
	State *shrincs.StatefulSigner
	// Rand, if set, supplies 16 bytes of hedging randomness for stateless
	// signatures; nil gives the deterministic reference signature.
	Rand io.Reader
}

func (s *SHRINCSSigner) Suite() byte { return SuiteSHRINCS }
func (s *SHRINCSSigner) PublicKey() []byte {
	pk := s.Key.Public()
	return pk[:]
}
func (s *SHRINCSSigner) Sign(msg [32]byte) ([]byte, error) {
	if s.State != nil {
		sig, _, err := s.State.Sign(msg)
		return sig, err
	}
	var opt []byte
	if s.Rand != nil {
		opt = make([]byte, 16)
		if _, err := io.ReadFull(s.Rand, opt); err != nil {
			return nil, err
		}
	}
	return s.Key.SignStateless(msg, opt)
}

// PolicyOf returns the policy matching the signers' suites in order.
func PolicyOf(signers []KeySigner) (Policy, error) {
	suites := make([]byte, len(signers))
	for i, s := range signers {
		suites[i] = s.Suite()
	}
	p, ok := policyForSuites(suites)
	if !ok {
		return 0, ErrPolicy
	}
	return p, nil
}

// LeafForSigners returns the leaf body and root committed by these signers.
func LeafForSigners(signers []KeySigner) (body []byte, root [32]byte, err error) {
	p, err := PolicyOf(signers)
	if err != nil {
		return nil, root, err
	}
	pks := make([][]byte, len(signers))
	for i, s := range signers {
		pks[i] = s.PublicKey()
	}
	return PolicyLeaf(p, pks...)
}

// SignInput produces the witness for input nIn of tx, which spends a P2MR
// output committed by signers:
//
//	[ hash_type(empty), 00||pk||sig per clause, body, control(d3) ]
func SignInput(tx *wire.Tx, nIn int, cache *SigHashCache, genesis [32]byte, signers []KeySigner) ([][]byte, error) {
	body, root, err := LeafForSigners(signers)
	if err != nil {
		return nil, err
	}
	leaf := LeafHash(LeafVersion, body)
	d, err := SpendDigest(tx, nIn, cache, genesis, nil, leaf, root)
	if err != nil {
		return nil, err
	}
	w := make([][]byte, 0, len(signers)+3)
	w = append(w, []byte{})
	for i, s := range signers {
		pk := s.PublicKey()
		k := KeyCommitment(s.Suite(), pk)
		sig, err := s.Sign(SignDigest(s.Suite(), byte(i), k, d))
		if err != nil {
			return nil, err
		}
		item := make([]byte, 0, 1+len(pk)+len(sig))
		item = append(item, 0x00)
		item = append(item, pk...)
		item = append(item, sig...)
		w = append(w, item)
	}
	w = append(w, body, []byte{LeafVersion | 1})
	return w, nil
}
