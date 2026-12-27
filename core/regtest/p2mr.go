// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// P2MRKey is a local P2MR policy key set for tests.
type P2MRKey struct {
	Signers []p2mr.KeySigner
	Body    []byte
	Root    [32]byte
}

func testSeed(tag string, n int) []byte {
	a := sha256.Sum256([]byte(fmt.Sprintf("dogego-regtest-p2mr-%s-%d", tag, n)))
	b := sha256.Sum256(a[:])
	return append(a[:], b[:16]...)
}

// NewP2MRKey derives a deterministic key set for policy "A".."D" from n.
func NewP2MRKey(policy string, n int) (*P2MRKey, error) {
	pol, err := p2mr.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	var signers []p2mr.KeySigner
	for _, suite := range pol.Suites() {
		switch suite {
		case p2mr.SuiteP521:
			scalar := testSeed("p521", n)[:66-18]
			d := append(bytes.Repeat([]byte{0}, 18), scalar...)
			k, err := p2mr.P521PrivateKeyFromScalar(d)
			if err != nil {
				return nil, err
			}
			signers = append(signers, &p2mr.P521Signer{Key: k})
		case p2mr.SuiteFalcon:
			pk, sk, err := falconpadded.GenerateKey(testSeed("falcon", n))
			if err != nil {
				return nil, err
			}
			signers = append(signers, &p2mr.FalconSigner{Public: pk, Private: sk, Rand: rand.Reader})
		case p2mr.SuiteSHRINCS:
			_, sk, err := shrincs.GenerateKey(testSeed("shrincs", n))
			if err != nil {
				return nil, err
			}
			signers = append(signers, &p2mr.SHRINCSSigner{Key: sk})
		}
	}
	body, root, err := p2mr.LeafForSigners(signers)
	if err != nil {
		return nil, err
	}
	return &P2MRKey{Signers: signers, Body: body, Root: root}, nil
}

// PkScript is OP_2 <root>.
func (k *P2MRKey) PkScript() []byte { return p2mr.ScriptPubKey(k.Root) }

// Address is the regtest Bech32m address.
func (k *P2MRKey) Address() string { return chain.WitnessAddressFromScript(chain.Regtest, k.PkScript()) }

// Prev is a previous output being spent: outpoint, value and script.
type Prev struct {
	OutPoint
	Value    int64
	PkScript []byte
}

// UnsignedTx builds a version-1 transaction spending prevs.
func UnsignedTx(prevs []Prev, outs []Output) (*wire.Tx, error) {
	tx := &wire.Tx{Version: 1}
	for _, p := range prevs {
		h, err := TxIDToLE(p.TxID)
		if err != nil {
			return nil, err
		}
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: h, PrevIdx: p.Vout, Sequence: 0xffffffff})
	}
	for _, o := range outs {
		tx.Vout = append(tx.Vout, wire.TxOut{Value: o.Value, PkScript: o.PkScript})
	}
	return tx, nil
}

// SignP2MRInputs signs input i of tx with keys[i] (nil entries are skipped).
func SignP2MRInputs(tx *wire.Tx, prevs []Prev, keys []*P2MRKey) error {
	so := make([]p2mr.SpentOutput, len(prevs))
	for i, p := range prevs {
		so[i] = p2mr.SpentOutput{Value: p.Value, PkScript: p.PkScript}
	}
	cache, err := p2mr.NewSigHashCache(tx, so)
	if err != nil {
		return err
	}
	g := consensus.GenesisWire(chain.Regtest)
	for i, k := range keys {
		if k == nil {
			continue
		}
		w, err := p2mr.SignInput(tx, i, cache, g, k.Signers)
		if err != nil {
			return fmt.Errorf("input %d: %w", i, err)
		}
		tx.Vin[i].Witness = w
	}
	return nil
}

// TxHex serializes tx (with witness).
func TxHex(tx *wire.Tx) string {
	b, err := tx.Serialize()
	if err != nil {
		panic(err)
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[2*i], out[2*i+1] = hexd[c>>4], hexd[c&15]
	}
	return string(out)
}
