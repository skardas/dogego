// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/mempool"
	"dogego/pqcrypto/p521"
	"dogego/pqcrypto/shrincs"
	"dogego/primitives"
	"dogego/secp256k1"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

// ---------------------------------------------------------------------------
// Shared helpers for the P2MR scenario tests (prefix scn).
// ---------------------------------------------------------------------------

// scnLegacyKey is a secp256k1 key with its compressed pubkey and P2PKH script.
type scnLegacyKey struct {
	priv *secp256k1.PrivateKey
	pub  []byte
	spk  []byte
}

func scnNewLegacyKey(b byte) scnLegacyKey {
	sec := make([]byte, 32)
	sec[0], sec[31] = 0x31, b
	priv, pub := secp256k1.PrivKeyFromBytes(sec)
	pubC := pub.SerializeCompressed()
	h := hash160(pubC)
	spk := append(append([]byte{0x76, 0xa9, 0x14}, h[:]...), 0x88, 0xac)
	return scnLegacyKey{priv: priv, pub: pubC, spk: spk}
}

// sigPush returns DER signature || hash type over subscript for input idx.
func (k scnLegacyKey) sigPush(t *testing.T, tx *wire.Tx, idx int, subscript []byte, ht uint32) []byte {
	t.Helper()
	d, err := wire.CalcSignatureHashLegacy(subscript, ht, tx, idx)
	if err != nil {
		t.Fatal(err)
	}
	return append(ecdsa.Sign(k.priv, d[:]).Serialize(), byte(ht))
}

func (k scnLegacyKey) signP2PKH(t *testing.T, tx *wire.Tx, idx int, ht uint32) {
	t.Helper()
	tx.Vin[idx].Script = buildP2PKHScriptSig(k.sigPush(t, tx, idx, k.spk, ht), k.pub)
}

// scnMultisig is a 2-of-3 P2SH multisig.
type scnMultisig struct {
	keys   [3]scnLegacyKey
	redeem []byte
	spk    []byte
}

func scnNewMultisig() scnMultisig {
	var m scnMultisig
	m.redeem = []byte{0x52}
	for i := range m.keys {
		m.keys[i] = scnNewLegacyKey(byte(0x40 + i))
		m.redeem = append(m.redeem, 0x21)
		m.redeem = append(m.redeem, m.keys[i].pub...)
	}
	m.redeem = append(m.redeem, 0x53, 0xae)
	h := hash160(m.redeem)
	m.spk = append(append([]byte{0xa9, 0x14}, h[:]...), 0x87)
	return m
}

func (m scnMultisig) sign(t *testing.T, tx *wire.Tx, idx int, ht uint32) {
	t.Helper()
	s := []byte{0x00}
	s = append(s, buildSinglePushScript(m.keys[0].sigPush(t, tx, idx, m.redeem, ht))...)
	s = append(s, buildSinglePushScript(m.keys[2].sigPush(t, tx, idx, m.redeem, ht))...)
	s = append(s, buildSinglePushScript(m.redeem)...)
	tx.Vin[idx].Script = s
}

// scnPQ holds one key per P2MR suite.
type scnPQ struct {
	p521   *p2mr.P521Signer
	shr    *p2mr.SHRINCSSigner
	falcon *p2mr.FalconSigner
}

var scnPQKeys *scnPQ

func scnKeys(t testing.TB) *scnPQ {
	t.Helper()
	if scnPQKeys != nil {
		return scnPQKeys
	}
	pk, err := p521.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := fixture(t)
	scnPQKeys = &scnPQ{p521: &p2mr.P521Signer{Key: pk}, shr: f.shr, falcon: f.falcon}
	return scnPQKeys
}

func (k *scnPQ) policy(p p2mr.Policy) []p2mr.KeySigner {
	switch p {
	case p2mr.PolicyA:
		return []p2mr.KeySigner{k.p521}
	case p2mr.PolicyB:
		return []p2mr.KeySigner{k.shr}
	case p2mr.PolicyC:
		return []p2mr.KeySigner{k.falcon}
	case p2mr.PolicyD:
		return []p2mr.KeySigner{k.shr, k.falcon}
	}
	return nil
}

// scnStatefulKey is a SHRINCS key reserved for stateful signatures here, so
// shared fixture keys never see a reused stateful counter.
var (
	scnStatefulKey  *shrincs.PrivateKey
	scnStatefulNext uint64
)

func scnStatefulSigner(t testing.TB) *p2mr.SHRINCSSigner {
	t.Helper()
	if scnStatefulKey == nil {
		_, sk, err := shrincs.GenerateKey(bytes.Repeat([]byte{0x6d}, 48))
		if err != nil {
			t.Fatal(err)
		}
		scnStatefulKey = sk
	}
	st := shrincs.NewStatefulSigner(scnStatefulKey, scnStatefulNext, func(uint64) error { return nil })
	scnStatefulNext++
	return &p2mr.SHRINCSSigner{Key: scnStatefulKey, State: st}
}

func scnSPK(t testing.TB, signers []p2mr.KeySigner) []byte {
	t.Helper()
	_, root, err := p2mr.LeafForSigners(signers)
	if err != nil {
		t.Fatal(err)
	}
	return p2mr.ScriptPubKey(root)
}

// scnSpent resolves the spent-output vector of tx from view.
func scnSpent(t testing.TB, tx *wire.Tx, view PrevOutView) []p2mr.SpentOutput {
	t.Helper()
	out := make([]p2mr.SpentOutput, len(tx.Vin))
	for i, in := range tx.Vin {
		p, ok := view.Lookup(in.PrevHash, in.PrevIdx)
		if !ok {
			t.Fatalf("input %d: no prevout", i)
		}
		out[i] = p2mr.SpentOutput{Value: p.Value, PkScript: p.PkScript}
	}
	return out
}

// scnSignP2MR signs input idx of tx (spending outputs in view) for net.
func scnSignP2MR(t testing.TB, tx *wire.Tx, idx int, view PrevOutView, signers []p2mr.KeySigner, net chain.Network) {
	t.Helper()
	cache, err := p2mr.NewSigHashCache(tx, scnSpent(t, tx, view))
	if err != nil {
		t.Fatal(err)
	}
	w, err := p2mr.SignInput(tx, idx, cache, GenesisWire(net), signers)
	if err != nil {
		t.Fatal(err)
	}
	tx.Vin[idx].Witness = w
}

// scnSynth describes a P2MR spend framed for a policy/mode with dummy
// signatures: the budget precheck prices it without checking signatures.
type scnSynth struct {
	name string
	spk  []byte
	wit  [][]byte
	cost int64
}

func scnSynthetic(t testing.TB, name string, suites []byte, statelessSHRINCS bool) scnSynth {
	t.Helper()
	pks := make([][]byte, len(suites))
	w := [][]byte{{}}
	var cost int64
	for i, s := range suites {
		pks[i] = bytes.Repeat([]byte{byte(0x20 + i)}, p2mr.PublicKeySize(s))
		var sig []byte
		switch s {
		case p2mr.SuiteP521:
			sig = make([]byte, p2mr.P521SignatureSize)
		case p2mr.SuiteFalcon:
			sig = make([]byte, p2mr.FalconSignatureSize)
		case p2mr.SuiteSHRINCS:
			ind := byte(254)
			if statelessSHRINCS {
				ind = 255
			}
			sig = make([]byte, p2mr.SHRINCSSignatureSize(ind))
			sig[0] = ind
		}
		c, ok := p2mr.SignatureCost(s, sig)
		if !ok {
			t.Fatalf("%s: unpriced suite %d", name, s)
		}
		cost += c
		w = append(w, append(append([]byte{0}, pks[i]...), sig...))
	}
	body, err := p2mr.BuildBody(suites, pks)
	if err != nil {
		t.Fatal(err)
	}
	w = append(w, body, []byte{0xd3})
	return scnSynth{name: name, spk: p2mr.ScriptPubKey(p2mr.LeafHash(p2mr.LeafVersion, body)), wit: w, cost: cost}
}

func scnSynths(t testing.TB) []scnSynth {
	return []scnSynth{
		scnSynthetic(t, "A P-521", []byte{p2mr.SuiteP521}, false),
		scnSynthetic(t, "B SHRINCS stateful", []byte{p2mr.SuiteSHRINCS}, false),
		scnSynthetic(t, "B SHRINCS stateless", []byte{p2mr.SuiteSHRINCS}, true),
		scnSynthetic(t, "C Falcon", []byte{p2mr.SuiteFalcon}, false),
		scnSynthetic(t, "D stateful", []byte{p2mr.SuiteSHRINCS, p2mr.SuiteFalcon}, false),
		scnSynthetic(t, "D stateless", []byte{p2mr.SuiteSHRINCS, p2mr.SuiteFalcon}, true),
	}
}

var scnOutpointSeq uint32

// scnFund registers a fresh outpoint paying spk in view and returns it.
func scnFund(view mapView, value int64, spk []byte) wire.TxIn {
	scnOutpointSeq++
	var h [32]byte
	h[0], h[1], h[2], h[3] = 0xf0, byte(scnOutpointSeq), byte(scnOutpointSeq>>8), byte(scnOutpointSeq>>16)
	view[outpointKey(h, 1)] = PrevOut{Value: value, PkScript: append([]byte(nil), spk...), Height: 1}
	return wire.TxIn{PrevHash: h, PrevIdx: 1, Sequence: 0xffffffff}
}

// scnTxWithSynth builds one tx of n synthetic inputs of kind s.
func scnTxWithSynth(view mapView, s scnSynth, n int) *wire.Tx {
	tx := &wire.Tx{Version: 1, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	for i := 0; i < n; i++ {
		in := scnFund(view, 10, s.spk)
		in.Witness = s.wit
		tx.Vin = append(tx.Vin, in)
	}
	return tx
}

// scnCoinbase returns a unique coinbase paying value to spk.
func scnCoinbase(tag uint32, value int64, spk []byte) *wire.Tx {
	return &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevIdx: 0xffffffff, Script: []byte{0x04, byte(tag), byte(tag >> 8), byte(tag >> 16), byte(tag >> 24)}, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: value, PkScript: spk}},
	}
}

var scnCoinbaseTag uint32 = 0x5c00

// scnBlock prepends a coinbase and adds the witness commitment when the
// block at height enforces P2MR and carries witness data.
func scnBlock(height int64, txs ...*wire.Tx) []*wire.Tx {
	scnCoinbaseTag++
	all := append([]*wire.Tx{scnCoinbase(scnCoinbaseTag, 1, []byte{0x51})}, txs...)
	AddWitnessCommitment(all, height, witnessTestNet)
	return all
}

func scnConnect(txs []*wire.Tx, height int64, view PrevOutView) error {
	return ConnectBlockTxs(txs, nil, primitives.BlockHeader{}, height, witnessTestNet, view, nil, nil)
}

// scnWithAssumeValid skips script checks at and below height for the test.
func scnWithAssumeValid(t *testing.T, height int64) {
	t.Helper()
	prev := globalAssumeValid
	av := NewAssumeValid("regtest", strings.Repeat("ab", 32))
	av.PinResolvedHeight(height)
	SetGlobalAssumeValid(av)
	t.Cleanup(func() { SetGlobalAssumeValid(prev) })
}

// ---------------------------------------------------------------------------
// Transaction type matrix.
// ---------------------------------------------------------------------------

// One transaction mixes P2PKH (ALL, NONE, NONE|ANYONECANPAY,
// ALL|ANYONECANPAY), P2SH 2-of-3 multisig (SINGLE|ANYONECANPAY) and P2MR
// policies A, B (stateless and stateful), C and D. SIGHASH_SINGLE beyond the
// outputs is covered separately (TestScnSighashSingleBeyondOutputsWitnessTx).
func TestScnMixedLegacyAndP2MRInputs(t *testing.T) {
	withP2MRHeight(t, 1)
	k := scnKeys(t)
	alice, bob, carol, dave := scnNewLegacyKey(1), scnNewLegacyKey(2), scnNewLegacyKey(3), scnNewLegacyKey(4)
	ms := scnNewMultisig()
	stB := []p2mr.KeySigner{scnStatefulSigner(t)}
	view := mapView{}
	tx := &wire.Tx{Version: 1}
	tx.Vin = []wire.TxIn{
		scnFund(view, 3_00000000, alice.spk),                // 0 P2PKH ALL
		scnFund(view, 4_00000000, ms.spk),                   // 1 P2SH multisig SINGLE|ACP
		scnFund(view, 5_00000000, scnSPK(t, k.policy('A'))), // 2 P2MR A
		scnFund(view, 6_00000000, bob.spk),                  // 3 P2PKH NONE
		scnFund(view, 7_00000000, scnSPK(t, k.policy('D'))), // 4 P2MR D stateless
		scnFund(view, 8_00000000, carol.spk),                // 5 P2PKH NONE|ACP
		scnFund(view, 9_00000000, dave.spk),                 // 6 P2PKH ALL|ACP
		scnFund(view, 2_00000000, scnSPK(t, k.policy('C'))), // 7 P2MR C
		scnFund(view, 1_00000000, scnSPK(t, k.policy('B'))), // 8 P2MR B stateless
		scnFund(view, 1_00000000, scnSPK(t, stB)),           // 9 P2MR B stateful
	}
	tx.Vout = []wire.TxOut{
		{Value: 40_00000000, PkScript: p2mr.ScriptPubKey([32]byte{1})},
		{Value: 5_00000000, PkScript: alice.spk},
	}
	signAll := func() {
		alice.signP2PKH(t, tx, 0, wire.SigHashAll)
		ms.sign(t, tx, 1, wire.SigHashSingle|wire.SigHashAnyoneCanPay)
		bob.signP2PKH(t, tx, 3, wire.SigHashNone)
		carol.signP2PKH(t, tx, 5, wire.SigHashNone|wire.SigHashAnyoneCanPay)
		dave.signP2PKH(t, tx, 6, wire.SigHashAll|wire.SigHashAnyoneCanPay)
		scnSignP2MR(t, tx, 2, view, k.policy('A'), witnessTestNet)
		scnSignP2MR(t, tx, 4, view, k.policy('D'), witnessTestNet)
		scnSignP2MR(t, tx, 7, view, k.policy('C'), witnessTestNet)
		scnSignP2MR(t, tx, 8, view, k.policy('B'), witnessTestNet)
		scnSignP2MR(t, tx, 9, view, stB, witnessTestNet)
	}
	signAll()
	fl := flagsAt(5)
	if err := VerifyScriptFlagsNet(tx, view, fl, witnessTestNet); err != nil {
		t.Fatalf("mixed tx: %v", err)
	}
	spent, _ := resolveSpent(tx, view)
	cost, err := TxVerificationCost(tx, spent, fl)
	want := p2mr.CostP521 + p2mr.CostSHRINCSStateless + p2mr.CostFalcon + p2mr.CostFalcon + p2mr.CostSHRINCSStateless + p2mr.CostSHRINCSStateful
	if err != nil || cost != want {
		t.Fatalf("cost %d want %d (%v)", cost, want, err)
	}
	// Before activation the same transaction is invalid (witness data).
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(0)&^ScriptVerifyP2MR, witnessTestNet); err == nil {
		t.Fatal("witness tx valid before activation")
	}
	// Block containing it connects at activation.
	if err := scnConnect(scnBlock(5, tx), 5, view); err != nil {
		t.Fatalf("connect: %v", err)
	}

	inputErr := func(tx *wire.Tx, view PrevOutView) (int, error) {
		err := VerifyScriptFlagsNet(tx, view, fl, witnessTestNet)
		if err == nil {
			return -1, nil
		}
		var idx int
		if _, scanErr := fmt.Sscanf(err.Error(), "input %d:", &idx); scanErr != nil {
			return -2, err
		}
		return idx, err
	}
	legacyOnly := &witnessTxContext{spent: spent}

	t.Run("other input amount breaks P2MR only", func(t *testing.T) {
		v2 := mapView{}
		for k2, p := range view {
			v2[k2] = p
		}
		key := outpointKey(tx.Vin[0].PrevHash, tx.Vin[0].PrevIdx)
		p := v2[key]
		p.Value++
		v2[key] = p
		if idx, err := inputErr(tx, v2); idx != 2 || !errors.Is(err, p2mr.ErrSignature) {
			t.Fatalf("first failing input %d: %v", idx, err)
		}
		// The legacy inputs themselves still verify (legacy digests do not
		// commit to amounts).
		for _, i := range []int{0, 1, 3, 5, 6} {
			if err := verifyWitnessAwareInput(tx, i, spent[i].PkScript, fl, legacyOnly); err != nil {
				t.Fatalf("legacy input %d: %v", i, err)
			}
		}
	})
	t.Run("other input scriptPubKey breaks P2MR", func(t *testing.T) {
		v2 := mapView{}
		for k2, p := range view {
			v2[k2] = p
		}
		key := outpointKey(tx.Vin[3].PrevHash, tx.Vin[3].PrevIdx)
		p := v2[key]
		p.PkScript = alice.spk // still a valid P2PKH, different bytes
		v2[key] = p
		cache, _ := p2mr.NewSigHashCache(tx, scnSpent(t, tx, v2))
		_, root, _ := p2mr.LeafForSigners(k.policy('A'))
		if _, err := p2mr.VerifyInput(p2mr.InputContext{Tx: tx, Index: 2, Cache: cache, Genesis: GenesisWire(witnessTestNet)}, root); !errors.Is(err, p2mr.ErrSignature) {
			t.Fatalf("changed spent script: %v", err)
		}
	})
	t.Run("changed output keeps NONE inputs valid", func(t *testing.T) {
		c := *tx
		c.Vout = append([]wire.TxOut(nil), tx.Vout...)
		c.Vout[1].Value--
		if idx, err := inputErr(&c, view); idx != 0 {
			t.Fatalf("first failing input %d (want 0, ALL): %v", idx, err)
		}
		for _, i := range []int{3, 5} {
			if err := verifyWitnessAwareInput(&c, i, spent[i].PkScript, fl, legacyOnly); err != nil {
				t.Fatalf("input %d: %v", i, err)
			}
		}
		w, _ := newWitnessTxContext(&c, spent, witnessTestNet)
		for _, i := range []int{2, 4, 7, 8, 9} {
			if err := verifyWitnessAwareInput(&c, i, spent[i].PkScript, fl, w); !errors.Is(err, p2mr.ErrSignature) {
				t.Fatalf("P2MR input %d survived output change: %v", i, err)
			}
		}
	})
	t.Run("added input keeps ANYONECANPAY valid", func(t *testing.T) {
		c := *tx
		c.Vin = append(append([]wire.TxIn(nil), tx.Vin...), scnFund(view, 1, []byte{0x51}))
		sp2, _ := resolveSpent(&c, view)
		w, _ := newWitnessTxContext(&c, sp2, witnessTestNet)
		for _, i := range []int{1, 5, 6} {
			if err := verifyWitnessAwareInput(&c, i, sp2[i].PkScript, fl, w); err != nil {
				t.Fatalf("ACP input %d: %v", i, err)
			}
		}
		for _, i := range []int{0, 3} {
			if err := verifyWitnessAwareInput(&c, i, sp2[i].PkScript, fl, w); err == nil {
				t.Fatalf("non-ACP input %d survived an added input", i)
			}
		}
		for _, i := range []int{2, 4} {
			if err := verifyWitnessAwareInput(&c, i, sp2[i].PkScript, fl, w); !errors.Is(err, p2mr.ErrSignature) {
				t.Fatalf("P2MR input %d survived an added input: %v", i, err)
			}
		}
	})
	t.Run("legacy sequence change", func(t *testing.T) {
		c := *tx
		c.Vin = append([]wire.TxIn(nil), tx.Vin...)
		c.Vin[3].Sequence = 7 // the NONE input's own sequence: its sig breaks
		if idx, _ := inputErr(&c, view); idx != 0 {
			t.Fatalf("ALL input must fail first, got %d", idx)
		}
		sp2, _ := resolveSpent(&c, view)
		w, _ := newWitnessTxContext(&c, sp2, witnessTestNet)
		if err := verifyWitnessAwareInput(&c, 2, sp2[2].PkScript, fl, w); !errors.Is(err, p2mr.ErrSignature) {
			t.Fatalf("P2MR survived sequence change: %v", err)
		}
	})
	t.Run("witness on legacy input rejected", func(t *testing.T) {
		c := *tx
		c.Vin = append([]wire.TxIn(nil), tx.Vin...)
		c.Vin[0].Witness = [][]byte{{1, 2, 3, 4}}
		if idx, err := inputErr(&c, view); idx != 0 || !errors.Is(err, ErrUnexpectedWitness) {
			t.Fatalf("legacy witness in mixed tx: %d %v", idx, err)
		}
	})
	t.Run("scriptSig on P2MR input rejected", func(t *testing.T) {
		c := *tx
		c.Vin = append([]wire.TxIn(nil), tx.Vin...)
		c.Vin[2].Script = []byte{0x00}
		// The budget pass reports it first (p2mr-scriptsig-not-empty); the
		// per-input check would report witness-malleated.
		if idx, err := inputErr(&c, view); idx != 2 || !errors.Is(err, p2mr.ErrScriptSig) {
			t.Fatalf("P2MR scriptSig: %d %v", idx, err)
		}
		sp2, _ := resolveSpent(&c, view)
		w, _ := newWitnessTxContext(&c, sp2, witnessTestNet)
		if err := verifyWitnessAwareInput(&c, 2, sp2[2].PkScript, fl, w); !errors.Is(err, ErrWitnessMalleated) {
			t.Fatalf("per-input P2MR scriptSig: %v", err)
		}
	})
}

// Legacy SINGLE without a matching output uses uint256(1), including
// ANYONECANPAY. Undefined 0x07 uses ALL serialization under consensus
// flags. Both rules also apply beside a native P2MR input.
func TestScnSighashSingleBeyondOutputsWitnessTx(t *testing.T) {
	withP2MRHeight(t, 1)
	k := scnKeys(t)
	a, b := scnNewLegacyKey(0x21), scnNewLegacyKey(0x22)
	ms := scnNewMultisig()
	view := mapView{}
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{
		scnFund(view, 1_00000000, scnSPK(t, k.policy('C'))),
		scnFund(view, 1_00000000, a.spk),
		scnFund(view, 1_00000000, b.spk),
		scnFund(view, 1_00000000, ms.spk),
	}, Vout: []wire.TxOut{{Value: 1_00000000, PkScript: []byte{0x51}}}}
	a.signP2PKH(t, tx, 1, wire.SigHashSingle)
	b.signP2PKH(t, tx, 2, 0x07)
	ms.sign(t, tx, 3, wire.SigHashSingle|wire.SigHashAnyoneCanPay)
	scnSignP2MR(t, tx, 0, view, k.policy('C'), witnessTestNet)
	if d, _ := wire.CalcSignatureHashLegacy(a.spk, wire.SigHashSingle, tx, 1); d != [32]byte{1} {
		t.Fatalf("SIGHASH_SINGLE beyond outputs digest %x", d)
	}
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(5), witnessTestNet); err != nil {
		t.Fatalf("witness tx with SIGHASH_SINGLE beyond outputs: %v", err)
	}
}

// P2MR transactions of every policy, each in its own transaction, plus a
// P2SH multisig and a P2PKH transaction, all connect in one block.
func TestScnEveryTxTypeInOneBlock(t *testing.T) {
	const h = 40
	withP2MRHeight(t, h)
	k := scnKeys(t)
	view := mapView{}
	var txs []*wire.Tx
	signersets := [][]p2mr.KeySigner{
		k.policy('A'), k.policy('B'), k.policy('C'), k.policy('D'),
		{scnStatefulSigner(t)}, {scnStatefulSigner(t), k.falcon},
	}
	for i, s := range signersets {
		tx := &wire.Tx{Version: 2, LockTime: uint32(i), Vin: []wire.TxIn{scnFund(view, 2_00000000, scnSPK(t, s))}}
		tx.Vout = []wire.TxOut{{Value: 1_00000000, PkScript: scnSPK(t, signersets[(i+1)%len(signersets)])}}
		scnSignP2MR(t, tx, 0, view, s, witnessTestNet)
		txs = append(txs, tx)
	}
	al := scnNewLegacyKey(9)
	ptx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 1_00000000, al.spk)}, Vout: []wire.TxOut{{Value: 5000_0000, PkScript: p2mr.ScriptPubKey([32]byte{3})}}}
	al.signP2PKH(t, ptx, 0, wire.SigHashAll)
	ms := scnNewMultisig()
	mtx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 1_00000000, ms.spk)}, Vout: []wire.TxOut{{Value: 5000_0000, PkScript: al.spk}}}
	ms.sign(t, mtx, 0, wire.SigHashAll)
	txs = append(txs, ptx, mtx)
	// A child spends the first P2MR transaction's output in the same block.
	child := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: txs[0].TxHash(), PrevIdx: 0, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 9000_0000, PkScript: []byte{0x51}}}}
	undo := &blockUndoView{}
	undo.addTx(txs[0], h)
	cv := MultiPrevOutView{undo, view}
	scnSignP2MR(t, child, 0, cv, signersets[1], witnessTestNet)
	txs = append(txs, child)
	blk := scnBlock(h, txs...)
	if WitnessCommitmentIndex(blk[0]) < 0 {
		t.Fatal("no commitment added")
	}
	if err := scnConnect(blk, h, view); err != nil {
		t.Fatalf("block: %v", err)
	}
	if err := scnConnect(blk, h-1, view); !errors.Is(err, ErrUnexpectedWitness) {
		t.Fatalf("same block at H-1: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Activation boundary and assumevalid.
// ---------------------------------------------------------------------------

func TestScnActivationBoundaryBlocks(t *testing.T) {
	const H = 100
	withP2MRHeight(t, H)
	k := scnKeys(t)
	signers := k.policy('C')
	spk := scnSPK(t, signers)
	al := scnNewLegacyKey(5)
	for _, h := range []int64{H - 1, H, H + 1} {
		t.Run(fmt.Sprint(h), func(t *testing.T) {
			active := h >= H
			view := mapView{}
			// Empty-witness spend of a P2MR output (anyone-can-spend before H).
			bare := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10_0000, spk)}, Vout: []wire.TxOut{{Value: 5_0000, PkScript: []byte{0x51}}}}
			err := scnConnect(scnBlock(h, bare), h, view)
			if active && !errors.Is(err, p2mr.ErrWitnessStack) {
				t.Fatalf("empty witness at %d: %v", h, err)
			}
			if !active && err != nil {
				t.Fatalf("empty witness before activation: %v", err)
			}
			// Signed spend.
			signed := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10_0000, spk)}, Vout: []wire.TxOut{{Value: 5_0000, PkScript: []byte{0x51}}}}
			scnSignP2MR(t, signed, 0, view, signers, witnessTestNet)
			err = scnConnect(scnBlock(h, signed), h, view)
			if active && err != nil {
				t.Fatalf("signed spend at %d: %v", h, err)
			}
			if !active && !errors.Is(err, ErrUnexpectedWitness) {
				t.Fatalf("signed spend before activation: %v", err)
			}
			// Legacy spend: unchanged at every height.
			lt := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10_0000, al.spk)}, Vout: []wire.TxOut{{Value: 5_0000, PkScript: spk}}}
			al.signP2PKH(t, lt, 0, wire.SigHashAll)
			if err := scnConnect(scnBlock(h, lt), h, view); err != nil {
				t.Fatalf("legacy at %d: %v", h, err)
			}
			if got := P2MRActive(h, witnessTestNet); got != active {
				t.Fatalf("P2MRActive(%d) = %v", h, got)
			}
			if got := flagsAt(h)&ScriptVerifyP2MR != 0; got != active {
				t.Fatalf("flags at %d: %v", h, got)
			}
		})
	}
	if err := SetRegtestP2MRHeight(0); err == nil {
		t.Fatal("height 0 accepted")
	}
	if err := SetRegtestP2MRHeight(H + 5); err != nil || P2MRActivationHeight(chain.Regtest) != H+5 {
		t.Fatalf("SetRegtestP2MRHeight: %v", err)
	}
}

// With assumevalid skipping script execution, the block-wide precheck still
// rejects over-budget and malformed P2MR spends; only signature validity is
// assumed.
func TestScnAssumeValidKeepsPrecheck(t *testing.T) {
	const H = 10
	withP2MRHeight(t, H)
	scnWithAssumeValid(t, 1000)
	if ScriptChecksEnabledAtHeight(H) {
		t.Fatal("assumevalid did not disable script checks")
	}
	k := scnKeys(t)
	synthA := scnSynthetic(t, "A", []byte{p2mr.SuiteP521}, false)
	nTx := int(p2mr.MaxTxCost / synthA.cost)
	cases := []struct {
		name string
		mk   func(view mapView) []*wire.Tx
		want error // nil = accepted
	}{
		{"bad signatures within budget", func(v mapView) []*wire.Tx { return []*wire.Tx{scnTxWithSynth(v, synthA, nTx)} }, nil},
		{"tx budget +1 input", func(v mapView) []*wire.Tx { return []*wire.Tx{scnTxWithSynth(v, synthA, nTx+1)} }, ErrVerificationBudget},
		{"block budget exceeded", func(v mapView) []*wire.Tx {
			var out []*wire.Tx
			for i := int64(0); i <= p2mr.MaxBlockCost/(int64(nTx)*synthA.cost); i++ {
				out = append(out, scnTxWithSynth(v, synthA, nTx))
			}
			return out
		}, ErrVerificationBudget},
		{"bad control byte", func(v mapView) []*wire.Tx {
			tx := scnTxWithSynth(v, synthA, 1)
			w := append([][]byte(nil), synthA.wit...)
			w[len(w)-1] = []byte{0xd2}
			tx.Vin[0].Witness = w
			return []*wire.Tx{tx}
		}, p2mr.ErrControl},
		{"empty witness", func(v mapView) []*wire.Tx {
			tx := scnTxWithSynth(v, synthA, 1)
			tx.Vin[0].Witness = nil
			return []*wire.Tx{tx}
		}, p2mr.ErrWitnessStack},
		{"oversized item", func(v mapView) []*wire.Tx {
			tx := scnTxWithSynth(v, synthA, 1)
			tx.Vin[0].Witness = append(append([][]byte(nil), synthA.wit...), append([]byte{0x50}, make([]byte, p2mr.MaxWitnessItem)...))
			return []*wire.Tx{tx}
		}, p2mr.ErrWitnessItemSize},
		{"unknown leaf version", func(v mapView) []*wire.Tx {
			body := []byte("x")
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(v, 10, p2mr.ScriptPubKey(p2mr.LeafHash(0xc4, body)))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			tx.Vin[0].Witness = [][]byte{body, {0xc5}}
			return []*wire.Tx{tx}
		}, p2mr.ErrLeafVersion},
		{"reserved tapscript leaf zero cost", func(v mapView) []*wire.Tx {
			body := []byte("tapscript")
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(v, 10, p2mr.ScriptPubKey(p2mr.LeafHash(0xc0, body)))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			tx.Vin[0].Witness = [][]byte{body, {0xc1}}
			return []*wire.Tx{tx}
		}, nil},
		{"reserved wayscript leaf zero cost", func(v mapView) []*wire.Tx {
			body := []byte("wayscript")
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(v, 10, p2mr.ScriptPubKey(p2mr.LeafHash(0xc2, body)))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			tx.Vin[0].Witness = [][]byte{body, {0xc3}}
			return []*wire.Tx{tx}
		}, nil},
		{"wrong signer key", func(v mapView) []*wire.Tx {
			tx := scnTxWithSynth(v, synthA, 1)
			w := append([][]byte(nil), synthA.wit...)
			w[1] = append([]byte(nil), w[1]...)
			w[1][1] ^= 1
			tx.Vin[0].Witness = w
			return []*wire.Tx{tx}
		}, p2mr.ErrCommitment},
		{"scriptSig on P2MR", func(v mapView) []*wire.Tx {
			tx := scnTxWithSynth(v, synthA, 1)
			tx.Vin[0].Script = []byte{0x51}
			return []*wire.Tx{tx}
		}, p2mr.ErrScriptSig},
		{"real signature", func(v mapView) []*wire.Tx {
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(v, 10_0000, scnSPK(t, k.policy('C')))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			scnSignP2MR(t, tx, 0, v, k.policy('C'), witnessTestNet)
			return []*wire.Tx{tx}
		}, nil},
		{"reserved leaf zero cost", func(v mapView) []*wire.Tx {
			body := []byte("future")
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(v, 10, p2mr.ScriptPubKey(p2mr.LeafHash(0xd4, body)))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			tx.Vin[0].Witness = [][]byte{body, {0xd5}}
			return []*wire.Tx{tx}
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			view := mapView{}
			blk := scnBlock(H, c.mk(view)...)
			err := scnConnect(blk, H, view)
			if c.want == nil && err != nil {
				t.Fatalf("assumevalid: %v", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("assumevalid: got %v want %v", err, c.want)
			}
		})
	}
	// Without assumevalid, the dummy signatures fail.
	SetGlobalAssumeValid(nil)
	view := mapView{}
	if err := scnConnect(scnBlock(H, scnTxWithSynth(view, synthA, 1)), H, view); !errors.Is(err, p2mr.ErrSignature) {
		t.Fatalf("full validation of dummy signature: %v", err)
	}
	// A witness block without commitment is rejected under assumevalid too.
	scnWithAssumeValid(t, 1000)
	view = mapView{}
	blk := scnBlock(H-1, scnTxWithSynth(view, synthA, 1)) // no commitment added before H
	if err := scnConnect(blk, H, view); !errors.Is(err, ErrUnexpectedWitness) {
		t.Fatalf("missing commitment: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Budget edges derived from the constants.
// ---------------------------------------------------------------------------

// For each policy/mode the largest number of inputs that fits the
// transaction limit passes, and one more fails (in TxVerificationCost, the
// mempool path and the block precheck).
func TestScnTxBudgetEdgesPerPolicy(t *testing.T) {
	withP2MRHeight(t, 1)
	fl := flagsAt(5)
	for _, s := range scnSynths(t) {
		t.Run(s.name, func(t *testing.T) {
			if s.cost > p2mr.MaxInputCost {
				t.Fatalf("single input above input limit: %d", s.cost)
			}
			n := int(p2mr.MaxTxCost / s.cost)
			view := mapView{}
			ok := scnTxWithSynth(view, s, n)
			over := scnTxWithSynth(view, s, n+1)
			spOK, _ := resolveSpent(ok, view)
			spOver, _ := resolveSpent(over, view)
			if c, err := TxVerificationCost(ok, spOK, fl); err != nil || c != int64(n)*s.cost {
				t.Fatalf("%d inputs: cost %d err %v", n, c, err)
			}
			if _, err := TxVerificationCost(over, spOver, fl); !errors.Is(err, ErrVerificationBudget) {
				t.Fatalf("%d inputs: %v", n+1, err)
			}
			if err := PrecheckBlockBudget(scnBlock(5, ok), 5, witnessTestNet, view); err != nil {
				t.Fatalf("precheck %d: %v", n, err)
			}
			if err := PrecheckBlockBudget(scnBlock(5, over), 5, witnessTestNet, view); !errors.Is(err, ErrVerificationBudget) {
				t.Fatalf("precheck %d: %v", n+1, err)
			}
			// The mempool path (VerifyScriptFlagsNet) rejects the over-budget
			// tx before any signature.
			if err := VerifyScriptFlagsNet(over, view, fl, witnessTestNet); !errors.Is(err, ErrVerificationBudget) {
				t.Fatalf("verify %d: %v", n+1, err)
			}
			// Before activation nothing is priced.
			if c, err := TxVerificationCost(over, spOver, flagsAt(0)&^ScriptVerifyP2MR); c != 0 || err != nil {
				t.Fatalf("pre-activation cost %d %v", c, err)
			}
		})
	}
}

// Real P-521 signatures: MaxTxCost/CostP521 inputs verify, one more is
// rejected by the budget before verification.
func TestScnP521TxLimitWithRealSignatures(t *testing.T) {
	withP2MRHeight(t, 1)
	k := scnKeys(t)
	n := int(p2mr.MaxTxCost / p2mr.CostP521)
	if int64(n)*p2mr.CostP521 > p2mr.MaxTxCost || int64(n+1)*p2mr.CostP521 <= p2mr.MaxTxCost {
		t.Fatal("derivation")
	}
	spk := scnSPK(t, k.policy('A'))
	build := func(m int) (*wire.Tx, mapView) {
		view := mapView{}
		tx := &wire.Tx{Version: 1, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		for i := 0; i < m; i++ {
			tx.Vin = append(tx.Vin, scnFund(view, 1000, spk))
		}
		for i := 0; i < m; i++ {
			scnSignP2MR(t, tx, i, view, k.policy('A'), witnessTestNet)
		}
		return tx, view
	}
	tx, view := build(n)
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(5), witnessTestNet); err != nil {
		t.Fatalf("%d P-521 inputs: %v", n, err)
	}
	tx, view = build(n + 1)
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(5), witnessTestNet); !errors.Is(err, ErrVerificationBudget) {
		t.Fatalf("%d P-521 inputs: %v", n+1, err)
	}
}

// A block mixing all policies reaches MaxBlockCost exactly; one more
// cheapest input exceeds it. The composition is solved from the constants.
func TestScnBlockBudgetExactMixed(t *testing.T) {
	withP2MRHeight(t, 1)
	synths := scnSynths(t)
	byName := map[string]scnSynth{}
	for _, s := range synths {
		byName[s.name] = s
	}
	a := byName["A P-521"]
	view := mapView{}
	var txs []*wire.Tx
	var total int64
	perTx := int(p2mr.MaxTxCost / a.cost)
	for total+int64(perTx)*a.cost <= p2mr.MaxBlockCost-p2mr.MaxTxCost {
		txs = append(txs, scnTxWithSynth(view, a, perTx))
		total += int64(perTx) * a.cost
	}
	// Fill the remainder with stateful SHRINCS, Falcon and stateless SHRINCS.
	rem := p2mr.MaxBlockCost - total
	st, fa, sl := byName["B SHRINCS stateful"], byName["C Falcon"], byName["B SHRINCS stateless"]
	found := false
	for z := int64(0); z*sl.cost <= rem && !found; z++ {
		for y := int64(0); z*sl.cost+y*fa.cost <= rem && !found; y++ {
			r := rem - z*sl.cost - y*fa.cost
			if r%st.cost != 0 {
				continue
			}
			x := r / st.cost
			found = true
			for _, part := range []struct {
				s scnSynth
				n int64
			}{{st, x}, {fa, y}, {sl, z}} {
				for part.n > 0 {
					m := int64(p2mr.MaxTxCost / part.s.cost)
					if m > part.n {
						m = part.n
					}
					txs = append(txs, scnTxWithSynth(view, part.s, int(m)))
					total += m * part.s.cost
					part.n -= m
				}
			}
		}
	}
	if !found || total != p2mr.MaxBlockCost {
		t.Fatalf("could not compose %d units (got %d)", p2mr.MaxBlockCost, total)
	}
	if err := PrecheckBlockBudget(scnBlock(5, txs...), 5, witnessTestNet, view); err != nil {
		t.Fatalf("exact block limit: %v", err)
	}
	extra := scnTxWithSynth(view, st, 1)
	if err := PrecheckBlockBudget(scnBlock(5, append(txs, extra)...), 5, witnessTestNet, view); !errors.Is(err, ErrVerificationBudget) {
		t.Fatalf("block limit + %d: %v", st.cost, err)
	}
	// A reserved-leaf spend costs nothing, so it still fits.
	body := []byte("reserved")
	rtx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10, p2mr.ScriptPubKey(p2mr.LeafHash(0xfe, body)))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	rtx.Vin[0].Witness = [][]byte{body, {0xff}}
	if err := PrecheckBlockBudget(scnBlock(5, append(txs, rtx)...), 5, witnessTestNet, view); err != nil {
		t.Fatalf("reserved leaf at full block: %v", err)
	}
	// Before activation the precheck is a no-op.
	withP2MRHeight(t, 100)
	if err := PrecheckBlockBudget(scnBlock(5, append(txs, extra)...), 5, witnessTestNet, view); err != nil {
		t.Fatalf("pre-activation precheck: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Witness item sizes and future witness versions.
// ---------------------------------------------------------------------------

func TestScnAnnexSizeEdgesConsensus(t *testing.T) {
	withP2MRHeight(t, 1)
	k := scnKeys(t)
	signers := k.policy('A')
	_, root, _ := p2mr.LeafForSigners(signers)
	body, _, _ := p2mr.LeafForSigners(signers)
	for _, n := range []int{p2mr.MaxWitnessItem, p2mr.MaxWitnessItem + 1} {
		view := mapView{}
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10_0000, p2mr.ScriptPubKey(root))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		annex := append([]byte{0x50}, make([]byte, n-1)...)
		cache, _ := p2mr.NewSigHashCache(tx, scnSpent(t, tx, view))
		d, _ := p2mr.SpendDigest(tx, 0, cache, GenesisWire(witnessTestNet), annex, p2mr.LeafHash(p2mr.LeafVersion, body), root)
		kc := p2mr.KeyCommitment(p2mr.SuiteP521, k.p521.PublicKey())
		sig, err := k.p521.Sign(p2mr.SignDigest(p2mr.SuiteP521, 0, kc, d))
		if err != nil {
			t.Fatal(err)
		}
		tx.Vin[0].Witness = [][]byte{{}, append(append([]byte{0}, k.p521.PublicKey()...), sig...), body, {0xd3}, annex}
		err = VerifyScriptFlagsNet(tx, view, flagsAt(5), witnessTestNet)
		if n <= p2mr.MaxWitnessItem {
			if err != nil {
				t.Fatalf("annex %d: %v", n, err)
			}
			pol := DefaultStandardPolicy()
			pol.P2MR = true
			if IsWitnessStandard(tx, view, pol) == nil {
				t.Fatal("annex standard")
			}
			if err := scnConnect(scnBlock(5, tx), 5, view); err != nil {
				t.Fatalf("annex block: %v", err)
			}
		} else if !errors.Is(err, p2mr.ErrWitnessItemSize) {
			t.Fatalf("annex %d: %v", n, err)
		}
	}
}

// Witness versions 1 and 3..16 keep upgrade semantics: valid with any
// witness, including items far above 8,192 bytes, zero budget cost, and
// nonstandard for relay.
func TestScnFutureWitnessVersionsLargeWitness(t *testing.T) {
	withP2MRHeight(t, 1)
	fl := flagsAt(5)
	big := make([]byte, 100_000)
	for v := 1; v <= 16; v++ {
		if v == p2mr.WitnessVersion {
			continue
		}
		for _, plen := range []int{2, 20, 32, 40} {
			prog := bytes.Repeat([]byte{byte(v)}, plen)
			spk := append([]byte{byte(0x50 + v), byte(plen)}, prog...)
			view := mapView{}
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10, spk)}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			tx.Vin[0].Witness = [][]byte{big, make([]byte, p2mr.MaxWitnessItem+1), {}, {1}}
			if err := VerifyScriptFlagsNet(tx, view, fl, witnessTestNet); err != nil {
				t.Fatalf("v%d len %d: %v", v, plen, err)
			}
			sp, _ := resolveSpent(tx, view)
			if c, err := TxVerificationCost(tx, sp, fl); c != 0 || err != nil {
				t.Fatalf("v%d cost %d %v", v, c, err)
			}
			if IsWitnessStandard(tx, view, DefaultStandardPolicy()) == nil {
				t.Fatalf("v%d spend standard", v)
			}
			if plen == 32 {
				if err := scnConnect(scnBlock(5, tx), 5, view); err != nil {
					t.Fatalf("v%d block: %v", v, err)
				}
			}
		}
	}
	// v2 with a non-32-byte program is invalid, not an upgrade hook.
	for _, plen := range []int{20, 31, 33, 40} {
		spk := append([]byte{0x52, byte(plen)}, bytes.Repeat([]byte{7}, plen)...)
		view := mapView{}
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10, spk)}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		tx.Vin[0].Witness = [][]byte{{1}}
		if err := VerifyScriptFlagsNet(tx, view, fl, witnessTestNet); !errors.Is(err, ErrWitnessProgramSize) {
			t.Fatalf("v2 len %d: %v", plen, err)
		}
		if err := PrecheckBlockBudget(scnBlock(5, tx), 5, witnessTestNet, view); !errors.Is(err, ErrWitnessProgramSize) {
			t.Fatalf("v2 len %d precheck: %v", plen, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Block template.
// ---------------------------------------------------------------------------

func scnPoolAdd(t *testing.T, pool *mempool.Pool, tx *wire.Tx) string {
	t.Helper()
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	return txidDisplayFromLE(tx.TxHash())
}

// The template keeps the block budget: of eleven full-budget transactions
// only MaxBlockCost/MaxTxCost are selected.
func TestScnTemplateRespectsBlockBudget(t *testing.T) {
	const H = 30
	withP2MRHeight(t, H)
	st := scnSynthetic(t, "stateful", []byte{p2mr.SuiteSHRINCS}, false)
	view := mapView{}
	pool := mempool.New(1000)
	n := int(p2mr.MaxTxCost / st.cost)
	for i := 0; i < 11; i++ {
		tx := &wire.Tx{Version: 1, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		for j := 0; j < n; j++ {
			in := scnFund(view, 1_00000000, st.spk)
			in.Witness = st.wit
			tx.Vin = append(tx.Vin, in)
		}
		scnPoolAdd(t, pool, tx)
	}
	sel, err := SelectBlockTemplateTxsAt(pool, view, MaxBlockWeight, TemplateTarget{Height: H, Net: witnessTestNet})
	if err != nil {
		t.Fatal(err)
	}
	if want := int(p2mr.MaxBlockCost / p2mr.MaxTxCost); len(sel.Txs) != want {
		t.Fatalf("selected %d want %d", len(sel.Txs), want)
	}
	// At H-1 no witness transaction is selected.
	sel, err = SelectBlockTemplateTxsAt(pool, view, MaxBlockWeight, TemplateTarget{Height: H - 1, Net: witnessTestNet})
	if err != nil || len(sel.Txs) != 0 {
		t.Fatalf("H-1 selected %d (%v)", len(sel.Txs), err)
	}
}

// scnBareWitnessProgramSpends are transactions that carry no witness yet
// spend an output whose script is a witness program. Before activation each
// is valid (and can be admitted with AcceptNonStandard); from activation
// each is invalid.
func scnBareWitnessProgramSpends(t *testing.T, view mapView) map[string]*wire.Tx {
	k := scnKeys(t)
	p2mrSPK := scnSPK(t, k.policy('C'))
	v0 := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{7}, 20)...)
	wrapped := p2mr.ScriptPubKey([32]byte{5})
	wh := hash160(wrapped)
	p2sh := append(append([]byte{0xa9, 0x14}, wh[:]...), 0x87)
	out := map[string]*wire.Tx{}
	mk := func(spk, scriptSig []byte) *wire.Tx {
		in := scnFund(view, 1_00000000, spk)
		in.Script = scriptSig
		return &wire.Tx{Version: 1, Vin: []wire.TxIn{in}, Vout: []wire.TxOut{{Value: 50000000, PkScript: []byte{0x51}}}}
	}
	out["P2MR empty witness"] = mk(p2mrSPK, nil)
	out["v0 empty witness"] = mk(v0, nil)
	out["P2SH-wrapped P2MR"] = mk(p2sh, buildSinglePushScript(wrapped))
	return out
}

// Control: the transactions are valid before H and invalid at H, and the
// template at H-1 includes them.
func TestScnTemplateBareWitnessSpendsBeforeActivation(t *testing.T) {
	const H = 20
	withP2MRHeight(t, H)
	view := mapView{}
	pool := mempool.New(1000)
	ids := map[string]string{}
	for name, tx := range scnBareWitnessProgramSpends(t, view) {
		if err := VerifyScriptFlagsNet(tx, view, flagsAt(H-1), witnessTestNet); err != nil {
			t.Fatalf("%s at H-1: %v", name, err)
		}
		if err := VerifyScriptFlagsNet(tx, view, flagsAt(H), witnessTestNet); err == nil {
			t.Fatalf("%s valid at H", name)
		}
		if err := scnConnect(scnBlock(H, tx), H, view); err == nil {
			t.Fatalf("%s: block at H accepted", name)
		}
		ids[name] = scnPoolAdd(t, pool, tx)
	}
	sel, err := SelectBlockTemplateTxsAt(pool, view, MaxBlockWeight, TemplateTarget{Height: H - 1, Net: witnessTestNet})
	if err != nil {
		t.Fatal(err)
	}
	got := templateTestIDs(sel)
	for name, id := range ids {
		if _, ok := got[id]; !ok {
			t.Fatalf("%s missing from H-1 template", name)
		}
	}
}

// BUG reproduction: a transaction admitted before activation that spends a
// witness program without a witness is still selected for the template of
// the activation block, which then fails validation.
func TestScnTemplateExcludesBareWitnessSpendsAtActivation(t *testing.T) {
	const H = 20
	withP2MRHeight(t, H)
	view := mapView{}
	pool := mempool.New(1000)
	ids := map[string]string{}
	for name, tx := range scnBareWitnessProgramSpends(t, view) {
		ids[name] = scnPoolAdd(t, pool, tx)
	}
	for _, h := range []int64{H, H + 1} {
		sel, err := SelectBlockTemplateTxsAt(pool, view, MaxBlockWeight, TemplateTarget{Height: h, Net: witnessTestNet})
		if err != nil {
			t.Fatal(err)
		}
		got := templateTestIDs(sel)
		for name, id := range ids {
			if _, ok := got[id]; ok {
				t.Errorf("height %d: %s selected; the block would be invalid", h, name)
			}
		}
	}
}

// Reserved leaf versions at the item-size edge go through the block path:
// an 8,192-byte body is accepted at zero cost, 8,193 bytes is rejected by
// the precheck.
func TestScnReservedLeafItemSizeInBlock(t *testing.T) {
	withP2MRHeight(t, 1)
	for _, n := range []int{p2mr.MaxWitnessItem, p2mr.MaxWitnessItem + 1} {
		view := mapView{}
		body := bytes.Repeat([]byte{0x42}, n)
		tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 10, p2mr.ScriptPubKey(p2mr.LeafHash(0xd6, body)))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		tx.Vin[0].Witness = [][]byte{make([]byte, n), body, {0xd7}}
		err := scnConnect(scnBlock(5, tx), 5, view)
		if n <= p2mr.MaxWitnessItem && err != nil {
			t.Fatalf("reserved body %d: %v", n, err)
		}
		if n > p2mr.MaxWitnessItem && !errors.Is(err, p2mr.ErrWitnessItemSize) {
			t.Fatalf("reserved body %d: %v", n, err)
		}
	}
}

// Serial and parallel script checking give the same verdict and the same
// failing input for a bad P2MR signature in a mixed block.
func TestScnParallelScriptChecksP2MR(t *testing.T) {
	const h = 7
	withP2MRHeight(t, 1)
	k := scnKeys(t)
	al := scnNewLegacyKey(0x33)
	view := mapView{}
	legacy := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 1_00000000, al.spk)}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	al.signP2PKH(t, legacy, 0, wire.SigHashAll)
	good := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 1_00000000, scnSPK(t, k.policy('A')))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	scnSignP2MR(t, good, 0, view, k.policy('A'), witnessTestNet)
	bad := &wire.Tx{Version: 1, Vin: []wire.TxIn{scnFund(view, 1_00000000, al.spk), scnFund(view, 1_00000000, scnSPK(t, k.policy('C')))}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	al.signP2PKH(t, bad, 0, wire.SigHashAll)
	scnSignP2MR(t, bad, 1, view, k.policy('C'), witnessTestNet)
	w := bad.Vin[1].Witness
	sig := append([]byte(nil), w[1]...)
	sig[len(sig)-3] ^= 0x01
	bad.Vin[1].Witness = [][]byte{w[0], sig, w[2], w[3]}

	run := func(procs int, txs ...*wire.Tx) error {
		prev := runtime.GOMAXPROCS(procs)
		defer runtime.GOMAXPROCS(prev)
		return scnConnect(scnBlock(h, txs...), h, view)
	}
	for _, p := range []int{1, 4} {
		if err := run(p, legacy, good); err != nil {
			t.Fatalf("procs %d valid block: %v", p, err)
		}
	}
	serial, parallel := run(1, legacy, good, bad), run(4, legacy, good, bad)
	if !errors.Is(serial, p2mr.ErrSignature) || !errors.Is(parallel, p2mr.ErrSignature) {
		t.Fatalf("serial %v parallel %v", serial, parallel)
	}
	if !strings.Contains(serial.Error(), "tx 3: input 1:") || serial.Error() != parallel.Error() {
		t.Fatalf("serial %q parallel %q", serial, parallel)
	}
}

func TestScnTemplateLegacyMinerExcludesWitnessFamily(t *testing.T) {
	const H = 30
	withP2MRHeight(t, H)
	st := scnSynthetic(t, "stateful", []byte{p2mr.SuiteSHRINCS}, false)
	view := mapView{}
	pool := mempool.New(10)
	spend := func(in wire.TxIn, value int64) *wire.Tx {
		return &wire.Tx{Version: 1, Vin: []wire.TxIn{in}, Vout: []wire.TxOut{{Value: value, PkScript: []byte{0x51}}}}
	}
	input := scnFund(view, 100_000_000, st.spk)
	input.Witness = st.wit
	parent := spend(input, 90_000_000)
	scnPoolAdd(t, pool, parent)
	scnPoolAdd(t, pool, spend(wire.TxIn{PrevHash: parent.TxHash(), Sequence: 0xffffffff}, 30_000_000))
	other := scnPoolAdd(t, pool, spend(scnFund(view, 100_000_000, []byte{0x51}), 80_000_000))

	target := TemplateTarget{Height: H, Net: witnessTestNet, ExcludeWitness: true}
	legacy, err := SelectBlockTemplateTxsAt(pool, view, MaxBlockWeight, target)
	if err != nil || len(legacy.Txs) != 1 || legacy.Txs[0].TxID != other || legacy.TotalFees != 20_000_000 {
		t.Fatalf("legacy selection: %+v, %v", legacy, err)
	}
	target.ExcludeWitness = false
	full, err := SelectBlockTemplateTxsAt(pool, view, MaxBlockWeight, target)
	if err != nil || len(full.Txs) != 3 || full.TotalFees != 90_000_000 {
		t.Fatalf("witness selection: %+v, %v", full, err)
	}
}
