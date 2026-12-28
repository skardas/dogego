// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// witnessTestNet is any network other than mainnet and reboot testnet, which
// the activation code treats as regtest.
var witnessTestNet = chain.Network(2)

func withP2MRHeight(t *testing.T, h int64) {
	t.Helper()
	old := regtestP2MRHeight.Load()
	regtestP2MRHeight.Store(h)
	t.Cleanup(func() { regtestP2MRHeight.Store(old) })
}

type mapView map[[36]byte]PrevOut

func (m mapView) Lookup(h [32]byte, i uint32) (PrevOut, bool) {
	p, ok := m[outpointKey(h, i)]
	return p, ok
}

type witnessFixture struct {
	shr    *p2mr.SHRINCSSigner
	falcon *p2mr.FalconSigner
}

var wf *witnessFixture

func fixture(t testing.TB) *witnessFixture {
	if wf != nil {
		return wf
	}
	seed := bytes.Repeat([]byte{7}, 48)
	_, sk, err := shrincs.GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	fpk, fsk, err := falconpadded.GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	wf = &witnessFixture{shr: &p2mr.SHRINCSSigner{Key: sk}, falcon: &p2mr.FalconSigner{Public: fpk, Private: fsk, Rand: rand.Reader}}
	return wf
}

func (f *witnessFixture) policyD() []p2mr.KeySigner {
	return []p2mr.KeySigner{f.shr, f.falcon}
}

// p2mrSpend builds a tx spending one P2MR output and signs it.
func p2mrSpend(t *testing.T, signers []p2mr.KeySigner, net chain.Network) (*wire.Tx, mapView) {
	t.Helper()
	_, root, err := p2mr.LeafForSigners(signers)
	if err != nil {
		t.Fatal(err)
	}
	prev := [32]byte{0xaa}
	view := mapView{outpointKey(prev, 0): {Value: 5_00000000, PkScript: p2mr.ScriptPubKey(root), Height: 1}}
	tx := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: prev, PrevIdx: 0, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 4_00000000, PkScript: p2mr.ScriptPubKey([32]byte{1})}},
	}
	cache, err := p2mr.NewSigHashCache(tx, []p2mr.SpentOutput{{Value: 5_00000000, PkScript: p2mr.ScriptPubKey(root)}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := p2mr.SignInput(tx, 0, cache, GenesisWire(net), signers)
	if err != nil {
		t.Fatal(err)
	}
	tx.Vin[0].Witness = w
	return tx, view
}

func flagsAt(h int64) ScriptVerifyFlags {
	return ScriptFlagsForChain(h, witnessTestNet, nil)
}

func TestP2MRActivationBoundary(t *testing.T) {
	withP2MRHeight(t, 100)
	if P2MRActive(99, witnessTestNet) || !P2MRActive(100, witnessTestNet) {
		t.Fatal("activation boundary")
	}
	if P2MRActive(1<<40, chain.MainnetDogecoin) || P2MRActive(1<<40, chain.RebootTestnet) {
		t.Fatal("mainnet/testnet must stay unscheduled")
	}
	if flagsAt(99)&ScriptVerifyP2MR != 0 || flagsAt(100)&ScriptVerifyP2MR == 0 {
		t.Fatal("flags")
	}
	f := fixture(t)
	tx, view := p2mrSpend(t, f.policyD(), witnessTestNet)
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(99), witnessTestNet); err == nil {
		t.Fatal("witness spend accepted before activation")
	}
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(100), witnessTestNet); err != nil {
		t.Fatalf("valid policy D spend rejected: %v", err)
	}
	// Changed payment fails.
	tx.Vout[0].Value--
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(100), witnessTestNet); !errors.Is(err, p2mr.ErrSignature) {
		t.Fatalf("changed payment: %v", err)
	}
}

func TestP2MRSpendBindsNetwork(t *testing.T) {
	withP2MRHeight(t, 1)
	f := fixture(t)
	tx, view := p2mrSpend(t, []p2mr.KeySigner{f.falcon}, chain.MainnetDogecoin)
	// Signed for the mainnet genesis, verified on regtest: fails.
	if err := VerifyScriptFlagsNet(tx, view, flagsAt(10), witnessTestNet); !errors.Is(err, p2mr.ErrSignature) {
		t.Fatalf("cross-network spend: %v", err)
	}
}

func legacyTx(prev [32]byte) *wire.Tx {
	return &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: prev, PrevIdx: 0, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
}

func TestReservedWitnessVersions(t *testing.T) {
	withP2MRHeight(t, 1)
	fl := flagsAt(5)
	prev := [32]byte{3}
	cases := []struct {
		name    string
		spk     []byte
		witness [][]byte
		script  []byte
		want    error
	}{
		{"v0 keyhash", append([]byte{0x00, 0x14}, bytes.Repeat([]byte{7}, 20)...), [][]byte{{1}}, nil, ErrWitnessV0},
		{"v0 scripthash", append([]byte{0x00, 0x20}, bytes.Repeat([]byte{7}, 32)...), [][]byte{{1}}, nil, ErrWitnessV0},
		{"v1 reserved", append([]byte{0x51, 0x20}, bytes.Repeat([]byte{7}, 32)...), [][]byte{{1}}, nil, nil},
		{"v3 reserved", append([]byte{0x53, 0x10}, bytes.Repeat([]byte{7}, 16)...), nil, nil, nil},
		{"v16 reserved", append([]byte{0x60, 0x02}, 1, 2), [][]byte{{9}}, nil, nil},
		{"v2 wrong length", append([]byte{0x52, 0x14}, bytes.Repeat([]byte{7}, 20)...), [][]byte{{1}}, nil, ErrWitnessProgramSize},
		{"v1 all-zero program", append([]byte{0x51, 0x20}, make([]byte, 32)...), nil, nil, errAny},
		{"v1 negative-zero program", append(append([]byte{0x51, 0x02}, 0x00), 0x80), nil, nil, errAny},
		{"v1 with scriptSig", append([]byte{0x51, 0x20}, bytes.Repeat([]byte{7}, 32)...), [][]byte{{1}}, []byte{0x51}, ErrWitnessMalleated},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx := legacyTx(prev)
			tx.Vin[0].Witness = c.witness
			tx.Vin[0].Script = c.script
			view := mapView{outpointKey(prev, 0): {Value: 10, PkScript: c.spk}}
			err := VerifyScriptFlagsNet(tx, view, fl, witnessTestNet)
			if c.want == nil && err != nil {
				t.Fatalf("got %v", err)
			}
			if c.want == errAny && err == nil {
				t.Fatal("accepted")
			}
			if c.want != nil && c.want != errAny && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

var errAny = errors.New("any error")

func TestP2SHWrappedPrograms(t *testing.T) {
	withP2MRHeight(t, 1)
	prev := [32]byte{4}
	push := func(b []byte) []byte { return append([]byte{byte(len(b))}, b...) }
	p2mrRedeem := p2mr.ScriptPubKey([32]byte{5})
	v0 := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{7}, 20)...)
	v1 := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{7}, 32)...)
	v1zero := append([]byte{0x51, 0x20}, make([]byte, 32)...)
	for _, c := range []struct {
		name      string
		redeem    []byte
		scriptSig []byte
		want      error
	}{
		{"p2mr", p2mrRedeem, push(p2mrRedeem), ErrWrappedP2MR},
		{"v0", v0, push(v0), ErrWitnessV0},
		{"v1 reserved", v1, push(v1), nil},
		{"v1 zero program", v1zero, push(v1zero), errAny},
		// Core WITNESS_MALLEATED_P2SH: anything but the exact single push.
		{"p2mr with OP_0 prefix", p2mrRedeem, append([]byte{0x00}, push(p2mrRedeem)...), ErrWitnessMalleatedSH},
		{"p2mr with OP_1 prefix", p2mrRedeem, append([]byte{0x51}, push(p2mrRedeem)...), ErrWitnessMalleatedSH},
		{"v0 with OP_0 prefix", v0, append([]byte{0x00}, push(v0)...), ErrWitnessMalleatedSH},
		{"v1 non-minimal push", v1, append([]byte{0x4c, byte(len(v1))}, v1...), ErrWitnessMalleatedSH},
		{"v1 two pushes", v1, append(push([]byte{1}), push(v1)...), ErrWitnessMalleatedSH},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := hash160(c.redeem)
			spk := append(append([]byte{0xa9, 0x14}, h[:]...), 0x87)
			tx := legacyTx(prev)
			tx.Vin[0].Script = c.scriptSig
			view := mapView{outpointKey(prev, 0): {Value: 10, PkScript: spk}}
			for _, fl := range []ScriptVerifyFlags{flagsAt(5), flagsAt(5) &^ ScriptVerifyMinimalData} {
				err := VerifyScriptFlagsNet(tx, view, fl, witnessTestNet)
				switch {
				case c.want == nil && err != nil:
					t.Fatalf("got %v", err)
				case c.want == errAny && err == nil:
					t.Fatal("accepted")
				case c.want != nil && c.want != errAny && !errors.Is(err, c.want):
					t.Fatalf("got %v want %v", err, c.want)
				}
			}
			// Spending a wrapped witness program is never standard.
			if err := IsWitnessStandard(tx, view, DefaultStandardPolicy()); err == nil {
				t.Fatal("wrapped witness program spend is standard")
			}
		})
	}
}

func p2pkhSpk(b byte) []byte {
	return append(append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{b}, 20)...), 0x88, 0xac)
}

func TestPMKBReservationFraming(t *testing.T) {
	withP2MRHeight(t, 1)
	fl := flagsAt(5)
	mk := func(n int) (*wire.Tx, []PrevOut) {
		tx := &wire.Tx{Version: 1, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		var spent []PrevOut
		for i := 0; i < n; i++ {
			tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: [32]byte{byte(i + 1)}})
			spent = append(spent, PrevOut{Value: 10, PkScript: p2pkhSpk(byte(i))})
		}
		return tx, spent
	}
	item := func(n int) []byte {
		b := make([]byte, n)
		copy(b, PMKBPrefix)
		return b
	}
	cases := []struct {
		name string
		set  func(tx *wire.Tx)
		ok   bool
	}{
		{"4 bytes", func(tx *wire.Tx) { tx.Vin[0].Witness = [][]byte{item(4)} }, true},
		{"8192 bytes", func(tx *wire.Tx) { tx.Vin[0].Witness = [][]byte{item(8192)} }, true},
		{"3 bytes", func(tx *wire.Tx) { tx.Vin[0].Witness = [][]byte{[]byte("PMK")} }, false},
		{"8193 bytes", func(tx *wire.Tx) { tx.Vin[0].Witness = [][]byte{item(8193)} }, false},
		{"wrong prefix", func(tx *wire.Tx) { tx.Vin[0].Witness = [][]byte{[]byte{0x44, 0x4d, 0x53, 0x32}} }, false},
		{"two items", func(tx *wire.Tx) { tx.Vin[0].Witness = [][]byte{item(10), item(10)} }, false},
		{"wrong input", func(tx *wire.Tx) { tx.Vin[1].Witness = [][]byte{item(10)} }, false},
		{"extra witness on input 1", func(tx *wire.Tx) {
			tx.Vin[0].Witness = [][]byte{item(10)}
			tx.Vin[1].Witness = [][]byte{{1}}
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx, spent := mk(2)
			c.set(tx)
			err := CheckWitnessContainer(tx, spent, fl)
			if c.ok != (err == nil) {
				t.Fatalf("got %v", err)
			}
			if c.ok && !HasPMKBReservation(tx, spent) {
				t.Fatal("HasPMKBReservation")
			}
		})
	}
	// Before activation any witness is invalid.
	tx, spent := mk(1)
	tx.Vin[0].Witness = [][]byte{item(10)}
	if err := CheckWitnessContainer(tx, spent, flagsAt(0)); err == nil {
		t.Fatal("reservation accepted before activation")
	}
	// A mixed tx (P2PKH + non-P2PKH) gets no reservation: the P2PKH input's
	// witness is unexpected.
	w := &witnessTxContext{spent: []PrevOut{{PkScript: p2pkhSpk(1)}, {PkScript: []byte{0x51}}}}
	w.p2pkhOnly = allSpentP2PKH(w.spent)
	mixed := &wire.Tx{Version: 1, Vin: []wire.TxIn{{Witness: [][]byte{item(10)}}, {}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if err := verifyWitnessAwareInput(mixed, 0, p2pkhSpk(1), fl, w); !errors.Is(err, ErrUnexpectedWitness) {
		t.Fatalf("mixed: %v", err)
	}
}

func TestStandardnessOfWitness(t *testing.T) {
	withP2MRHeight(t, 1)
	f := fixture(t)
	tx, view := p2mrSpend(t, []p2mr.KeySigner{f.falcon}, witnessTestNet)
	pol := DefaultStandardPolicy()
	if err := IsWitnessStandard(tx, view, pol); err == nil {
		t.Fatal("P2MR spend must be nonstandard when policy disables P2MR")
	}
	pol.P2MR = true
	if err := IsWitnessStandard(tx, view, pol); err != nil {
		t.Fatalf("standard P2MR spend: %v", err)
	}
	if !IsStandardScript(p2mr.ScriptPubKey([32]byte{}), pol) {
		t.Fatal("P2MR output standard after activation")
	}
	pol.P2MR = false
	if IsStandardScript(p2mr.ScriptPubKey([32]byte{}), pol) {
		t.Fatal("P2MR output nonstandard before activation")
	}
	// PMKB reservation is nonstandard by default.
	ltx := legacyTx([32]byte{9})
	ltx.Vin[0].Witness = [][]byte{[]byte("PMKBabcd")}
	lview := mapView{outpointKey([32]byte{9}, 0): {Value: 10, PkScript: p2pkhSpk(1)}}
	if err := IsWitnessStandard(ltx, lview, DefaultStandardPolicy()); err == nil || !strings.Contains(err.Error(), "pmkb") {
		t.Fatalf("PMKB relay: %v", err)
	}
}

func buildBlock(txs ...*wire.Tx) []*wire.Tx { return txs }

func coinbaseWith(commit bool, txs []*wire.Tx) *wire.Tx {
	cb := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevIdx: 0xffffffff, Script: []byte{0x01, 0x05}, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	if commit {
		all := append([]*wire.Tx{cb}, txs...)
		reserved := make([]byte, 32)
		cb.Vin[0].Witness = [][]byte{reserved}
		c := WitnessCommitment(WitnessMerkleRoot(all), reserved)
		cb.Vout = append(cb.Vout, wire.TxOut{PkScript: WitnessCommitmentScript(c)})
	}
	return cb
}

func TestBlockWitnessCommitment(t *testing.T) {
	withP2MRHeight(t, 10)
	f := fixture(t)
	spend, _ := p2mrSpend(t, []p2mr.KeySigner{f.falcon}, witnessTestNet)
	// Valid commitment.
	cb := coinbaseWith(true, []*wire.Tx{spend})
	if err := CheckBlockWitness(buildBlock(cb, spend), 10, witnessTestNet); err != nil {
		t.Fatalf("valid commitment: %v", err)
	}
	// Before activation witness data is unexpected.
	if err := CheckBlockWitness(buildBlock(cb, spend), 9, witnessTestNet); !errors.Is(err, ErrUnexpectedWitness) {
		t.Fatalf("pre-activation: %v", err)
	}
	// Missing commitment.
	if err := CheckBlockWitness(buildBlock(coinbaseWith(false, nil), spend), 10, witnessTestNet); !errors.Is(err, ErrUnexpectedWitness) {
		t.Fatalf("missing commitment: %v", err)
	}
	// Wrong commitment (witness changed after committing).
	bad := coinbaseWith(true, []*wire.Tx{spend})
	spend2, _ := p2mrSpend(t, []p2mr.KeySigner{f.falcon}, witnessTestNet) // new random Falcon nonce
	if err := CheckBlockWitness(buildBlock(bad, spend2), 10, witnessTestNet); err == nil || !strings.Contains(err.Error(), "merkle") {
		t.Fatalf("wrong commitment: %v", err)
	}
	// Reserved value of the wrong size.
	cb3 := coinbaseWith(true, []*wire.Tx{spend})
	cb3.Vin[0].Witness = [][]byte{make([]byte, 31)}
	if err := CheckBlockWitness(buildBlock(cb3, spend), 10, witnessTestNet); err == nil || !strings.Contains(err.Error(), "nonce-size") {
		t.Fatalf("nonce size: %v", err)
	}
	// No witness anywhere: fine with or without commitment.
	if err := CheckBlockWitness(buildBlock(coinbaseWith(false, nil), legacyTx([32]byte{1})), 10, witnessTestNet); err != nil {
		t.Fatal(err)
	}
}

func TestPrecheckBlockBudget(t *testing.T) {
	withP2MRHeight(t, 1)
	// Synthesize P2MR inputs with known cost without signing: stateful
	// SHRINCS framing priced at 200 units each. Signatures are never checked
	// by the precheck.
	pk := make([]byte, 48)
	body, root, err := p2mr.PolicyLeaf(p2mr.PolicyB, pk)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, p2mr.SHRINCSSignatureSize(254))
	sig[0] = 254
	item := append(append([]byte{0}, pk...), sig...)
	witness := [][]byte{{}, item, body, {0xd3}}
	view := mapView{}
	mkTx := func(id byte, inputs int) *wire.Tx {
		tx := &wire.Tx{Version: 1, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
		for i := 0; i < inputs; i++ {
			prev := [32]byte{id, byte(i), byte(i >> 8)}
			view[outpointKey(prev, 0)] = PrevOut{Value: 10, PkScript: p2mr.ScriptPubKey(root), Height: 1}
			tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: prev, Witness: witness})
		}
		return tx
	}
	cb := coinbaseWith(false, nil)
	// 200 inputs x 200 = 40,000: transaction limit, equality passes.
	txOK := mkTx(1, 200)
	if err := PrecheckBlockBudget([]*wire.Tx{cb, txOK}, 5, witnessTestNet, view); err != nil {
		t.Fatalf("exact tx limit: %v", err)
	}
	if err := PrecheckBlockBudget([]*wire.Tx{cb, mkTx(2, 201)}, 5, witnessTestNet, view); !errors.Is(err, ErrVerificationBudget) {
		t.Fatalf("tx limit +1: %v", err)
	}
	// Ten 40,000-unit transactions reach the 400,000 block limit exactly.
	blk := []*wire.Tx{cb}
	for i := 0; i < 10; i++ {
		blk = append(blk, mkTx(byte(10+i), 200))
	}
	if err := PrecheckBlockBudget(blk, 5, witnessTestNet, view); err != nil {
		t.Fatalf("exact block limit: %v", err)
	}
	if err := PrecheckBlockBudget(append(blk, mkTx(30, 1)), 5, witnessTestNet, view); !errors.Is(err, ErrVerificationBudget) {
		t.Fatalf("block limit +200: %v", err)
	}
	// Forward reference and double spend are rejected.
	child := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: txOK.TxHash()}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if err := PrecheckBlockBudget([]*wire.Tx{cb, child, txOK}, 5, witnessTestNet, view); err == nil {
		t.Fatal("forward reference accepted")
	}
	if err := PrecheckBlockBudget([]*wire.Tx{cb, txOK, mkTx(1, 1)}, 5, witnessTestNet, view); err == nil {
		t.Fatal("double spend accepted")
	}
	// Same-block spend in order is fine.
	if err := PrecheckBlockBudget([]*wire.Tx{cb, txOK, child}, 5, witnessTestNet, view); err != nil {
		t.Fatalf("same-block spend: %v", err)
	}
	// A reserved leaf version costs zero.
	rbody := []byte("future")
	rroot := p2mr.LeafHash(0xd4, rbody)
	prev := [32]byte{0xee}
	view[outpointKey(prev, 0)] = PrevOut{Value: 10, PkScript: p2mr.ScriptPubKey(rroot), Height: 1}
	rtx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: prev, Witness: [][]byte{rbody, {0xd5}}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if c, err := TxVerificationCost(rtx, []PrevOut{view[outpointKey(prev, 0)]}, flagsAt(5)); err != nil || c != 0 {
		t.Fatalf("reserved cost %d %v", c, err)
	}
	if err := VerifyScriptFlagsNet(rtx, view, flagsAt(5), witnessTestNet); err != nil {
		t.Fatalf("reserved leaf spend: %v", err)
	}
}

func TestSuperfluousWitnessRejected(t *testing.T) {
	// version | 00 01 | 1 input | 1 output | empty witness | locktime
	raw := []byte{1, 0, 0, 0, 0x00, 0x01, 0x01}
	raw = append(raw, make([]byte, 36)...)
	raw = append(raw, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01)
	raw = append(raw, make([]byte, 8)...)
	raw = append(raw, 0x01, 0x51, 0x00, 0, 0, 0, 0)
	if _, err := wire.DeserializeTx(raw); err == nil || !strings.Contains(err.Error(), "superfluous") {
		t.Fatalf("got %v", err)
	}
}

func TestPolicySizeUsesVsize(t *testing.T) {
	tx := legacyTx([32]byte{1})
	if TxPolicySize(tx) != len(tx.SerializeForHash()) {
		t.Fatal("legacy size changed")
	}
	tx.Vin[0].Witness = [][]byte{make([]byte, 400)}
	vs, _ := wire.TransactionVirtualSize(tx)
	if TxPolicySize(tx) != vs || vs <= len(tx.SerializeForHash()) || vs >= len(tx.SerializeForHash())+400 {
		t.Fatalf("vsize %d", TxPolicySize(tx))
	}
}

func TestAddWitnessCommitment(t *testing.T) {
	withP2MRHeight(t, 10)
	f := fixture(t)
	spend, _ := p2mrSpend(t, []p2mr.KeySigner{f.falcon}, witnessTestNet)
	cb := coinbaseWith(false, nil)
	txs := []*wire.Tx{cb, spend}
	if AddWitnessCommitment(txs, 9, witnessTestNet) {
		t.Fatal("commitment before activation")
	}
	if !AddWitnessCommitment(txs, 10, witnessTestNet) {
		t.Fatal("no commitment")
	}
	if err := CheckBlockWitness(txs, 10, witnessTestNet); err != nil {
		t.Fatal(err)
	}
	// Idempotent: a second call replaces the commitment.
	AddWitnessCommitment(txs, 10, witnessTestNet)
	if len(cb.Vout) != 2 {
		t.Fatalf("outputs %d", len(cb.Vout))
	}
	if err := CheckBlockWitness(txs, 10, witnessTestNet); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(DefaultWitnessCommitmentScript(txs[1:]), cb.Vout[1].PkScript) {
		t.Fatal("default_witness_commitment mismatch")
	}
	// Legacy-only block: no commitment, coinbase unchanged.
	cb2 := coinbaseWith(false, nil)
	if AddWitnessCommitment([]*wire.Tx{cb2, legacyTx([32]byte{1})}, 10, witnessTestNet) || cb2.HasWitness() {
		t.Fatal("commitment on legacy block")
	}
}
