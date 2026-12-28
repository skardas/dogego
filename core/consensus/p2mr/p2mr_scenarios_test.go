// SPDX-License-Identifier: MIT

package p2mr

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// scnP2PKH is an exact P2PKH script used as a non-P2MR spent output.
func scnP2PKH(b byte) []byte {
	s := []byte{0x76, 0xa9, 0x14}
	s = append(s, bytes.Repeat([]byte{b}, 20)...)
	return append(s, 0x88, 0xac)
}

// scnSignerSet names one signing configuration a P2MR output can commit to.
type scnSignerSet struct {
	name     string
	policy   Policy
	signers  func(t testing.TB) []KeySigner
	wantCost int64
}

// scnStatefulKey is a SHRINCS key used only for stateful signing here, so
// the shared fixture key's stateful counters stay free for other tests.
var (
	scnStatefulKey  *shrincs.PrivateKey
	scnStatefulNext uint64
)

// scnStateful returns a stateful SHRINCS signer at the next unused counter
// of the dedicated key (the key refuses a reused counter).
func scnStateful(t testing.TB) *SHRINCSSigner {
	t.Helper()
	if scnStatefulKey == nil {
		_, sk, err := shrincs.GenerateKey(bytes.Repeat([]byte{0x5c}, 48))
		if err != nil {
			t.Fatal(err)
		}
		scnStatefulKey = sk
	}
	// Reserve the counter now: several signers may exist before any signs.
	st := shrincs.NewStatefulSigner(scnStatefulKey, scnStatefulNext, func(uint64) error { return nil })
	scnStatefulNext++
	return &SHRINCSSigner{Key: scnStatefulKey, State: st}
}

// scnSignerSets covers every policy and SHRINCS mode the code supports.
func scnSignerSets() []scnSignerSet {
	return []scnSignerSet{
		{"A/P-521", PolicyA, func(t testing.TB) []KeySigner { return []KeySigner{keys(t).p521} }, CostP521},
		{"B/SHRINCS-stateless", PolicyB, func(t testing.TB) []KeySigner { return []KeySigner{keys(t).shr} }, CostSHRINCSStateless},
		{"B/SHRINCS-stateful", PolicyB, func(t testing.TB) []KeySigner { return []KeySigner{scnStateful(t)} }, CostSHRINCSStateful},
		{"C/Falcon", PolicyC, func(t testing.TB) []KeySigner { return []KeySigner{keys(t).falcon} }, CostFalcon},
		{"D/SHRINCS-stateless+Falcon", PolicyD, func(t testing.TB) []KeySigner { return []KeySigner{keys(t).shr, keys(t).falcon} }, CostSHRINCSStateless + CostFalcon},
		{"D/SHRINCS-stateful+Falcon", PolicyD, func(t testing.TB) []KeySigner { return []KeySigner{scnStateful(t), keys(t).falcon} }, CostSHRINCSStateful + CostFalcon},
		{"B/SHRINCS-stateless-hedged", PolicyB, func(t testing.TB) []KeySigner {
			return []KeySigner{&SHRINCSSigner{Key: keys(t).shr.Key, Rand: rand.Reader}}
		}, CostSHRINCSStateless},
	}
}

// One transaction spends one P2MR output of every policy/mode plus a
// legacy input. Each P2MR input verifies with its own index and is priced
// from the constants; the DIP examples (D = 550 stateful, 1,100 stateless)
// hold.
func TestScnAllPoliciesInOneTransaction(t *testing.T) {
	if CostSHRINCSStateful+CostFalcon != 550 || CostSHRINCSStateless+CostFalcon != 1100 {
		t.Fatal("DIP policy D examples no longer match the constants")
	}
	sets := scnSignerSets()
	tx := &wire.Tx{Version: 2, LockTime: 77}
	var spent []SpentOutput
	var roots [][32]byte
	signers := make([][]KeySigner, len(sets))
	for i, s := range sets {
		signers[i] = s.signers(t)
		_, root, err := LeafForSigners(signers[i])
		if err != nil {
			t.Fatal(err)
		}
		p, err := PolicyOf(signers[i])
		if err != nil || p != s.policy {
			t.Fatalf("%s: PolicyOf %v %v", s.name, p, err)
		}
		roots = append(roots, root)
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: [32]byte{0x10, byte(i)}, PrevIdx: uint32(i), Sequence: 0xfffffffe - uint32(i)})
		spent = append(spent, SpentOutput{Value: int64(1_00000000 * (i + 1)), PkScript: ScriptPubKey(root)})
	}
	// A legacy input in the middle of the vector.
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: [32]byte{0x99}, Sequence: 0xffffffff})
	spent = append(spent, SpentOutput{Value: 5_0000, PkScript: scnP2PKH(1)})
	tx.Vout = []wire.TxOut{
		{Value: 3_00000000, PkScript: ScriptPubKey([32]byte{7})},
		{Value: 1, PkScript: scnP2PKH(2)},
	}
	cache, err := NewSigHashCache(tx, spent)
	if err != nil {
		t.Fatal(err)
	}
	for i := range sets {
		w, err := SignInput(tx, i, cache, mainnetGenesisWire, signers[i])
		if err != nil {
			t.Fatalf("%s: %v", sets[i].name, err)
		}
		tx.Vin[i].Witness = w
	}
	var total int64
	for i, s := range sets {
		sp, err := VerifyInput(InputContext{Tx: tx, Index: i, Cache: cache, Genesis: mainnetGenesisWire}, roots[i])
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if sp.Policy != s.policy || sp.Cost != s.wantCost {
			t.Fatalf("%s: policy %v cost %d want %d", s.name, sp.Policy, sp.Cost, s.wantCost)
		}
		c, err := InputCost(&tx.Vin[i], roots[i], nil)
		if err != nil || c != s.wantCost {
			t.Fatalf("%s: InputCost %d %v", s.name, c, err)
		}
		if !IsStandardSpend(tx.Vin[i].Witness, roots[i]) {
			t.Fatalf("%s: nonstandard", s.name)
		}
		total += c
		// Every input's witness is bound to its own index: verifying it at
		// any other P2MR index fails (root or signature).
		other := (i + 1) % len(sets)
		moved := *tx
		moved.Vin = append([]wire.TxIn(nil), tx.Vin...)
		moved.Vin[other].Witness = tx.Vin[i].Witness
		if _, err := VerifyInput(InputContext{Tx: &moved, Index: other, Cache: cache, Genesis: mainnetGenesisWire}, roots[i]); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s: replay at index %d: %v", s.name, other, err)
		}
	}
	if total > MaxTxCost {
		t.Fatalf("fixture cost %d above the tx limit", total)
	}
}

// The spend digest commits to every field the DIP lists. Each mutation of
// the transaction or of the spent-output vector invalidates input 0.
func TestScnDigestBindsEveryField(t *testing.T) {
	k := keys(t)
	signers := []KeySigner{k.p521}
	_, root, err := LeafForSigners(signers)
	if err != nil {
		t.Fatal(err)
	}
	base := func() (*wire.Tx, []SpentOutput) {
		tx := &wire.Tx{
			Version:  2,
			LockTime: 500,
			Vin: []wire.TxIn{
				{PrevHash: [32]byte{1}, PrevIdx: 0, Sequence: 0xfffffffd},
				{PrevHash: [32]byte{2}, PrevIdx: 3, Sequence: 0xffffffff, Script: []byte{0x51}},
				{PrevHash: [32]byte{3}, PrevIdx: 1, Sequence: 0xffffffff},
			},
			Vout: []wire.TxOut{
				{Value: 1_00000000, PkScript: ScriptPubKey([32]byte{4})},
				{Value: 2_00000000, PkScript: scnP2PKH(5)},
			},
		}
		spent := []SpentOutput{
			{Value: 2_00000000, PkScript: ScriptPubKey(root)},
			{Value: 1_50000000, PkScript: scnP2PKH(6)},
			{Value: 50000000, PkScript: ScriptPubKey([32]byte{8})},
		}
		return tx, spent
	}
	tx, spent := base()
	cache, _ := NewSigHashCache(tx, spent)
	good, err := SignInput(tx, 0, cache, mainnetGenesisWire, signers)
	if err != nil {
		t.Fatal(err)
	}
	check := func(tx *wire.Tx, spent []SpentOutput, genesis [32]byte) error {
		tx.Vin[0].Witness = good
		c, err := NewSigHashCache(tx, spent)
		if err != nil {
			return err
		}
		_, err = VerifyInput(InputContext{Tx: tx, Index: 0, Cache: c, Genesis: genesis}, root)
		return err
	}
	if tx0, sp0 := base(); check(tx0, sp0, mainnetGenesisWire) != nil {
		err := check(tx0, sp0, mainnetGenesisWire)
		t.Fatalf("unmodified: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*wire.Tx, []SpentOutput)
	}{
		{"version", func(tx *wire.Tx, _ []SpentOutput) { tx.Version = 1 }},
		{"locktime", func(tx *wire.Tx, _ []SpentOutput) { tx.LockTime++ }},
		{"own sequence", func(tx *wire.Tx, _ []SpentOutput) { tx.Vin[0].Sequence-- }},
		{"other sequence", func(tx *wire.Tx, _ []SpentOutput) { tx.Vin[2].Sequence-- }},
		{"other outpoint hash", func(tx *wire.Tx, _ []SpentOutput) { tx.Vin[1].PrevHash[5] ^= 1 }},
		{"other outpoint index", func(tx *wire.Tx, _ []SpentOutput) { tx.Vin[1].PrevIdx++ }},
		{"own outpoint", func(tx *wire.Tx, _ []SpentOutput) { tx.Vin[0].PrevIdx++ }},
		{"input order", func(tx *wire.Tx, s []SpentOutput) {
			tx.Vin[1], tx.Vin[2] = tx.Vin[2], tx.Vin[1]
			s[1], s[2] = s[2], s[1]
		}},
		{"other amount", func(_ *wire.Tx, s []SpentOutput) { s[1].Value++ }},
		{"other P2MR amount", func(_ *wire.Tx, s []SpentOutput) { s[2].Value-- }},
		{"own amount", func(_ *wire.Tx, s []SpentOutput) { s[0].Value++ }},
		{"other spent scriptPubKey", func(_ *wire.Tx, s []SpentOutput) { s[1].PkScript = scnP2PKH(7) }},
		{"other spent script length", func(_ *wire.Tx, s []SpentOutput) { s[1].PkScript = append(append([]byte(nil), s[1].PkScript...), 0x87) }},
		{"output value", func(tx *wire.Tx, _ []SpentOutput) { tx.Vout[1].Value-- }},
		{"output script", func(tx *wire.Tx, _ []SpentOutput) { tx.Vout[0].PkScript = ScriptPubKey([32]byte{5}) }},
		{"output order", func(tx *wire.Tx, _ []SpentOutput) { tx.Vout[0], tx.Vout[1] = tx.Vout[1], tx.Vout[0] }},
		{"extra output", func(tx *wire.Tx, _ []SpentOutput) {
			tx.Vout = append(tx.Vout, wire.TxOut{Value: 0, PkScript: []byte{0x6a}})
		}},
		{"dropped output", func(tx *wire.Tx, _ []SpentOutput) { tx.Vout = tx.Vout[:1] }},
		{"extra input", func(tx *wire.Tx, s []SpentOutput) {
			tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: [32]byte{9}})
			_ = s
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx, spent := base()
			c.mut(tx, spent)
			if c.name == "extra input" {
				spent = append(spent, SpentOutput{Value: 1, PkScript: scnP2PKH(9)})
			}
			if err := check(tx, spent, mainnetGenesisWire); !errors.Is(err, ErrSignature) {
				t.Fatalf("got %v, want signature failure", err)
			}
		})
	}
	// Legacy scriptSigs and other witnesses are not committed: changing them
	// leaves the P2MR signature valid (no third-party malleation of input 0).
	t.Run("other scriptSig not committed", func(t *testing.T) {
		tx, spent := base()
		tx.Vin[1].Script = []byte{0x52}
		tx.Vin[2].Witness = [][]byte{{1, 2, 3}}
		if err := check(tx, spent, mainnetGenesisWire); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("network", func(t *testing.T) {
		var testnet [32]byte
		testnet[0] = 0xbb
		tx, spent := base()
		if err := check(tx, spent, testnet); !errors.Is(err, ErrSignature) {
			t.Fatalf("cross-network replay: %v", err)
		}
	})
	t.Run("index replay with same root", func(t *testing.T) {
		// Inputs 0 and 2 pay the same root; input 0's witness is replayed on
		// input 2. The digest binds the index, so it fails.
		tx, spent := base()
		spent[2].PkScript = ScriptPubKey(root)
		c, _ := NewSigHashCache(tx, spent)
		w0, err := SignInput(tx, 0, c, mainnetGenesisWire, signers)
		if err != nil {
			t.Fatal(err)
		}
		tx.Vin[0].Witness = w0
		tx.Vin[2].Witness = w0
		if _, err := VerifyInput(InputContext{Tx: tx, Index: 0, Cache: c, Genesis: mainnetGenesisWire}, root); err != nil {
			t.Fatalf("input 0: %v", err)
		}
		if _, err := VerifyInput(InputContext{Tx: tx, Index: 2, Cache: c, Genesis: mainnetGenesisWire}, root); !errors.Is(err, ErrSignature) {
			t.Fatalf("replay on input 2: %v", err)
		}
		w2, err := SignInput(tx, 2, c, mainnetGenesisWire, signers)
		if err != nil {
			t.Fatal(err)
		}
		tx.Vin[2].Witness = w2
		if _, err := VerifyInput(InputContext{Tx: tx, Index: 2, Cache: c, Genesis: mainnetGenesisWire}, root); err != nil {
			t.Fatalf("input 2 own signature: %v", err)
		}
	})
	t.Run("policy D clause separation", func(t *testing.T) {
		// Both D signatures sign the same D_spend but different per-clause
		// messages: swapping the Falcon signature from another tx fails.
		ds := k.signers(PolicyD)
		tx1, sp1, r := spendFixture(t, ds)
		signAndAttach(t, tx1, sp1, ds)
		tx2, sp2, _ := spendFixture(t, ds)
		tx2.Vout[0].Value--
		signAndAttach(t, tx2, sp2, ds)
		w := append([][]byte(nil), tx1.Vin[0].Witness...)
		w[2] = tx2.Vin[0].Witness[2]
		tx1.Vin[0].Witness = w
		if _, err := verify(tx1, sp1, r); !errors.Is(err, ErrSignature) {
			t.Fatalf("mixed D signatures: %v", err)
		}
	})
}

// Witness items at exactly MaxWitnessItem pass the framing check; one byte
// more fails before anything else, including for an annex and for the body
// of a reserved leaf version.
func TestScnWitnessItemSizeEdges(t *testing.T) {
	k := keys(t)
	s := []KeySigner{k.p521}
	tx, spent, root := spendFixture(t, s)
	cache, _ := NewSigHashCache(tx, spent)
	body, _, _ := LeafForSigners(s)
	leaf := LeafHash(LeafVersion, body)
	signWithAnnex := func(annex []byte) [][]byte {
		d, err := SpendDigest(tx, 0, cache, mainnetGenesisWire, annex, leaf, root)
		if err != nil {
			t.Fatal(err)
		}
		kc := KeyCommitment(SuiteP521, k.p521.PublicKey())
		sig, err := k.p521.Sign(SignDigest(SuiteP521, 0, kc, d))
		if err != nil {
			t.Fatal(err)
		}
		item := append(append([]byte{0}, k.p521.PublicKey()...), sig...)
		return [][]byte{{}, item, body, {0xd3}, annex}
	}
	for _, n := range []int{1, 2, 252, 253, MaxWitnessItem} {
		annex := make([]byte, n)
		annex[0] = 0x50
		tx.Vin[0].Witness = signWithAnnex(annex)
		sp, err := verify(tx, spent, root)
		if err != nil {
			t.Fatalf("annex %d bytes: %v", n, err)
		}
		if !bytes.Equal(sp.Annex, annex) || IsStandardSpend(tx.Vin[0].Witness, root) {
			t.Fatalf("annex %d bytes: parsed %d, standard=%v", n, len(sp.Annex), IsStandardSpend(tx.Vin[0].Witness, root))
		}
	}
	annex := make([]byte, MaxWitnessItem+1)
	annex[0] = 0x50
	tx.Vin[0].Witness = signWithAnnex(annex)
	if _, err := verify(tx, spent, root); !errors.Is(err, ErrWitnessItemSize) {
		t.Fatalf("annex %d bytes: %v", len(annex), err)
	}
	if _, err := InputCost(&tx.Vin[0], root, nil); !errors.Is(err, ErrWitnessItemSize) {
		t.Fatalf("InputCost oversize annex: %v", err)
	}
	// Reserved leaf bodies at and over the limit.
	for _, n := range []int{MaxWitnessItem, MaxWitnessItem + 1} {
		rb := bytes.Repeat([]byte{0xab}, n)
		rr := LeafHash(0xd4, rb)
		sp, err := ParseSpend([][]byte{rb, {0xd5}}, rr, nil)
		if n <= MaxWitnessItem && (err != nil || !sp.Reserved) {
			t.Fatalf("reserved body %d: %v", n, err)
		}
		if n > MaxWitnessItem && !errors.Is(err, ErrWitnessItemSize) {
			t.Fatalf("reserved body %d: %v", n, err)
		}
	}
	// Reserved leaf with extra argument items at the limit, plus an annex.
	rb := []byte("future")
	rr := LeafHash(0xfe, rb)
	big := make([]byte, MaxWitnessItem)
	ann := append([]byte{0x50}, make([]byte, MaxWitnessItem-1)...)
	if sp, err := ParseSpend([][]byte{big, big, rb, {0xff}, ann}, rr, nil); err != nil || !sp.Reserved || sp.Annex == nil || sp.Cost != 0 {
		t.Fatalf("reserved fe with args and annex: %v %+v", err, sp)
	}
	// A two-item stack ending in 0x50.. is not an annex: the last item is
	// the control and must be one odd byte.
	if _, err := ParseSpend([][]byte{rb, {0x50}}, rr, nil); !errors.Is(err, ErrControl) {
		t.Fatalf("two-item 0x50 control: %v", err)
	}
	// An empty last item is never an annex.
	if _, err := ParseSpend([][]byte{rb, {0xff}, {}}, rr, nil); !errors.Is(err, ErrControl) {
		t.Fatalf("empty trailing item: %v", err)
	}
}

// SHRINCS signature lengths follow the indicator; each mis-sized signature
// is rejected before verification and SignatureCost picks the mode.
func TestScnSHRINCSLengthAndPricing(t *testing.T) {
	k := keys(t)
	pk := k.shr.PublicKey()
	body, root, err := PolicyLeaf(PolicyB, pk)
	if err != nil {
		t.Fatal(err)
	}
	for _, ind := range []byte{0, 1, 128, 191, 192, 193, 200, 253, 254, 255} {
		n := SHRINCSSignatureSize(ind)
		if n != shrincs.SignatureSize(ind) {
			t.Fatalf("indicator %d: consensus %d, shrincs %d", ind, n, shrincs.SignatureSize(ind))
		}
		want := CostSHRINCSStateful
		if ind == 255 {
			want = CostSHRINCSStateless
		}
		for _, delta := range []int{-1, 0, 1} {
			sig := make([]byte, n+delta)
			sig[0] = ind
			item := append(append([]byte{0}, pk...), sig...)
			sp, err := ParseSpend([][]byte{{}, item, body, {0xd3}}, root, nil)
			if delta == 0 {
				if err != nil || sp.Cost != want {
					t.Fatalf("indicator %d exact: %v cost %v", ind, err, sp)
				}
			} else if !errors.Is(err, ErrSigner) {
				t.Fatalf("indicator %d delta %d: %v", ind, delta, err)
			}
		}
	}
	// Signer item with only the key (no signature byte) is malformed.
	item := append([]byte{0}, pk...)
	if _, err := ParseSpend([][]byte{{}, item, body, {0xd3}}, root, nil); !errors.Is(err, ErrSigner) {
		t.Fatalf("missing SHRINCS signature: %v", err)
	}
	if _, ok := SignatureCost(SuiteSHRINCS, nil); ok {
		t.Fatal("empty SHRINCS signature priced")
	}
	if _, ok := SignatureCost(0x07, []byte{1}); ok {
		t.Fatal("unknown suite priced")
	}
	if VerifySignature(0x07, pk, []byte{1}, [32]byte{}) {
		t.Fatal("unknown suite verified")
	}
}

// Budget constants: one input can never exceed the per-input limit with the
// four policies, and the per-transaction limit is reached by inputs, not by
// signers within one input.
func TestScnBudgetConstants(t *testing.T) {
	maxPolicy := int64(0)
	for _, s := range scnSignerSets() {
		if s.wantCost > maxPolicy {
			maxPolicy = s.wantCost
		}
	}
	if maxPolicy > MaxInputCost {
		t.Fatalf("a first-deployment policy costs %d > input limit %d", maxPolicy, MaxInputCost)
	}
	if MaxBlockCost%MaxTxCost != 0 {
		t.Fatalf("block limit %d is not a whole number of tx limits %d", MaxBlockCost, MaxTxCost)
	}
	// Exact-limit arithmetic on every edge.
	for _, lim := range []int64{MaxInputCost, MaxTxCost, MaxBlockCost} {
		total := lim - CostP521
		if !AddCost(&total, CostP521, lim) || total != lim {
			t.Fatalf("limit %d: equality must pass", lim)
		}
		if AddCost(&total, 1, lim) {
			t.Fatalf("limit %d: one over must fail", lim)
		}
		if total != lim {
			t.Fatalf("limit %d: failed add changed total to %d", lim, total)
		}
		total = lim + 1
		if AddCost(&total, 0, lim) {
			t.Fatalf("limit %d: total already above limit accepted", lim)
		}
	}
	var total int64
	if !AddCost(&total, 0, 0) || total != 0 {
		t.Fatal("zero cost at zero limit")
	}
	total = 1<<63 - 10
	if AddCost(&total, 100, 1<<63-1) {
		t.Fatal("overflowing add accepted")
	}
}

// Construction helpers reject inputs that cannot form a first-deployment
// leaf, and the P-521 scalar helpers round-trip.
func TestScnConstructionErrors(t *testing.T) {
	k := keys(t)
	if _, _, err := PolicyLeaf(Policy('E'), k.shr.PublicKey()); err == nil {
		t.Fatal("unknown policy")
	}
	if _, _, err := PolicyLeaf(PolicyD, k.shr.PublicKey()); err == nil {
		t.Fatal("wrong key count")
	}
	if _, _, err := PolicyLeaf(PolicyB, k.falcon.PublicKey()); err == nil {
		t.Fatal("wrong key length")
	}
	if _, err := BuildBody(nil, nil); err == nil {
		t.Fatal("empty body")
	}
	if _, err := BuildBody([]byte{1, 2}, [][]byte{{1}}); err == nil {
		t.Fatal("mismatched suites/keys")
	}
	if _, err := BuildBody(make([]byte, 256), make([][]byte, 256)); err == nil {
		t.Fatal("256 clauses")
	}
	if Policy('E').Suites() != nil || Policy('E').String() != "?" {
		t.Fatal("unknown policy suites/string")
	}
	for _, s := range []string{"a", "B", "c", "D"} {
		p, err := ParsePolicy(s)
		if err != nil || p.String() != string(s[0]&^0x20) {
			t.Fatalf("ParsePolicy(%q) = %v %v", s, p, err)
		}
	}
	for _, s := range []string{"", "E", "AB", "1"} {
		if _, err := ParsePolicy(s); err == nil {
			t.Fatalf("ParsePolicy(%q) accepted", s)
		}
	}
	if PublicKeySize(0x07) != 0 {
		t.Fatal("unknown suite key size")
	}
	if _, ok := ParseScriptPubKey(append([]byte{0x51, 0x20}, make([]byte, 32)...)); ok {
		t.Fatal("v1 program parsed as P2MR")
	}
	if _, ok := ParseScriptPubKey(append([]byte{0x52, 0x20}, make([]byte, 33)...)); ok {
		t.Fatal("35-byte script parsed as P2MR")
	}
	if _, ok := ParseScriptPubKey(append([]byte{0x52, 0x21}, make([]byte, 31)...)); ok {
		t.Fatal("bad push opcode parsed as P2MR")
	}
	// Invalid signer combinations.
	if _, err := PolicyOf([]KeySigner{k.falcon, k.shr}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("alternate order: %v", err)
	}
	if _, _, err := LeafForSigners([]KeySigner{k.p521, k.shr}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("P-521 + SHRINCS: %v", err)
	}
	tx, spent, _ := spendFixture(t, []KeySigner{k.p521})
	cache, _ := NewSigHashCache(tx, spent)
	if _, err := SignInput(tx, 0, cache, mainnetGenesisWire, []KeySigner{k.shr, k.shr}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("SignInput repeated suite: %v", err)
	}
	if _, err := SignInput(tx, 1, cache, mainnetGenesisWire, []KeySigner{k.p521}); err == nil {
		t.Fatal("SignInput out-of-range index")
	}
	if _, err := NewSigHashCache(tx, nil); err == nil {
		t.Fatal("cache with missing spent outputs")
	}
	if _, err := NewSigHashCache(nil, nil); err == nil {
		t.Fatal("cache with nil tx")
	}
	if _, err := SpendDigest(tx, -1, cache, mainnetGenesisWire, nil, [32]byte{}, [32]byte{}); err == nil {
		t.Fatal("negative index digest")
	}
	if _, err := SpendDigest(tx, 0, nil, mainnetGenesisWire, nil, [32]byte{}, [32]byte{}); err == nil {
		t.Fatal("nil cache digest")
	}
	// P-521 scalar round trip and range checks.
	d := P521Scalar(k.p521.Key)
	if len(d) != 66 {
		t.Fatalf("scalar length %d", len(d))
	}
	priv, err := P521PrivateKeyFromScalar(d)
	if err != nil || priv.D.Cmp(k.p521.Key.D) != 0 || priv.X.Cmp(k.p521.Key.X) != 0 {
		t.Fatalf("scalar round trip: %v", err)
	}
	if !bytes.Equal((&P521Signer{Key: priv}).PublicKey(), k.p521.PublicKey()) {
		t.Fatal("rebuilt key has a different public key")
	}
	if _, err := P521PrivateKeyFromScalar(make([]byte, 66)); err == nil {
		t.Fatal("zero scalar")
	}
	if _, err := P521PrivateKeyFromScalar(bytes.Repeat([]byte{0xff}, 66)); err == nil {
		t.Fatal("scalar >= N")
	}
	// A signer with a failing randomness source returns the error.
	bad := &SHRINCSSigner{Key: k.shr.Key, Rand: bytes.NewReader([]byte{1, 2})}
	if _, err := bad.Sign([32]byte{}); err == nil {
		t.Fatal("short hedging randomness accepted")
	}
}

// Large compact sizes in V(x) keep KeyCommitment/LeafHash canonical: a
// 253-byte body uses the fd prefix and a different root than a 252-byte one
// padded the same way.
func TestScnCompactSizeEncoding(t *testing.T) {
	cases := map[int][]byte{
		252:     {252},
		253:     {253, 253, 0},
		0xffff:  {253, 0xff, 0xff},
		0x10000: {254, 0, 0, 1, 0},
	}
	for n, want := range cases {
		got := appendCompactSize(nil, uint64(n))
		if !bytes.Equal(got, want) {
			t.Fatalf("CompactSize(%d) = %x want %x", n, got, want)
		}
	}
	if got := appendCompactSize(nil, 1<<32); !bytes.Equal(got, []byte{255, 0, 0, 0, 0, 1, 0, 0, 0}) {
		t.Fatalf("CompactSize(2^32) = %x", got)
	}
	a := LeafHash(0xd4, make([]byte, 252))
	b := LeafHash(0xd4, make([]byte, 253))
	if a == b {
		t.Fatal("distinct bodies share a leaf hash")
	}
}

// ParseSpend: a d2 body whose clause has bad flag bytes, an empty body and
// a body whose length does not match its clause count are malformed.
func TestScnMalformedBodies(t *testing.T) {
	k := keys(t)
	good, _ := BuildBody([]byte{SuiteSHRINCS}, [][]byte{k.shr.PublicKey()})
	cases := map[string][]byte{
		"empty":         {},
		"one byte":      {0},
		"zero clauses":  {0, 0},
		"short":         good[:len(good)-1],
		"long":          append(append([]byte(nil), good...), 0),
		"bad flag one":  append(append([]byte(nil), good[:3]...), append([]byte{0x02}, good[4:]...)...),
		"bad flag two":  append(append([]byte(nil), good[:4]...), append([]byte{0x00}, good[5:]...)...),
		"count too big": append([]byte{0, 2}, good[2:]...),
	}
	for name, body := range cases {
		root := LeafHash(LeafVersion, body)
		if _, err := ParseSpend([][]byte{{}, {0}, body, {0xd3}}, root, nil); !errors.Is(err, ErrBody) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Too many signer items for the clause list.
	root := LeafHash(LeafVersion, good)
	if _, err := ParseSpend([][]byte{{}, {0}, {0}, good, {0xd3}}, root, nil); !errors.Is(err, ErrWitnessStack) {
		t.Fatalf("extra signer: %v", err)
	}
	// Wrong key behind a correct commitment slot.
	other, _, _ := shrincs.GenerateKey(bytes.Repeat([]byte{9}, 48))
	sig := make([]byte, SHRINCSSignatureSize(254))
	sig[0] = 254
	item := append(append([]byte{0}, other[:]...), sig...)
	if _, err := ParseSpend([][]byte{{}, item, good, {0xd3}}, root, nil); !errors.Is(err, ErrCommitment) {
		t.Fatalf("wrong key: %v", err)
	}
}
