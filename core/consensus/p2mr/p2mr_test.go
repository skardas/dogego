// SPDX-License-Identifier: MIT

package p2mr

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/p521"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func h32(t testing.TB, s string) (out [32]byte) {
	copy(out[:], mustHex(t, s))
	return
}

var mainnetGenesisWire = func() (g [32]byte) {
	b, _ := hex.DecodeString("1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691")
	for i := range b {
		g[i] = b[31-i]
	}
	return
}()

// DIP-P2MR "Single-leaf commitment" serialization-only fixture.
func TestPolicyBVector(t *testing.T) {
	pk := make([]byte, 48)
	for i := range pk {
		pk[i] = byte(i)
	}
	k := KeyCommitment(SuiteSHRINCS, pk)
	if got := hex.EncodeToString(k[:]); got != "37da5d10f981e8534e79960bd34ff16c60eac9d09c19ba7d52f06947b694acdb" {
		t.Fatalf("K = %s", got)
	}
	body, root, err := PolicyLeaf(PolicyB, pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != 37 || !bytes.Equal(body[:5], []byte{0, 1, 4, 1, 1}) {
		t.Fatalf("body = %x", body)
	}
	if got := hex.EncodeToString(root[:]); got != "4dd23efbec5bcbb8bc9edcb7b2d92a0459ccc55ad998284470980dc7216eeeca" {
		t.Fatalf("R = %s", got)
	}
	spk := ScriptPubKey(root)
	if spk[0] != 0x52 || spk[1] != 0x20 || len(spk) != 34 {
		t.Fatalf("spk = %x", spk)
	}
	if r, ok := ParseScriptPubKey(spk); !ok || r != root {
		t.Fatal("ParseScriptPubKey")
	}
}

// Digest layout cross-checked against compute_spend_digest() of the
// prototype's qa/rpc-tests/segwit-p2mr.py (a932417e9).
func TestSpendDigestMatchesPrototype(t *testing.T) {
	root := h32(t, "4dd23efbec5bcbb8bc9edcb7b2d92a0459ccc55ad998284470980dc7216eeeca")
	var p0, p1 [32]byte
	for i := 0; i < 32; i++ {
		p0[i] = byte(i)
		p1[i] = byte(32 + i)
	}
	tx := &wire.Tx{
		Version: 2, LockTime: 123,
		Vin: []wire.TxIn{
			{PrevHash: p0, PrevIdx: 1, Sequence: 0xfffffffd},
			{PrevHash: p1, PrevIdx: 7, Sequence: 0xffffffff},
		},
		Vout: []wire.TxOut{
			{Value: 900000000, PkScript: ScriptPubKey([32]byte{})},
			{Value: 5, PkScript: mustHex(t, "6a0401020304")},
		},
	}
	spent := []SpentOutput{
		{Value: 1000000000, PkScript: ScriptPubKey(root)},
		{Value: 250000, PkScript: mustHex(t, "76a914"+"1111111111111111111111111111111111111111"+"88ac")},
	}
	cache, err := NewSigHashCache(tx, spent)
	if err != nil {
		t.Fatal(err)
	}
	leaf := [32]byte{}
	for i := range leaf {
		leaf[i] = 0xab
	}
	want := []string{
		"b068503c7ba377f582780ae07c64b7e00ea692bd3196ce40f6e5761123bc2b14",
		"2410f8b2e3e94223e702c544262b6ddb8b04fef17785fee465a6cb837ffdf2f1",
	}
	for n, w := range want {
		d, err := SpendDigest(tx, n, cache, mainnetGenesisWire, nil, leaf, root)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			k := h32(t, "37da5d10f981e8534e79960bd34ff16c60eac9d09c19ba7d52f06947b694acdb")
			if m := SignDigest(SuiteSHRINCS, 0, k, d); m != h32(t, "f43653055ade7f45da81c18ec0ad84792aeeef2886e08aa3a13e058b2df7b3ff") {
				t.Fatalf("signer digest %x", m)
			}
		}
		if hex.EncodeToString(d[:]) != w {
			t.Fatalf("input %d digest %x, want %s", n, d, w)
		}
	}
}

type testKeys struct {
	p521   *P521Signer
	shr    *SHRINCSSigner
	falcon *FalconSigner
}

var cachedKeys *testKeys

func keys(t testing.TB) *testKeys {
	t.Helper()
	if cachedKeys != nil {
		return cachedKeys
	}
	pk, err := p521.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 48)
	for i := range seed {
		seed[i] = byte(i * 7)
	}
	_, ssk, err := shrincs.GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	fpk, fsk, err := falconpadded.GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	cachedKeys = &testKeys{
		p521:   &P521Signer{Key: pk},
		shr:    &SHRINCSSigner{Key: ssk},
		falcon: &FalconSigner{Public: fpk, Private: fsk},
	}
	return cachedKeys
}

func (k *testKeys) signers(p Policy) []KeySigner {
	switch p {
	case PolicyA:
		return []KeySigner{k.p521}
	case PolicyB:
		return []KeySigner{k.shr}
	case PolicyC:
		return []KeySigner{k.falcon}
	case PolicyD:
		return []KeySigner{k.shr, k.falcon}
	}
	return nil
}

// spendFixture builds a one-input spend of a P2MR output for signers.
func spendFixture(t testing.TB, signers []KeySigner) (*wire.Tx, []SpentOutput, [32]byte) {
	t.Helper()
	_, root, err := LeafForSigners(signers)
	if err != nil {
		t.Fatal(err)
	}
	tx := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: [32]byte{1, 2, 3}, PrevIdx: 0, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 10_00000000, PkScript: ScriptPubKey([32]byte{9})}},
	}
	spent := []SpentOutput{{Value: 11_00000000, PkScript: ScriptPubKey(root)}}
	return tx, spent, root
}

func signAndAttach(t testing.TB, tx *wire.Tx, spent []SpentOutput, signers []KeySigner) {
	t.Helper()
	cache, err := NewSigHashCache(tx, spent)
	if err != nil {
		t.Fatal(err)
	}
	w, err := SignInput(tx, 0, cache, mainnetGenesisWire, signers)
	if err != nil {
		t.Fatal(err)
	}
	tx.Vin[0].Witness = w
}

func verify(tx *wire.Tx, spent []SpentOutput, root [32]byte) (*Spend, error) {
	cache, err := NewSigHashCache(tx, spent)
	if err != nil {
		return nil, err
	}
	return VerifyInput(InputContext{Tx: tx, Index: 0, Cache: cache, Genesis: mainnetGenesisWire}, root)
}

func TestAllPoliciesRoundTrip(t *testing.T) {
	k := keys(t)
	wantCost := map[Policy]int64{PolicyA: 2650, PolicyB: 750, PolicyC: 350, PolicyD: 1100}
	for _, p := range []Policy{PolicyA, PolicyB, PolicyC, PolicyD} {
		t.Run(p.String(), func(t *testing.T) {
			s := k.signers(p)
			tx, spent, root := spendFixture(t, s)
			signAndAttach(t, tx, spent, s)
			sp, err := verify(tx, spent, root)
			if err != nil {
				t.Fatal(err)
			}
			if sp.Policy != p || sp.Cost != wantCost[p] {
				t.Fatalf("policy %v cost %d", sp.Policy, sp.Cost)
			}
			if !IsStandardSpend(tx.Vin[0].Witness, root) {
				t.Fatal("expected standard")
			}
			// Changed payment must fail.
			tx.Vout[0].Value--
			if _, err := verify(tx, spent, root); !errors.Is(err, ErrSignature) {
				t.Fatalf("changed payment: %v", err)
			}
			tx.Vout[0].Value++
			// Changed spent amount must fail (amounts are committed).
			spent[0].Value++
			if _, err := verify(tx, spent, root); !errors.Is(err, ErrSignature) {
				t.Fatalf("changed amount: %v", err)
			}
			spent[0].Value--
			// Wrong network genesis must fail.
			cache, _ := NewSigHashCache(tx, spent)
			if _, err := VerifyInput(InputContext{Tx: tx, Index: 0, Cache: cache, Genesis: [32]byte{1}}, root); !errors.Is(err, ErrSignature) {
				t.Fatalf("wrong genesis: %v", err)
			}
		})
	}
}

func TestStatefulSHRINCSCost(t *testing.T) {
	k := keys(t)
	var next uint64
	st := shrincs.NewStatefulSigner(k.shr.Key, 0, func(n uint64) error { next = n; return nil })
	s := []KeySigner{&SHRINCSSigner{Key: k.shr.Key, State: st}, k.falcon}
	tx, spent, root := spendFixture(t, s)
	signAndAttach(t, tx, spent, s)
	sp, err := verify(tx, spent, root)
	if err != nil {
		t.Fatal(err)
	}
	if sp.Cost != CostSHRINCSStateful+CostFalcon || next != 1 {
		t.Fatalf("cost %d next %d", sp.Cost, next)
	}
}

func TestNegativeSpends(t *testing.T) {
	k := keys(t)
	s := k.signers(PolicyD)
	tx, spent, root := spendFixture(t, s)
	signAndAttach(t, tx, spent, s)
	good := tx.Vin[0].Witness
	clone := func() [][]byte {
		w := make([][]byte, len(good))
		for i := range good {
			w[i] = append([]byte(nil), good[i]...)
		}
		return w
	}
	cases := []struct {
		name string
		mut  func([][]byte) [][]byte
		want error
	}{
		{"missing signature", func(w [][]byte) [][]byte { return append(w[:1], w[2:]...) }, ErrWitnessStack},
		{"swapped signer order", func(w [][]byte) [][]byte { w[1], w[2] = w[2], w[1]; return w }, ErrSigner},
		{"repeated signer", func(w [][]byte) [][]byte { w[2] = w[1]; return w }, ErrSigner},
		{"bad sig", func(w [][]byte) [][]byte { w[2][len(w[2])-5] ^= 1; return w }, ErrSignature},
		{"nonempty hash type", func(w [][]byte) [][]byte { w[0] = []byte{1}; return w }, ErrHashType},
		{"sibling hash", func(w [][]byte) [][]byte { w[len(w)-1] = append(w[len(w)-1], make([]byte, 32)...); return w }, ErrControl},
		{"even control", func(w [][]byte) [][]byte { w[len(w)-1] = []byte{0xd2}; return w }, ErrControl},
		{"changed version same root", func(w [][]byte) [][]byte { w[len(w)-1] = []byte{0xd5}; return w }, ErrRoot},
		{"key index not zero", func(w [][]byte) [][]byte { w[1][0] = 1; return w }, ErrSigner},
		{"trailing byte", func(w [][]byte) [][]byte { w[2] = append(w[2], 0); return w }, ErrSigner},
		{"oversized item", func(w [][]byte) [][]byte { w[0] = make([]byte, MaxWitnessItem+1); return w }, ErrWitnessItemSize},
		{"empty stack", func(w [][]byte) [][]byte { return nil }, ErrWitnessStack},
		{"only control", func(w [][]byte) [][]byte { return w[len(w)-1:] }, ErrWitnessStack},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx.Vin[0].Witness = c.mut(clone())
			if _, err := verify(tx, spent, root); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	tx.Vin[0].Witness = good
	tx.Vin[0].Script = []byte{0x51}
	if _, err := verify(tx, spent, root); !errors.Is(err, ErrScriptSig) {
		t.Fatalf("scriptSig: %v", err)
	}
	tx.Vin[0].Script = nil
	// Wrong key for the root.
	other := []KeySigner{k.shr, &FalconSigner{Public: k.falcon.Public, Private: k.falcon.Private}}
	_, otherRoot, _ := LeafForSigners([]KeySigner{k.shr})
	if _, err := verify(tx, []SpentOutput{{Value: spent[0].Value, PkScript: ScriptPubKey(otherRoot)}}, otherRoot); !errors.Is(err, ErrRoot) {
		t.Fatalf("wrong root: %v", err)
	}
	_ = other
}

func TestAnnexIsNonstandardButValid(t *testing.T) {
	k := keys(t)
	s := k.signers(PolicyC)
	tx, spent, root := spendFixture(t, s)
	cache, _ := NewSigHashCache(tx, spent)
	body, _, _ := LeafForSigners(s)
	leaf := LeafHash(LeafVersion, body)
	annex := []byte{0x50, 0xaa}
	d, _ := SpendDigest(tx, 0, cache, mainnetGenesisWire, annex, leaf, root)
	kc := KeyCommitment(SuiteFalcon, k.falcon.Public)
	sig, err := k.falcon.Sign(SignDigest(SuiteFalcon, 0, kc, d))
	if err != nil {
		t.Fatal(err)
	}
	item := append(append([]byte{0}, k.falcon.Public...), sig...)
	tx.Vin[0].Witness = [][]byte{{}, item, body, {0xd3}, annex}
	if _, err := verify(tx, spent, root); err != nil {
		t.Fatalf("annex spend: %v", err)
	}
	if IsStandardSpend(tx.Vin[0].Witness, root) {
		t.Fatal("annex must be nonstandard")
	}
	// The annex is committed: changing it invalidates the signature.
	tx.Vin[0].Witness[4] = []byte{0x50, 0xab}
	if _, err := verify(tx, spent, root); !errors.Is(err, ErrSignature) {
		t.Fatalf("changed annex: %v", err)
	}
}

func TestReservedLeafVersions(t *testing.T) {
	body := []byte("any future leaf body")
	for v := 0; v < 256; v += 2 {
		root := LeafHash(byte(v), body)
		w := [][]byte{body, {byte(v) | 1}}
		sp, err := ParseSpend(w, root, nil)
		switch {
		case byte(v) == LeafVersion:
			if !errors.Is(err, ErrBody) {
				t.Fatalf("d2 with junk body: %v", err)
			}
		case IsReservedLeafVersion(byte(v)):
			if err != nil || !sp.Reserved || sp.Cost != 0 {
				t.Fatalf("reserved %02x: %v %+v", v, err, sp)
			}
			if IsStandardSpend(w, root) {
				t.Fatalf("reserved %02x must be nonstandard", v)
			}
		default:
			if !errors.Is(err, ErrLeafVersion) {
				t.Fatalf("version %02x: %v", v, err)
			}
		}
	}
	for _, v := range []byte{0xc0, 0xc2} {
		if !IsReservedLeafVersion(v) {
			t.Fatalf("%02x must be reserved", v)
		}
	}
	for _, v := range []byte{0x00, 0xbe, 0xc4, 0xd0, 0xd2} {
		if IsReservedLeafVersion(v) {
			t.Fatalf("%02x must not be reserved", v)
		}
	}
	// A reserved version activated by a later fork is rejected by this build,
	// which knows no rules for it (upgraded nodes would enforce them).
	root := LeafHash(0xd4, body)
	if _, err := ParseSpend([][]byte{body, {0xd5}}, root, func(v byte) bool { return v == 0xd4 }); !errors.Is(err, ErrLeafVersion) {
		t.Fatalf("active reserved: %v", err)
	}
}

func TestDisallowedClauseLists(t *testing.T) {
	k := keys(t)
	pkS := k.shr.PublicKey()
	pkF := k.falcon.PublicKey()
	pkP := k.p521.PublicKey()
	bad := []struct {
		suites []byte
		pks    [][]byte
	}{
		{[]byte{SuiteFalcon, SuiteSHRINCS}, [][]byte{pkF, pkS}},                 // alternate order
		{[]byte{SuiteSHRINCS, SuiteSHRINCS}, [][]byte{pkS, pkS}},                // repeated
		{[]byte{SuiteP521, SuiteSHRINCS}, [][]byte{pkP, pkS}},                   // not a policy
		{[]byte{SuiteSHRINCS, SuiteFalcon, SuiteP521}, [][]byte{pkS, pkF, pkP}}, // extra clause
	}
	for i, b := range bad {
		body, err := BuildBody(b.suites, b.pks)
		if err != nil {
			t.Fatal(err)
		}
		root := LeafHash(LeafVersion, body)
		w := [][]byte{{}}
		for range b.suites {
			w = append(w, []byte{0})
		}
		w = append(w, body, []byte{0xd3})
		if _, err := ParseSpend(w, root, nil); !errors.Is(err, ErrPolicy) {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	// Unknown suite and nonzero flags.
	body := []byte{0x00, 0x01, 0x07, 0x01, 0x01}
	body = append(body, make([]byte, 32)...)
	if _, err := ParseSpend([][]byte{{}, {0}, body, {0xd3}}, LeafHash(0xd2, body), nil); !errors.Is(err, ErrPolicy) {
		t.Fatalf("unknown suite: %v", err)
	}
	b2, _ := BuildBody([]byte{SuiteSHRINCS}, [][]byte{pkS})
	b2[0] = 0x01
	if _, err := ParseSpend([][]byte{{}, {0}, b2, {0xd3}}, LeafHash(0xd2, b2), nil); !errors.Is(err, ErrBody) {
		t.Fatalf("flags: %v", err)
	}
}

func TestBudgetArithmetic(t *testing.T) {
	var total int64
	if !AddCost(&total, 39_999, MaxTxCost) || !AddCost(&total, 1, MaxTxCost) {
		t.Fatal("equality must pass")
	}
	if AddCost(&total, 1, MaxTxCost) {
		t.Fatal("one over must fail")
	}
	total = 1 << 62
	if AddCost(&total, 1<<62, 1<<63-1) && total < 0 {
		t.Fatal("overflow")
	}
	if AddCost(&total, -1, MaxTxCost) {
		t.Fatal("negative cost")
	}
	if SHRINCSSignatureSize(255) != 5777 || SHRINCSSignatureSize(254) != 548 || SHRINCSSignatureSize(253) != 564 {
		t.Fatal("SHRINCS sizes")
	}
	// BIP-363: from depth 32 the leaf index field is 4 bytes, so the largest
	// stateful signature (depth 255) is 4,615 bytes. It matches the signer.
	if SHRINCSSignatureSize(0) != 4615 || SHRINCSSignatureSize(223) != 17+4+514+16*32 || SHRINCSSignatureSize(222) != 17+4+514+16*33 {
		t.Fatal("BIP-363 stateful sizes")
	}
	for ind := 0; ind < 256; ind++ {
		if SHRINCSSignatureSize(byte(ind)) != shrincs.SignatureSize(byte(ind)) {
			t.Fatalf("indicator %d: size differs from the signer", ind)
		}
	}
}

func FuzzParseSpend(f *testing.F) {
	f.Add([]byte{0xd3}, []byte{0, 1, 4, 1, 1})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		root := LeafHash(LeafVersion, b)
		_, _ = ParseSpend([][]byte{{}, a, b, {0xd3}}, root, nil)
		_, _ = ParseSpend([][]byte{a, b}, root, nil)
	})
}
