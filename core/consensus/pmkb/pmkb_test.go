// SPDX-License-Identifier: MIT

package pmkb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"dogego/pqcrypto/musig2"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func h32(t testing.TB, s string) (o [32]byte) {
	copy(o[:], unhex(t, s))
	return
}

// mainnetGenesisWire is the Dogecoin mainnet genesis hash in wire order.
func mainnetGenesisWire(t testing.TB) [32]byte {
	b := unhex(t, "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691")
	var g [32]byte
	for i := range b {
		g[i] = b[31-i]
	}
	return g
}

// TestCrossDIPVector checks the DIP-PMKB "Cross-DIP test vector".
func TestCrossDIPVector(t *testing.T) {
	var pq [PQKeySize]byte
	for i := range pq {
		pq[i] = byte(i)
	}
	root, err := MigrationRoot(pq)
	if err != nil {
		t.Fatal(err)
	}
	if root != h32(t, "4dd23efbec5bcbb8bc9edcb7b2d92a0459ccc55ad998284470980dc7216eeeca") {
		t.Fatalf("R %x", root)
	}
	key := unhex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	_, list := KeyList([][]byte{key})
	if hex.EncodeToString(list) != "01210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" {
		t.Fatalf("list(K) %x", list)
	}
	a := unhex(t, "9420811b10571bd4d42e5935ab6c275bf438572764ff9a3bf6ecb2fb251bd10d00000000")
	m := AuthorizationMessage(mainnetGenesisWire(t), root, a, 100, [][]byte{key})
	if m != h32(t, "800dda901295ce8e7c558188e11953488f4b33db42349645e0ede891ae6e21b3") {
		t.Fatalf("M %x", m)
	}
	signers, _ := SignerKeys([][]byte{key})
	agg, _, err := musig2.KeyAgg(signers)
	if err != nil || agg != h32(t, "f9d42fa32f8a46f1b0f07f3e5b3bbe83f9eec0aff5aa8c60b93486b1ac313572") {
		t.Fatalf("xonly %x %v", agg, err)
	}
	var s [64]byte
	copy(s[:], unhex(t, "cca54c9d09c4f4e90451a18722dc30a60f8df010442d148e8ce152ac55d263ffd5c73e8e99c61942a5db1fb824d5de569eef8ac91c789158640ca8eb38db28af"))
	if err := VerifyJoint([][]byte{key}, m, s); err != nil {
		t.Fatal(err)
	}
	c := Record(m, s)
	if c != h32(t, "fa04aecbbcf5e92dc1548f6d50b25e39e4d23e3c0fe038af1d770ef399cc7980") {
		t.Fatalf("C %x", c)
	}
	if hex.EncodeToString(RecordScript(c)) != "6a24504d4b42fa04aecbbcf5e92dc1548f6d50b25e39e4d23e3c0fe038af1d770ef399cc7980" {
		t.Fatal("record script")
	}
	if got, ok := ParseRecordScript(RecordScript(c)); !ok || got != c {
		t.Fatal("parse record")
	}
	legacy := RecordScript(c)
	copy(legacy[2:6], []byte{0x44, 0x4d, 0x42, 0x55})
	if _, ok := ParseRecordScript(legacy); ok {
		t.Fatal("accepted previous record prefix")
	}
}

// TestDIPCostTable reproduces the "How many inputs fit?" table.
func TestDIPCostTable(t *testing.T) {
	out := []wire.TxOut{{Value: 1, PkScript: append([]byte{0x52, 0x20}, make([]byte, 32)...)}}
	stateful := []byte{254}
	stateless := []byte{shrincs.StatelessIndicator}
	for _, c := range []struct {
		n             int
		full, noState int64
	}{{512, 34042, 34592}, {560, 39450, 40000}, {561, 39520, 40070}, {567, 39940, 40490}, {568, 40010, 40560}, {663, 51964, 52514}} {
		tx := &wire.Tx{Vin: make([]wire.TxIn, c.n), Vout: out}
		q, rest, err := SweepCost(tx, stateful)
		if err != nil || q+rest != c.full {
			t.Fatalf("n=%d stateful %d", c.n, q+rest)
		}
		q, rest, _ = SweepCost(tx, stateless)
		if q+rest != c.noState {
			t.Fatalf("n=%d stateless %d", c.n, q+rest)
		}
	}
}

type fixture struct {
	genesis [32]byte
	secrets [][32]byte
	keys    [][]byte
	pq      *shrincs.PrivateKey
	pqPub   [PQKeySize]byte
	carrier *wire.Tx
	others  []*wire.Tx
	roots   map[int64][32]byte
	tx      *wire.Tx
	spent   []SpentOutput
	birth   int64
}

func secret(i int) [32]byte { return sha256.Sum256([]byte{byte(i), 'k'}) }

func p2pkh(pub []byte) []byte {
	return append(append([]byte{0x76, 0xa9, 0x14}, make([]byte, 20)...), 0x88, 0xac)
}

func newFixture(t *testing.T, nKeys int, recordHeight int64, stateful bool) *fixture {
	t.Helper()
	f := &fixture{genesis: [32]byte{9}, roots: map[int64][32]byte{}, birth: 5}
	for i := 0; i < nKeys; i++ {
		sk := secret(i)
		pk, _ := musig2.IndividualPubKey(sk)
		f.secrets = append(f.secrets, sk)
		f.keys = append(f.keys, pk[:])
	}
	seed := bytes.Repeat([]byte{3}, 48)
	pub, sk, err := shrincs.GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	f.pq, f.pqPub = sk, pub
	root, _ := MigrationRoot(pub)
	f.tx = &wire.Tx{Version: 2, LockTime: 0, Vout: []wire.TxOut{{Value: 90, PkScript: append([]byte{0x52, 0x20}, make([]byte, 32)...)}}}
	for i := range f.keys {
		f.tx.Vin = append(f.tx.Vin, wire.TxIn{PrevHash: [32]byte{byte(i + 1)}, Sequence: 0xffffffff})
		f.spent = append(f.spent, SpentOutput{Value: 50, PkScript: p2pkh(f.keys[i])})
	}
	m := AuthorizationMessage(f.genesis, root, Outpoint(f.tx.Vin[0].PrevHash, 0), uint32(f.birth), f.keys)
	s, err := JointSign(f.secrets, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := Record(m, s)
	// Carrier at position 2 of a 3-tx block.
	cb := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevIdx: 0xffffffff, Script: []byte{1, 2}, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	other := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0xee}, Script: []byte{0x51}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	f.carrier = &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0xdd}, Script: []byte{0x51}}}, Vout: []wire.TxOut{{Value: 5, PkScript: []byte{0x51}}, {PkScript: RecordScript(c)}}}
	blk := []*wire.Tx{cb, other, f.carrier}
	ids := make([][32]byte, len(blk))
	for i, tx := range blk {
		ids[i] = tx.TxHash()
	}
	f.roots[recordHeight] = wire.BlockMerkleRoot(blk)
	proof := Proof{Height: uint32(recordHeight), Position: 2, Vout: 1, Carrier: f.carrier.SerializeForHash(), Branch: BranchFor(ids, 2)}
	prefix := BuildPrefix(f.pqPub, proof, s)
	d := PaymentDigest(f.genesis, f.tx, f.spent, prefix)
	var sig []byte
	if stateful {
		sig, _, err = shrincs.NewStatefulSigner(sk, 0, nil).Sign(d)
	} else {
		sig, err = sk.SignStateless(d, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.tx.Vin[0].Witness = [][]byte{append(prefix, sig...)}
	return f
}

func (f *fixture) ctx(height int64) Context {
	return Context{Genesis: f.genesis, Height: height, ActivationHeight: 100, Delay: DelayRegtest,
		MerkleRootAt: func(h int64) ([32]byte, bool) { r, ok := f.roots[h]; return r, ok }}
}

func TestVerifySweep(t *testing.T) {
	f := newFixture(t, 3, 95, true)
	// Record at 95: qualifies at max(100, 105) = 105.
	if _, err := VerifySweep(f.ctx(104), f.tx, f.spent, f.keys, f.birth); !errors.Is(err, ErrImmature) {
		t.Fatalf("immature: %v", err)
	}
	if _, err := VerifySweep(f.ctx(105), f.tx, f.spent, f.keys, f.birth); err != nil {
		t.Fatalf("valid sweep: %v", err)
	}
	// Wrong birth height.
	if _, err := VerifySweep(f.ctx(105), f.tx, f.spent, f.keys, f.birth+1); !errors.Is(err, ErrRecord) {
		t.Fatalf("birth: %v", err)
	}
	if _, err := VerifySweep(f.ctx(105), f.tx, f.spent, f.keys, 95); !errors.Is(err, ErrBirth) {
		t.Fatalf("birth >= h: %v", err)
	}
	// Missing signer (key list without one key).
	if _, err := VerifySweep(f.ctx(105), f.tx, f.spent, f.keys[:2], f.birth); !errors.Is(err, ErrRecord) {
		t.Fatalf("missing key: %v", err)
	}
	// Changed network.
	c := f.ctx(105)
	c.Genesis = [32]byte{8}
	if _, err := VerifySweep(c, f.tx, f.spent, f.keys, f.birth); err == nil {
		t.Fatal("other network accepted")
	}
	// Wrong anchor.
	c = f.ctx(105)
	c.MerkleRootAt = func(int64) ([32]byte, bool) { return [32]byte{1}, true }
	if _, err := VerifySweep(c, f.tx, f.spent, f.keys, f.birth); !errors.Is(err, ErrAnchor) {
		t.Fatalf("anchor: %v", err)
	}
	// Changed payment.
	f.tx.Vout[0].Value++
	if _, err := VerifySweep(f.ctx(105), f.tx, f.spent, f.keys, f.birth); !errors.Is(err, ErrPaymentSig) {
		t.Fatalf("payment: %v", err)
	}
	f.tx.Vout[0].Value--
	// Swapped first coin.
	f.tx.Vin[0].PrevHash, f.tx.Vin[1].PrevHash = f.tx.Vin[1].PrevHash, f.tx.Vin[0].PrevHash
	if _, err := VerifySweep(f.ctx(105), f.tx, f.spent, f.keys, f.birth); !errors.Is(err, ErrRecord) {
		t.Fatalf("swapped first coin: %v", err)
	}
}

func TestVerifySweepStatelessAndRepeatedKeys(t *testing.T) {
	f := newFixture(t, 1, 90, false)
	if _, err := VerifySweep(f.ctx(100), f.tx, f.spent, f.keys, f.birth); err != nil {
		t.Fatalf("stateless singleton: %v", err)
	}
	// Uncompressed + compressed encodings of the same point give one signer.
	pk, _ := musig2.IndividualPubKey(secret(0))
	sk := secret(0)
	priv := musig2Priv(sk)
	unc := priv.PubKey().SerializeUncompressed()
	signers, err := SignerKeys([][]byte{pk[:], unc})
	if err != nil || len(signers) != 1 {
		t.Fatalf("signers %d %v", len(signers), err)
	}
	sorted, _ := KeyList([][]byte{pk[:], unc, pk[:]})
	if len(sorted) != 2 {
		t.Fatalf("K keeps both encodings once: %d", len(sorted))
	}
	if _, err := SignerKeys([][]byte{{0x02, 1, 2}}); err == nil {
		t.Fatal("invalid key accepted")
	}
}

func TestParseWitnessFraming(t *testing.T) {
	f := newFixture(t, 1, 90, true)
	item := f.tx.Vin[0].Witness[0]
	if _, err := ParseWitness(item); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWitness(append(append([]byte(nil), item...), 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
	if _, err := ParseWitness(item[:len(item)-1]); err == nil {
		t.Fatal("short signature accepted")
	}
	bad := append([]byte(nil), item...)
	copy(bad, "PMK1")
	if _, err := ParseWitness(bad); err == nil {
		t.Fatal("bad prefix accepted")
	}
	// Position outside the branch.
	w, _ := ParseWitness(item)
	p := w.Proof
	p.Position = 4
	if _, err := ParseWitness(append(BuildPrefix(f.pqPub, p, w.S), w.PaymentSig...)); err == nil {
		t.Fatal("position outside branch accepted")
	}
	// Coinbase must sit at position zero.
	p = w.Proof
	p.Position = 0
	if _, err := ParseWitness(append(BuildPrefix(f.pqPub, p, w.S), w.PaymentSig...)); err == nil {
		t.Fatal("non-coinbase at position 0 accepted")
	}
	// Short carrier.
	p = w.Proof
	p.Carrier = p.Carrier[:40]
	if _, err := ParseWitness(append(BuildPrefix(f.pqPub, p, w.S), w.PaymentSig...)); err == nil {
		t.Fatal("short carrier accepted")
	}
}

func FuzzParseWitness(f *testing.F) {
	f.Add([]byte("PMKB"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseWitness(b)
	})
}

func TestPMKBWireConstants(t *testing.T) {
	if RecordTag != "PMKB" || WitnessPrefix != "PMKB" || TagAuthorization != "DogePQ/PMKB/Authorization" || TagRecord != "DogePQ/PMKB/Record" || TagPayment != "DogePQ/PMKB2/Authorize" {
		t.Fatal("PMKB wire or signing domain changed")
	}
}
