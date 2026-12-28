// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"testing"

	"dogego/chain"
	"dogego/consensus/pmkb"
	"dogego/wire"
)

func withPMKBHeight(t *testing.T, hp, hd int64) {
	t.Helper()
	withP2MRHeight(t, hp)
	old := regtestPMKBHeight.Load()
	regtestPMKBHeight.Store(hd)
	t.Cleanup(func() { regtestPMKBHeight.Store(old) })
}

func TestPMKBActivation(t *testing.T) {
	withPMKBHeight(t, 100, NoActivationHeight)
	if PMKBActive(1000, witnessTestNet) {
		t.Fatal("unscheduled PMKB active")
	}
	if err := SetRegtestPMKBHeight(100); err == nil {
		t.Fatal("H_D == H_P accepted")
	}
	if err := SetRegtestPMKBHeight(110); err != nil {
		t.Fatal(err)
	}
	if PMKBActive(109, witnessTestNet) || !PMKBActive(110, witnessTestNet) {
		t.Fatal("PMKB boundary")
	}
	if f := ScriptFlagsForChain(110, witnessTestNet, nil); f&ScriptVerifyPMKB == 0 || f&ScriptVerifyP2MR == 0 {
		t.Fatalf("flags %x", f)
	}
	if f := consensusWitnessFlags(109, witnessTestNet); f&ScriptVerifyPMKB != 0 {
		t.Fatalf("flags before H_D %x", f)
	}
	// Mainnet and testnet are never scheduled.
	if PMKBActive(1<<40, chain.MainnetDogecoin) || PMKBActive(1<<40, chain.RebootTestnet) {
		t.Fatal("PMKB active on a public network")
	}
	if !chain.PMKBScheduled(witnessTestNet) || chain.PMKBScheduled(chain.MainnetDogecoin) {
		t.Fatal("PMKBScheduled hook")
	}
	if PMKBDelay(chain.MainnetDogecoin) != 1440 || PMKBDelay(chain.RebootTestnet) != 144 || PMKBDelay(chain.Regtest) != 10 {
		t.Fatal("delays")
	}
	// Without P2MR no PMKB height can be set.
	regtestP2MRHeight.Store(NoActivationHeight)
	if err := SetRegtestPMKBHeight(200); err == nil {
		t.Fatal("PMKB without P2MR")
	}
}

func pmkbP2PKHSpk(b byte) []byte {
	s := []byte{0x76, 0xa9, 0x14}
	for i := 0; i < 20; i++ {
		s = append(s, b)
	}
	return append(s, 0x88, 0xac)
}

func TestPMKBOutputBan(t *testing.T) {
	tx := &wire.Tx{Vin: []wire.TxIn{{PrevHash: [32]byte{1}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}, {Value: 0, PkScript: pmkbP2PKHSpk(7)}}}
	if err := CheckPMKBOutputs(tx, ScriptVerifyP2MR); err != nil {
		t.Fatal("ban before PMKB")
	}
	if err := CheckPMKBOutputs(tx, ScriptVerifyP2MR|ScriptVerifyPMKB); !errors.Is(err, ErrPMKBP2PKHOutput) {
		t.Fatalf("zero-value P2PKH output: %v", err)
	}
	if err := CheckTransactionFlags(tx, true, ScriptVerifyP2MR|ScriptVerifyPMKB); err == nil {
		t.Fatal("CheckTransactionFlags ignores the ban")
	}
	// Only the exact template is banned.
	near := append(pmkbP2PKHSpk(7), 0x61)
	tx.Vout[1].PkScript = near
	if err := CheckPMKBOutputs(tx, ScriptVerifyPMKB); err != nil {
		t.Fatalf("non-exact template banned: %v", err)
	}
}

func TestPMKBInputRules(t *testing.T) {
	p2pkh := PrevOut{Value: 1, PkScript: pmkbP2PKHSpk(1)}
	p2sh := PrevOut{Value: 1, PkScript: append(append([]byte{0xa9, 0x14}, make([]byte, 20)...), 0x87)}
	tx := &wire.Tx{Vin: []wire.TxIn{{PrevHash: [32]byte{1}}, {PrevHash: [32]byte{2}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	flags := ScriptVerifyP2MR | ScriptVerifyPMKB
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2sh}, flags); !errors.Is(err, ErrPMKBMixedInputs) {
		t.Fatalf("mixed: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, flags); !errors.Is(err, ErrPMKBMissingSweep) {
		t.Fatalf("missing sweep: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, ScriptVerifyP2MR); err != nil {
		t.Fatalf("P2MR-only rules: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2sh, p2sh}, flags); err != nil {
		t.Fatalf("no P2PKH inputs: %v", err)
	}
	tx.Vin[1].Witness = [][]byte{[]byte("PMKB")}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, flags); !errors.Is(err, ErrBadPMKBReservation) {
		t.Fatalf("witness on input 1: %v", err)
	}
	// A frame-valid but malformed PMKB payload is opaque before PMKB and
	// fails the budget precheck after.
	tx.Vin[1].Witness = nil
	tx.Vin[0].Witness = [][]byte{[]byte("PMKBxxxx")}
	if c, err := TxVerificationCost(tx, []PrevOut{p2pkh, p2pkh}, ScriptVerifyP2MR); err != nil || c != 0 {
		t.Fatalf("opaque payload before PMKB: %d %v", c, err)
	}
	if _, err := TxVerificationCost(tx, []PrevOut{p2pkh, p2pkh}, flags); err == nil {
		t.Fatal("malformed payload priced under PMKB")
	}
	// A sweep without chain context fails closed.
	w := &witnessTxContext{spent: []PrevOut{p2pkh, p2pkh}, p2pkhOnly: true, net: witnessTestNet}
	if err := verifyPMKBSweep(tx, w); !errors.Is(err, ErrPMKBContext) {
		t.Fatalf("missing env: %v", err)
	}
	_ = pmkb.CostJointFixed
}

func TestPMKBEnvMerkleRoot(t *testing.T) {
	withPMKBHeight(t, 100, 110)
	j := &fakeHeaderChain{hdrs: map[int64][]byte{}}
	h := make([]byte, 80)
	for i := 36; i < 68; i++ {
		h[i] = byte(i)
	}
	j.hdrs[105] = h
	ctx, err := (&PMKBEnv{Height: 120, Journal: j}).context(witnessTestNet)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := ctx.MerkleRootAt(105)
	if !ok || r[0] != 36 || r[31] != 67 {
		t.Fatalf("root %x %v", r, ok)
	}
	if _, ok := ctx.MerkleRootAt(120); ok {
		t.Fatal("root at the validated height itself")
	}
	if ctx.Delay != 10 || ctx.ActivationHeight != 110 {
		t.Fatalf("ctx %+v", ctx)
	}
	if _, err := (*PMKBEnv)(nil).context(witnessTestNet); !errors.Is(err, ErrPMKBContext) {
		t.Fatal("nil env")
	}
}

type fakeHeaderChain struct{ hdrs map[int64][]byte }

func (f *fakeHeaderChain) TipHeight() (int64, error) { return 200, nil }
func (f *fakeHeaderChain) ReadHeaderAt(h int64) ([]byte, error) {
	if b, ok := f.hdrs[h]; ok {
		return b, nil
	}
	return nil, errors.New("missing")
}
func (f *fakeHeaderChain) HeightByDisplayHash(string) (int64, error) { return 0, errors.New("n/a") }
