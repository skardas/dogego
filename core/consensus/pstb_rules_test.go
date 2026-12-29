// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"testing"

	"dogego/chain"

	"dogego/wire"
)

func withPSTBHeight(t *testing.T, hp, hd int64) {
	t.Helper()
	withP2MRHeight(t, hp)
	old := regtestPSTBHeight.Load()
	regtestPSTBHeight.Store(hd)
	t.Cleanup(func() { regtestPSTBHeight.Store(old) })
}

func TestPSTBActivation(t *testing.T) {
	withPSTBHeight(t, 100, NoActivationHeight)
	if PSTBActive(1000, witnessTestNet) {
		t.Fatal("unscheduled PSTB active")
	}
	if err := SetRegtestPSTBHeight(100); err == nil {
		t.Fatal("H_S == H_P accepted")
	}
	if err := SetRegtestPSTBHeight(110); err != nil {
		t.Fatal(err)
	}
	if PSTBActive(109, witnessTestNet) || !PSTBActive(110, witnessTestNet) {
		t.Fatal("PSTB boundary")
	}
	if f := ScriptFlagsForChain(110, witnessTestNet, nil); f&ScriptVerifyPSTB == 0 || f&ScriptVerifyP2MR == 0 {
		t.Fatalf("flags %x", f)
	}
	if f := consensusWitnessFlags(109, witnessTestNet); f&ScriptVerifyPSTB != 0 {
		t.Fatalf("flags before H_S %x", f)
	}
	// Mainnet and testnet are never scheduled.
	if PSTBActive(1<<40, chain.MainnetDogecoin) || PSTBActive(1<<40, chain.RebootTestnet) {
		t.Fatal("PSTB active on a public network")
	}
	if !chain.PSTBScheduled(witnessTestNet) || chain.PSTBScheduled(chain.MainnetDogecoin) {
		t.Fatal("PSTBScheduled hook")
	}
	if PSTBDelay(chain.MainnetDogecoin) != 1440 || PSTBDelay(chain.RebootTestnet) != 144 || PSTBDelay(chain.Regtest) != 10 {
		t.Fatal("delays")
	}
	// Without P2MR no PSTB height can be set.
	regtestP2MRHeight.Store(NoActivationHeight)
	if err := SetRegtestPSTBHeight(200); err == nil {
		t.Fatal("PSTB without P2MR")
	}
}

func pstbP2PKHSpk(b byte) []byte {
	s := []byte{0x76, 0xa9, 0x14}
	for i := 0; i < 20; i++ {
		s = append(s, b)
	}
	return append(s, 0x88, 0xac)
}

func TestPSTBOutputBan(t *testing.T) {
	tx := &wire.Tx{Vin: []wire.TxIn{{PrevHash: [32]byte{1}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}, {Value: 0, PkScript: pstbP2PKHSpk(7)}}}
	if err := CheckPSTBOutputs(tx, ScriptVerifyP2MR); err != nil {
		t.Fatal("ban before PSTB")
	}
	if err := CheckPSTBOutputs(tx, ScriptVerifyP2MR|ScriptVerifyPSTB); !errors.Is(err, ErrPSTBP2PKHOutput) {
		t.Fatalf("zero-value P2PKH output: %v", err)
	}
	if err := CheckTransactionFlags(tx, true, ScriptVerifyP2MR|ScriptVerifyPSTB); err == nil {
		t.Fatal("CheckTransactionFlags ignores the ban")
	}
	// Only the exact template is banned.
	near := append(pstbP2PKHSpk(7), 0x61)
	tx.Vout[1].PkScript = near
	if err := CheckPSTBOutputs(tx, ScriptVerifyPSTB); err != nil {
		t.Fatalf("non-exact template banned: %v", err)
	}
}

func TestPSTBInputRules(t *testing.T) {
	p2pkh := PrevOut{Value: 1, PkScript: pstbP2PKHSpk(1)}
	p2sh := PrevOut{Value: 1, PkScript: append(append([]byte{0xa9, 0x14}, make([]byte, 20)...), 0x87)}
	tx := &wire.Tx{Vin: []wire.TxIn{{PrevHash: [32]byte{1}}, {PrevHash: [32]byte{2}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	flags := ScriptVerifyP2MR | ScriptVerifyPSTB
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2sh}, flags); !errors.Is(err, ErrPSTBMixedInputs) {
		t.Fatalf("mixed: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, flags); !errors.Is(err, ErrPSTBMissingSweep) {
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
	// A frame-valid but malformed PSTB payload is opaque before PSTB and
	// fails the budget precheck after.
	tx.Vin[1].Witness = nil
	tx.Vin[0].Witness = [][]byte{[]byte("PMKBxxxx")}
	if c, err := TxVerificationCost(tx, []PrevOut{p2pkh, p2pkh}, ScriptVerifyP2MR); err != nil || c != 0 {
		t.Fatalf("opaque payload before PSTB: %d %v", c, err)
	}
	if _, err := TxVerificationCost(tx, []PrevOut{p2pkh, p2pkh}, flags); err == nil {
		t.Fatal("malformed payload priced under PSTB")
	}
	// A sweep without chain context fails closed.
	w := &witnessTxContext{spent: []PrevOut{p2pkh, p2pkh}, p2pkhOnly: true, net: witnessTestNet}
	if err := verifyPSTBSweep(tx, w); !errors.Is(err, ErrPSTBContext) {
		t.Fatalf("missing env: %v", err)
	}

}

func TestPSTBEnvMerkleRoot(t *testing.T) {
	withPSTBHeight(t, 100, 110)
	j := &fakeHeaderChain{hdrs: map[int64][]byte{}}
	h := make([]byte, 80)
	for i := 36; i < 68; i++ {
		h[i] = byte(i)
	}
	j.hdrs[105] = h
	ctx, err := (&PSTBEnv{Height: 120, Journal: j}).context(witnessTestNet)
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
	if _, err := (*PSTBEnv)(nil).context(witnessTestNet); !errors.Is(err, ErrPSTBContext) {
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
