// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"testing"

	"dogego/chain"
	"dogego/consensus/dmb"
	"dogego/wire"
)

func withDMBHeight(t *testing.T, hp, hd int64) {
	t.Helper()
	withP2MRHeight(t, hp)
	old := regtestDMBHeight.Load()
	regtestDMBHeight.Store(hd)
	t.Cleanup(func() { regtestDMBHeight.Store(old) })
}

func TestDMBActivation(t *testing.T) {
	withDMBHeight(t, 100, NoActivationHeight)
	if DMBActive(1000, witnessTestNet) {
		t.Fatal("unscheduled DMB active")
	}
	if err := SetRegtestDMBHeight(100); err == nil {
		t.Fatal("H_D == H_P accepted")
	}
	if err := SetRegtestDMBHeight(110); err != nil {
		t.Fatal(err)
	}
	if DMBActive(109, witnessTestNet) || !DMBActive(110, witnessTestNet) {
		t.Fatal("DMB boundary")
	}
	if f := ScriptFlagsForChain(110, witnessTestNet, nil); f&ScriptVerifyDMB == 0 || f&ScriptVerifyP2MR == 0 {
		t.Fatalf("flags %x", f)
	}
	if f := consensusWitnessFlags(109, witnessTestNet); f&ScriptVerifyDMB != 0 {
		t.Fatalf("flags before H_D %x", f)
	}
	// Mainnet and testnet are never scheduled.
	if DMBActive(1<<40, chain.MainnetDogecoin) || DMBActive(1<<40, chain.RebootTestnet) {
		t.Fatal("DMB active on a public network")
	}
	if !chain.DMBScheduled(witnessTestNet) || chain.DMBScheduled(chain.MainnetDogecoin) {
		t.Fatal("DMBScheduled hook")
	}
	if DMBDelay(chain.MainnetDogecoin) != 1440 || DMBDelay(chain.RebootTestnet) != 144 || DMBDelay(chain.Regtest) != 10 {
		t.Fatal("delays")
	}
	// Without P2MR no DMB height can be set.
	regtestP2MRHeight.Store(NoActivationHeight)
	if err := SetRegtestDMBHeight(200); err == nil {
		t.Fatal("DMB without P2MR")
	}
}

func dmbP2PKHSpk(b byte) []byte {
	s := []byte{0x76, 0xa9, 0x14}
	for i := 0; i < 20; i++ {
		s = append(s, b)
	}
	return append(s, 0x88, 0xac)
}

func TestDMBOutputBan(t *testing.T) {
	tx := &wire.Tx{Vin: []wire.TxIn{{PrevHash: [32]byte{1}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}, {Value: 0, PkScript: dmbP2PKHSpk(7)}}}
	if err := CheckDMBOutputs(tx, ScriptVerifyP2MR); err != nil {
		t.Fatal("ban before DMB")
	}
	if err := CheckDMBOutputs(tx, ScriptVerifyP2MR|ScriptVerifyDMB); !errors.Is(err, ErrDMBP2PKHOutput) {
		t.Fatalf("zero-value P2PKH output: %v", err)
	}
	if err := CheckTransactionFlags(tx, true, ScriptVerifyP2MR|ScriptVerifyDMB); err == nil {
		t.Fatal("CheckTransactionFlags ignores the ban")
	}
	// Only the exact template is banned.
	near := append(dmbP2PKHSpk(7), 0x61)
	tx.Vout[1].PkScript = near
	if err := CheckDMBOutputs(tx, ScriptVerifyDMB); err != nil {
		t.Fatalf("non-exact template banned: %v", err)
	}
}

func TestDMBInputRules(t *testing.T) {
	p2pkh := PrevOut{Value: 1, PkScript: dmbP2PKHSpk(1)}
	p2sh := PrevOut{Value: 1, PkScript: append(append([]byte{0xa9, 0x14}, make([]byte, 20)...), 0x87)}
	tx := &wire.Tx{Vin: []wire.TxIn{{PrevHash: [32]byte{1}}, {PrevHash: [32]byte{2}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	flags := ScriptVerifyP2MR | ScriptVerifyDMB
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2sh}, flags); !errors.Is(err, ErrDMBMixedInputs) {
		t.Fatalf("mixed: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, flags); !errors.Is(err, ErrDMBMissingSweep) {
		t.Fatalf("missing sweep: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, ScriptVerifyP2MR); err != nil {
		t.Fatalf("P2MR-only rules: %v", err)
	}
	if err := CheckWitnessContainer(tx, []PrevOut{p2sh, p2sh}, flags); err != nil {
		t.Fatalf("no P2PKH inputs: %v", err)
	}
	tx.Vin[1].Witness = [][]byte{[]byte("DMS2")}
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, flags); !errors.Is(err, ErrBadDMSReservation) {
		t.Fatalf("witness on input 1: %v", err)
	}
	// A frame-valid but malformed DMB payload is opaque before DMB and
	// fails the budget precheck after.
	tx.Vin[1].Witness = nil
	tx.Vin[0].Witness = [][]byte{[]byte("DMS2xxxx")}
	if c, err := TxVerificationCost(tx, []PrevOut{p2pkh, p2pkh}, ScriptVerifyP2MR); err != nil || c != 0 {
		t.Fatalf("opaque payload before DMB: %d %v", c, err)
	}
	if _, err := TxVerificationCost(tx, []PrevOut{p2pkh, p2pkh}, flags); err == nil {
		t.Fatal("malformed payload priced under DMB")
	}
	// A sweep without chain context fails closed.
	w := &witnessTxContext{spent: []PrevOut{p2pkh, p2pkh}, p2pkhOnly: true, net: witnessTestNet}
	if err := verifyDMBSweep(tx, w); !errors.Is(err, ErrDMBContext) {
		t.Fatalf("missing env: %v", err)
	}
	_ = dmb.CostJointFixed
}

func TestDMBEnvMerkleRoot(t *testing.T) {
	withDMBHeight(t, 100, 110)
	j := &fakeHeaderChain{hdrs: map[int64][]byte{}}
	h := make([]byte, 80)
	for i := 36; i < 68; i++ {
		h[i] = byte(i)
	}
	j.hdrs[105] = h
	ctx, err := (&DMBEnv{Height: 120, Journal: j}).context(witnessTestNet)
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
	if _, err := (*DMBEnv)(nil).context(witnessTestNet); !errors.Is(err, ErrDMBContext) {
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
