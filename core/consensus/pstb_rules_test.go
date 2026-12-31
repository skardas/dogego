// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"testing"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/wire"
)

func withPSTBHeight(t *testing.T, hp, hd int64) {
	t.Helper()
	withP2MRHeight(t, hp)
	old := regtestPSTB.Load()
	t.Cleanup(func() { regtestPSTB.Store(old) })
	if hd == NoActivationHeight {
		regtestPSTB.Store(nil)
	} else if err := SetRegtestPSTBHeights(hp+1, hd); err != nil {
		t.Fatal(err)
	}
}

func TestPSTBActivation(t *testing.T) {
	withPSTBHeight(t, 100, NoActivationHeight)
	if PSTBActive(1000, witnessTestNet) {
		t.Fatal("unscheduled PSTB active")
	}
	for _, pair := range [][2]int64{{100, 120}, {101, 110}, {101, 101}, {101, 0}, {0, 130}, {101, wire.LocktimeThreshold + 1}} {
		if err := SetRegtestPSTBHeights(pair[0], pair[1]); err == nil || PSTBCommitActive(1000, witnessTestNet) {
			t.Fatalf("invalid activation pair %v", pair)
		}
	}
	if err := SetRegtestPSTBHeights(101, 111); err != nil {
		t.Fatal(err)
	}
	if PSTBActive(110, witnessTestNet) || !PSTBActive(111, witnessTestNet) {
		t.Fatal("PSTB boundary")
	}
	if !BIP68ActiveAt(101, witnessTestNet) || !BIP68ActiveAt(111, witnessTestNet) {
		t.Fatal("PSTB requires BIP68 in both phases")
	}
	if f := ScriptFlagsForChain(111, witnessTestNet, nil); f&ScriptVerifyPSTB == 0 || f&ScriptVerifyP2MR == 0 {
		t.Fatalf("flags %x", f)
	}
	for h, want := range map[int64]ScriptVerifyFlags{100: 0, 101: ScriptVerifyPSTBPrepare, 110: ScriptVerifyPSTBPrepare, 111: ScriptVerifyPSTB} {
		for _, flags := range []ScriptVerifyFlags{consensusWitnessFlags(h, witnessTestNet), ScriptFlagsForChain(h, witnessTestNet, nil), ScriptFlagsForMempool(h, witnessTestNet, nil)} {
			if flags&pstbFlags != want {
				t.Fatalf("height %d: got flags %x, want phase %x", h, flags, want)
			}
		}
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
	if err := SetRegtestPSTBHeights(150, 200); err == nil {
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
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2sh}, flags); err == nil {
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
	if err := CheckWitnessContainer(tx, []PrevOut{p2pkh, p2pkh}, flags); err == nil {
		t.Fatalf("witness on input 1: %v", err)
	}
	// The original PMKB reservation stays opaque until migration. PSTB
	// requires a native commitment even for a framed PMKB witness.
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
	if err := verifyPSTBSpend(tx, w); !errors.Is(err, ErrPSTBContext) {
		t.Fatalf("missing env: %v", err)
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

// Structural fixture for framing and budget tests only. Signed sweeps
// are covered by TestPSTBV2BranchValidation and the AuxPoW tests.
// pstbTestBody is the 80-byte body C || P.
func pstbTestBody(key []byte, c [32]byte) []byte {
	return pstb.FundingBody(c, [pstb.PQKeySize]byte(key))
}

func pstbTestScript(key []byte, c [32]byte) []byte {
	return p2mr.ScriptPubKey(p2mr.LeafHash(pstb.LeafVersion, pstbTestBody(key, c)))
}

// pstbTestRoot is R = PolicyB(key), the only allowed output root.
func pstbTestRoot(key []byte) [32]byte {
	r, err := pstb.MigrationRoot([pstb.PQKeySize]byte(key))
	if err != nil {
		panic(err)
	}
	return r
}

func pstbFramedScript() []byte {
	return append([]byte{9, 0x30, 6, 2, 1, 1, 2, 1, 1, pstb.LegacyHash, 33, 2}, make([]byte, 32)...)
}

func TestPSTBD6RequiresLegacyAndNoAnnex(t *testing.T) {
	flags := ScriptVerifyP2MR | ScriptVerifyPSTB
	funding := PrevOut{Value: 100, Height: 120, PkScript: pstbTestScript(make([]byte, 48), [32]byte{})}
	in := wire.TxIn{Sequence: 10, Witness: [][]byte{make([]byte, 5777), pstbTestBody(make([]byte, 48), [32]byte{}), {pstb.Control}}}
	in.Witness[0][0] = 255
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{in}}
	if CheckWitnessContainer(tx, []PrevOut{funding}, flags) == nil {
		t.Fatal("standalone d6")
	}
	tx.Vin = append([]wire.TxIn{{Sequence: pstb.LegacySequence, Script: pstbFramedScript()}}, in)
	spent := []PrevOut{{PkScript: pstbP2PKHSpk(1)}, funding}
	if err := CheckWitnessContainer(tx, spent, flags); err != nil {
		t.Fatal(err)
	}
	tx.Vin[1].Witness = append(in.Witness, []byte{0x50})
	if CheckWitnessContainer(tx, spent, flags) == nil {
		t.Fatal("annex")
	}
	tx.Vin = tx.Vin[1:]
	if CheckWitnessContainer(tx, spent[1:], flags) == nil {
		t.Fatal("standalone d6 with annex")
	}
}

func TestPSTBFundingMaturity(t *testing.T) {
	withPSTBHeight(t, 100, 130)
	for h, want := range map[int64]int64{101: 130, 120: 130, 121: 131} {
		if got := PSTBFundingMaturity(chain.Regtest, h, false); got != want {
			t.Fatalf("funded at %d: got %d, want %d", h, got, want)
		}
	}
	const h = 131
	if got := PSTBFundingMaturity(chain.Regtest, h, false); got != 141 {
		t.Fatal(got)
	}
	if got := PSTBFundingMaturity(chain.Regtest, h, true); got != h+max(pstb.DelayRegtest, coinbaseMaturityForCoin(chain.Regtest, h)) {
		t.Fatal(got)
	}
}

// A sweep gets no relay exception for data outputs.
func TestPSTBSweepDataOutputNotStandard(t *testing.T) {
	sig := make([]byte, 5777)
	sig[0] = 255
	data := wire.TxOut{PkScript: append([]byte{0x6a, 32}, make([]byte, 32)...)}
	pay := wire.TxOut{Value: 100 * 1e8, PkScript: append(append([]byte{0xa9, 20}, make([]byte, 20)...), 0x87)}
	tx := &wire.Tx{Version: 2, LockTime: 129, Vout: []wire.TxOut{data, data, pay}}
	for i := 0; i < 2; i++ {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevIdx: uint32(i), Script: pstbFramedScript(), Sequence: 0xfffffffe})
	}
	tx.Vin = append(tx.Vin, wire.TxIn{PrevIdx: 9, Sequence: 10, Witness: [][]byte{sig, pstbTestBody(make([]byte, 48), [32]byte{}), {pstb.Control}}})
	if err := IsStandardTx(tx, DefaultStandardPolicy(), DefaultMinRelayTxFeePerKB); err == nil {
		t.Fatal("two data outputs accepted in a sweep")
	}
	tx.Vout = []wire.TxOut{pay}
	if err := IsStandardTx(tx, DefaultStandardPolicy(), DefaultMinRelayTxFeePerKB); err != nil {
		t.Fatalf("plain v3 sweep: %v", err)
	}
}
