// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pow"
	"dogego/wire"
)

func TestPSTBSweepCostRequiresFraming(t *testing.T) {
	tx := &wire.Tx{Version: 2,
		Vin: []wire.TxIn{
			{PrevHash: [32]byte{1}, Sequence: 0xffffffff},
			{PrevHash: [32]byte{2}, Sequence: 0xffffffff, Witness: [][]byte{[]byte("PMKBxxxx")}},
		},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	if _, err := pstbSpendCost(tx); !errors.Is(err, pstb.ErrWitness) {
		t.Fatalf("got %v", err)
	}
}

type heightHeaders struct {
	fakeHeaderChain
	byHash map[string]int64
}

func (h *heightHeaders) HeightByDisplayHash(s string) (int64, error) {
	if v, ok := h.byHash[s]; ok {
		return v, nil
	}
	return 0, errors.New("unknown")
}

type oneTxIndex struct {
	block [32]byte
	pos   uint32
}

func (o oneTxIndex) Lookup(string) ([32]byte, uint32, error) { return o.block, o.pos, nil }

type oneRaw struct{ raw []byte }

func (o oneRaw) Get([32]byte) ([]byte, error) { return o.raw, nil }

// The tx-index fallback reports the confirming block's height and whether
// the output is a coinbase, like a UTXO entry, when headers are given.
func TestChainPrevOutViewHeights(t *testing.T) {
	cb := &wire.Tx{Version: 1,
		Vin:  []wire.TxIn{{PrevIdx: 0xffffffff, Script: []byte{1, 1, 1}, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 5, PkScript: pstbP2PKHSpk(3)}},
	}
	cbRaw, _ := cb.Serialize()
	var h80 [80]byte
	h80[0] = 1
	raw, err := wire.SerializeBlockFromTxRaws(h80, nil, [][]byte{cbRaw})
	if err != nil {
		t.Fatal(err)
	}
	id := pow.BlockHashLE(h80[:])
	hdrs := &heightHeaders{fakeHeaderChain{hdrs: map[int64][]byte{42: h80[:]}}, map[string]int64{txidDisplayFromLE(id): 42}}
	v := &ChainPrevOutView{Index: oneTxIndex{block: id}, Raw: oneRaw{raw}, Headers: hdrs}
	p, ok := v.Lookup(cb.TxHash(), 0)
	if !ok || p.Height != 42 || !p.Coinbase || p.Value != 5 {
		t.Fatalf("got %+v %v", p, ok)
	}
	adm := NewMempoolAdmission(nil, nil, v.Index, v.Raw, hdrs, witnessTestNet)
	if got, ok := adm.View.Lookup(cb.TxHash(), 0); !ok || got.Height != 42 || !got.Coinbase {
		t.Fatalf("admission fallback: %+v", got)
	}
	// Without headers the height stays unknown.
	v.Headers = nil
	if p, _ := v.Lookup(cb.TxHash(), 0); p.Height != 0 || p.Coinbase {
		t.Fatalf("no headers: %+v", p)
	}
	// A block that is not the header chain's block at that height is ignored.
	hdrs.hdrs[42] = make([]byte, 80)
	v.Headers = hdrs
	if p, _ := v.Lookup(cb.TxHash(), 0); p.Height != 0 {
		t.Fatalf("stale block height used: %+v", p)
	}
}

func TestPSTBTemplateBudgetAtActivation(t *testing.T) {
	withPSTBHeight(t, 98, 110)
	sig := make([]byte, 5777)
	sig[0] = 255
	tx := &wire.Tx{Version: 2, Vin: make([]wire.TxIn, 39252), Vout: []wire.TxOut{{PkScript: p2mr.ScriptPubKey([32]byte{1})}}}
	spent := make([]PrevOut, 39252)
	for i := range spent {
		spent[i].PkScript = pstbP2PKHSpk(1)
		tx.Vin[i].PrevIdx = uint32(i)
		if i < len(spent)-1 {
			tx.Vin[i].Script = pstbFramedScript()
		}
		tx.Vin[i].Sequence = pstb.LegacySequence
	}
	tx.Vin[39251].Witness = [][]byte{sig, pstbTestBody(make([]byte, 48), [32]byte{}), {pstb.Control}}
	tx.Vin[39251].Sequence = 10
	spent[39251].PkScript = pstbTestScript(make([]byte, 48), [32]byte{})
	target := &TemplateTarget{Net: witnessTestNet, Height: 98}
	if c, err := templateVerificationCost(tx, spent, target); err != nil || c != 0 {
		t.Fatalf("reservation: %d %v", c, err)
	}
	target.Height = 109
	if _, err := templateVerificationCost(tx, spent, target); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("sweep before mandatory activation: %v", err)
	}
	target.Height++
	// Each 0x81 preimage is one chunk: 750 + n. So 39,250 legacy inputs
	// fit the 40,000 budget and one more does not. (The block size limit
	// binds long before that.)
	for _, tt := range []*TemplateTarget{target, nil} {
		if _, err := templateVerificationCost(tx, spent, tt); !errors.Is(err, ErrVerificationBudget) {
			t.Fatalf("39251 legacy inputs: %v", err)
		}
	}
	tx.Vin = tx.Vin[1:]
	if c, err := templateVerificationCost(tx, spent[1:], target); err != nil || c != 40000 {
		t.Fatalf("39250 legacy inputs: %d %v", c, err)
	}
}

// Use the v3 vector (checked by pstb/testdata/check_v3.py) to exercise
// 0x81 legacy script execution, the reserved-leaf rules and the age check.
func TestPSTBV3BranchValidation(t *testing.T) {
	data, err := os.ReadFile("pstb/testdata/dip3.txt")
	if err != nil {
		t.Fatal(err)
	}
	v := map[string][]byte{}
	for _, field := range strings.Fields(string(data)) {
		k, h, _ := strings.Cut(field, "=")
		v[k], err = hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
	}
	tx, err := wire.DeserializeTx(v["TX"])
	if err != nil {
		t.Fatal(err)
	}
	tx.Vin[2].Witness = [][]byte{v["S"], pstbTestBody(v["P"], [32]byte(v["C"])), {pstb.Control}}
	if !bytes.Equal(tx.Vin[2].Witness[1], v["BODY"]) {
		t.Fatal("BODY is not C || P")
	}
	spent := []PrevOut{{Height: 3, Value: 5000000000, PkScript: v["PK0"]}, {Height: 4, Value: 5000000000, PkScript: v["PK1"]}, {Height: 100, Value: 100000000, PkScript: p2mr.ScriptPubKey([32]byte(v["ROOT"]))}}
	view := mapView{}
	coins := make([]pstb.SpentOutput, len(spent))
	for i, p := range spent {
		in := tx.Vin[i]
		view[outpointKey(in.PrevHash, in.PrevIdx)] = p
		coins[i] = pstb.SpentOutput{Height: p.Height, Value: p.Value, PkScript: p.PkScript}
	}
	flags := ScriptVerifyWitness | ScriptVerifyP2MR
	if err := VerifyScriptFlagsNet(tx, view, flags, witnessTestNet); err != nil {
		t.Fatalf("P2MR compatibility: %v", err)
	}
	flags |= ScriptVerifyPSTB
	if err := CheckWitnessContainer(tx, spent, flags); err != nil {
		t.Fatal(err)
	}
	if cost, err := TxVerificationCost(tx, spent, flags); err != nil || cost != 752 {
		t.Fatalf("cost %d: %v", cost, err)
	}
	ctx := pstb.Context{Genesis: [32]byte(v["G"]), Height: 1540, CommitHeight: 50, ActivationHeight: 50, Delay: 1440}
	if err := pstb.VerifySweep(ctx, tx, coins); err != nil {
		t.Fatal(err)
	}
	coins[2].Height++
	if err := pstb.VerifySweep(ctx, tx, coins); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("later inclusion: %v", err)
	}
	coins[2].Height = 49
	if err := pstb.VerifySweep(ctx, tx, coins); !errors.Is(err, pstb.ErrAnchor) {
		t.Fatalf("pre-activation: %v", err)
	}
}
