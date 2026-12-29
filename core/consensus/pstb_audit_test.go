// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"errors"
	"testing"

	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pow"
	"dogego/wire"
)

// A sweep whose first coin has no known confirmation height (Height 0 from
// a mempool or chain-scan view) fails closed instead of being checked with
// birth 0.
func TestPSTBSweepUnknownBirthFailsClosed(t *testing.T) {
	withPSTBHeight(t, 100, 110)
	pk := append([]byte{0x02}, bytes.Repeat([]byte{9}, 32)...)
	sig := append(bytes.Repeat([]byte{0x30}, 70), 0x01)
	ss := append(append([]byte{byte(len(sig))}, sig...), append([]byte{byte(len(pk))}, pk...)...)
	tx := &wire.Tx{Version: 2,
		Vin:  []wire.TxIn{{PrevHash: [32]byte{1}, Script: ss, Sequence: 0xffffffff, Witness: [][]byte{[]byte("PMKBxxxx")}}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	w := &witnessTxContext{
		spent:   []PrevOut{{Value: 2, PkScript: pstbP2PKHSpk(1), Height: 0}},
		net:     witnessTestNet,
		pstbEnv: &PSTBEnv{Height: 130, Journal: &fakeHeaderChain{hdrs: map[int64][]byte{}}},
	}
	if err := verifyPSTBSweep(tx, w); !errors.Is(err, ErrPSTBContext) {
		t.Fatalf("unknown birth: %v", err)
	}
}

func headerWithRoot(prev [32]byte, root byte) []byte {
	h := make([]byte, 80)
	h[0] = 1
	copy(h[4:36], prev[:])
	for i := 36; i < 68; i++ {
		h[i] = root
	}
	return h
}

// In block mode the script workers read anchor roots only from snapshots
// taken on the connect thread, and Confirm rejects the block when the
// header chain moved to another branch meanwhile.
func TestPSTBEnvBlockSnapshot(t *testing.T) {
	withPSTBHeight(t, 100, 110)
	j := &fakeHeaderChain{hdrs: map[int64][]byte{}}
	var prev [32]byte
	for h := int64(100); h < 130; h++ {
		j.hdrs[h] = headerWithRoot(prev, byte(h))
		prev = pow.BlockHashLE(j.hdrs[h])
	}
	block := headerWithRoot(pow.BlockHashLE(j.hdrs[129]), 0xbb)
	env := NewBlockPSTBEnv(130, j, block)
	ctx, err := env.context(witnessTestNet)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ctx.MerkleRootAt(105); ok {
		t.Fatal("worker read the journal directly")
	}
	// A block without sweeps resolves nothing and needs no header chain.
	if err := NewBlockPSTBEnv(130, nil, block).Confirm(); err != nil {
		t.Fatalf("no sweeps: %v", err)
	}
	r, _ := env.readRoot(105)
	env.roots.Store(int64(105), r)
	if got, ok := ctx.MerkleRootAt(105); !ok || got != r {
		t.Fatal("snapshot not served")
	}
	if err := env.Confirm(); err != nil {
		t.Fatalf("unchanged chain: %v", err)
	}
	// A reorg replaced the anchor block (and so every later header).
	j.hdrs[105] = headerWithRoot([32]byte{7}, 0xee)
	if err := env.Confirm(); !errors.Is(err, ErrPSTBContext) {
		t.Fatalf("changed anchor: %v", err)
	}
	j.hdrs[105] = headerWithRoot(pow.BlockHashLE(j.hdrs[104]), 105)
	// The parent left the header chain.
	j.hdrs[129] = headerWithRoot(pow.BlockHashLE(j.hdrs[128]), 0x01)
	if err := env.Confirm(); !errors.Is(err, ErrPSTBContext) {
		t.Fatalf("parent gone: %v", err)
	}
	// Mempool mode keeps reading the journal.
	mctx, _ := (&PSTBEnv{Height: 130, Journal: j}).context(witnessTestNet)
	if _, ok := mctx.MerkleRootAt(105); !ok {
		t.Fatal("mempool mode root")
	}
	// A typed-nil journal is treated as missing.
	var nilJ *fakeHeaderChain
	if _, err := (&PSTBEnv{Height: 130, Journal: nilJ}).context(witnessTestNet); !errors.Is(err, ErrPSTBContext) {
		t.Fatalf("typed nil journal: %v", err)
	}
}

// pstbSweepCost is safe to call on an unframed transaction.
func TestPSTBSweepCostRequiresFraming(t *testing.T) {
	tx := &wire.Tx{Version: 2,
		Vin: []wire.TxIn{
			{PrevHash: [32]byte{1}, Sequence: 0xffffffff},
			{PrevHash: [32]byte{2}, Sequence: 0xffffffff, Witness: [][]byte{[]byte("PMKBxxxx")}},
		},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	if _, err := pstbSweepCost(tx); !errors.Is(err, ErrBadPMKBReservation) {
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
	withPSTBHeight(t, 100, 110)
	carrier := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevIdx: 0xffffffff, Script: []byte{1, 1}}}, Vout: []wire.TxOut{{PkScript: pstb.RecordScript([32]byte{})}}}
	prefix := pstb.BuildPrefix([48]byte{}, pstb.Proof{Carrier: carrier.SerializeForHash()})
	sig := make([]byte, 5777)
	sig[0] = 255
	tx := &wire.Tx{Version: 2, Vin: make([]wire.TxIn, 697), Vout: []wire.TxOut{{PkScript: p2mr.ScriptPubKey([32]byte{1})}, {PkScript: pstb.AuthorizationScript([32]byte{})}}}
	tx.Vin[0].Witness = [][]byte{append(prefix, sig...)}
	spent := make([]PrevOut, 697)
	for i := range spent {
		spent[i].PkScript = pstbP2PKHSpk(1)
		tx.Vin[i].PrevIdx = uint32(i)
	}
	target := &TemplateTarget{Net: witnessTestNet, Height: 109}
	if c, err := templateVerificationCost(tx, spent, target); err != nil || c != 0 {
		t.Fatalf("reservation: %d %v", c, err)
	}
	target.Height++
	for _, tt := range []*TemplateTarget{target, nil} {
		if _, err := templateVerificationCost(tx, spent, tt); !errors.Is(err, ErrVerificationBudget) {
			t.Fatalf("697 inputs: %v", err)
		}
	}
	tx.Vin = tx.Vin[:696]
	if c, err := templateVerificationCost(tx, spent[:696], target); err != nil || c != 39726 {
		t.Fatalf("696 inputs: %d %v", c, err)
	}
}
