// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

func TestPSTBRefundVector(t *testing.T) {
	// Same synthetic plan and outpoint as dips/tests/test_pstb.py, with the v3
	// tag. testdata/check_v3.py style: rebuilt with the Python standard library.
	dec := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub := dec("e24f8c464b7d6a97eedfa285dcaf391dd56f4fe4296dff0bca8bdeab70b3e1d6971070a60caa6779de3c26ee8acadb7a")
	f, err := pstb.MigrationRoot([48]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	c := [32]byte(dec("51e5a6d46b5e98d4262b2a99d04bfe851452a48d13d98347840e686a5eb85ba3"))
	prev := [32]byte(dec("8cfb38da016fa373ac46e1f1b8daf3ebc7f8f7b26d8ab264c44d405ba1254fae"))
	sig := make([]byte, shrincs.StatelessSignatureSize)
	sig[0] = shrincs.StatelessIndicator
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: prev, Sequence: 43200, Witness: [][]byte{sig, pstb.FundingBody(c, [48]byte(pub)), {pstb.Control}}}},
		Vout: []wire.TxOut{{Value: 99000000, PkScript: p2mr.ScriptPubKey(f)}}}
	ctx := pstb.Context{Genesis: [32]byte{1}, Height: 43300, CommitHeight: 50, ActivationHeight: 50, Delay: 1440}
	coin := pstb.SpentOutput{Value: 100000000, Height: 100, PkScript: pstb.FundingScript(c, [48]byte(pub))}
	d, err := pstb.RefundDigest(ctx, tx, coin)
	if err != nil || hex.EncodeToString(d[:]) != "c9d9c8e5c617e501ac90f2448eababd7504081979e294ba9aa7bc79c92a36e82" {
		t.Fatalf("digest %x: %v", d, err)
	}
}

func TestPSTBRefundConsensus(t *testing.T) {
	withPSTBHeight(t, 98, 110)
	net := witnessTestNet
	pk, sk, err := shrincs.GenerateKey(bytes.Repeat([]byte{7}, 48))
	if err != nil {
		t.Fatal(err)
	}
	f, err := pstb.MigrationRoot(pk)
	if err != nil {
		t.Fatal(err)
	}
	c := [32]byte{3}
	prev := [32]byte{9}
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: prev, PrevIdx: 1, Sequence: 300, Witness: [][]byte{frame, pstb.FundingBody(c, pk), {pstb.Control}}}},
		Vout: []wire.TxOut{{Value: 9000000, PkScript: p2mr.ScriptPubKey(f)}}}
	ctx := pstb.Context{Genesis: GenesisWire(net), Height: 411, CommitHeight: 99, ActivationHeight: 110, Delay: 10}
	coin := pstb.SpentOutput{Value: 10000000, Height: 111, PkScript: pstb.FundingScript(c, pk)}
	d, err := pstb.RefundDigest(ctx, tx, coin)
	if err != nil {
		t.Fatal(err)
	}
	signer := &p2mr.SHRINCSSigner{Key: sk}
	tx.Vin[0].Witness[0], err = signer.Sign(d)
	if err != nil {
		t.Fatal(err)
	}
	point := outpointKey(prev, 1)
	funding := PrevOut{Height: coin.Height, Value: coin.Value, PkScript: coin.PkScript}
	view := mapView{point: funding}
	flags := ScriptVerifyP2MR | ScriptVerifyWitness
	if err := VerifyScriptFlagsNet(tx, view, flags, net); err != nil {
		t.Fatal("P2MR compatibility", err)
	}
	flags |= ScriptVerifyPSTB
	check := func(candidate *wire.Tx, h int64) error {
		return VerifyScriptFlagsEnv(candidate, view, flags, net, &PSTBEnv{Height: h})
	}
	if err := check(tx, 410); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("one early %v", err)
	}
	for _, h := range []int64{411, 412, 900} {
		if err := check(tx, h); err != nil {
			t.Fatalf("height %d: %v", h, err)
		}
	}
	if IsPSTBSweep(tx, view) || pstb.CheckFrame(tx) == nil {
		t.Fatal("refund classified as sweep")
	}
	if cost, e := TxVerificationCost(tx, []PrevOut{funding}, flags); e != nil || cost != 750 {
		t.Fatal(cost, e)
	}
	pol := DefaultStandardPolicy()
	pol.P2MR = true
	pol.PSTBFlags = ScriptVerifyPSTBPrepare
	if err := IsWitnessStandard(tx, view, pol); err != nil {
		t.Fatal(err)
	}
	for _, h := range []int64{410, 411} {
		if templateTxAllowed(tx, []PrevOut{funding}, &TemplateTarget{Height: h, Net: net}) != (h == 411) {
			t.Fatal("template age", h)
		}
	}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	for label, mutate := range map[string]func(*wire.Tx){
		"legacy added":    func(x *wire.Tx) { x.Vin = append(x.Vin, wire.TxIn{}) },
		"extra output":    func(x *wire.Tx) { x.Vout = append(x.Vout, x.Vout[0]) },
		"destination":     func(x *wire.Tx) { x.Vout[0].PkScript[2] ^= 1 },
		"amount":          func(x *wire.Tx) { x.Vout[0].Value-- },
		"annex":           func(x *wire.Tx) { x.Vin[0].Witness = append(x.Vin[0].Witness, []byte{0x50}) },
		"truncated":       func(x *wire.Tx) { x.Vin[0].Witness[1] = x.Vin[0].Witness[1][:72] },
		"record in body":  func(x *wire.Tx) { x.Vin[0].Witness[1][12] ^= 1 },
		"key in body":     func(x *wire.Tx) { x.Vin[0].Witness[1][40] ^= 1 },
		"signature":       func(x *wire.Tx) { x.Vin[0].Witness[0][6] ^= 1 },
		"old 4 items":     func(x *wire.Tx) { x.Vin[0].Witness = append([][]byte{pk[:]}, x.Vin[0].Witness...) },
		"locktime":        func(x *wire.Tx) { x.LockTime = 5 }, // signed: changes the txid
		"disable":         func(x *wire.Tx) { x.Vin[0].Sequence |= 1 << 31 },
		"time":            func(x *wire.Tx) { x.Vin[0].Sequence |= 1 << 22 },
		"migration delay": func(x *wire.Tx) { x.Vin[0].Sequence = 10 },
	} {
		x, e := wire.DeserializeTx(bytes.Clone(raw))
		if e != nil {
			t.Fatal(e)
		}
		mutate(x)
		if check(x, 411) == nil {
			t.Fatal("accepted", label)
		}
	}
	// A long preparation window can include a mature refund. H_S must
	// never postpone the independent return path.
	if err := SetRegtestPSTBHeights(99, 500); err != nil {
		t.Fatal(err)
	}
	flags = ScriptFlagsForChain(411, net, nil)
	if err := check(tx, 411); err != nil {
		t.Fatalf("phase-one refund: %v", err)
	}
	if err := check(tx, 410); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("premature phase-one refund: %v", err)
	}
	for _, h := range []int64{98, 112} {
		changed := funding
		changed.Height = h
		view[point] = changed
		if check(tx, 411) == nil {
			t.Fatal("stale funding height", h)
		}
	}
	view[point] = PrevOut{Height: 111, Value: coin.Value, PkScript: p2mr.ScriptPubKey(p2mr.LeafHash(pstb.LeafVersion, pstb.FundingBody(c, pk)[:72]))}
	if check(tx, 411) == nil {
		t.Fatal("refunded legacy commitment")
	}
	delete(view, point)
	if check(tx, 411) == nil {
		t.Fatal("refunded missing or spent commitment")
	}
}
