//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"testing"

	"dogego/wire"
)

func TestPSTBCPFP(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	fx := newPSTBFixture(t, n)
	// Leave one koinu for the parent. Only the change belongs to this node.
	payments := map[string]any{fx.kP2MR.Address(): 109.00999999, fx.destAddr: 1.0}
	rec := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, payments)
	toHeight(t, n, 130, fx.miner.Address)
	pub := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub}, BlockOptions{})
	anchor := getAnchor(t, n, TxIDHex(pub), rec)["anchor"]
	toHeight(t, n, 140, fx.destAddr)
	sweep := mustSweep(t, n, fx.sweepInputs, payments, fx.sweepWIFs, anchor, nil)
	raw := sweep["hex"].(string)
	parent := decodeTx(t, raw)
	v := 0
	if parent.Vout[0].Value != coin {
		v = 1
	}
	sendExpectErr(t, n, raw, "min fee", "parent alone")
	invalid := decodeTx(t, raw)
	invalid.Vin[len(invalid.Vin)-1].Witness[1][10] ^= 1
	if err := n.RPC.Call(nil, "createpstbcpfp", TxHex(invalid), v, coin/10); err == nil {
		t.Fatal("accepted invalid parent signature")
	}
	for _, bad := range []struct {
		index int
		fee   int64
	}{{1 - v, coin / 10}, {2, coin / 10}, {3, coin / 10}, {v, 0}, {v, -1}, {v, 1}, {v, coin}, {v, coin - 1}} {
		if err := n.RPC.Call(nil, "createpstbcpfp", raw, bad.index, bad.fee); err == nil {
			t.Fatalf("accepted invalid selection %+v", bad)
		}
	}
	var res struct {
		Package []string `json:"package"`
		Total   int64    `json:"package_fee_koinu"`
		Size    int      `json:"package_vsize"`
	}
	n.Call(&res, "createpstbcpfp", raw, v, coin/10)
	if len(res.Package) != 2 || res.Package[0] != raw || res.Total != coin/10+1 || res.Size <= 0 || len(n.RawMempool()) != 0 {
		t.Fatal("invalid package or unexpected broadcast")
	}
	child := decodeTx(t, res.Package[1])
	if len(child.Vin) != 1 || child.Vin[0].PrevHash != parent.TxHash() || child.Vin[0].PrevIdx != uint32(v) || len(child.Vout) != 1 || child.Vout[0].Value != coin-coin/10 || !bytes.Equal(child.Vout[0].PkScript, parent.Vout[v].PkScript) {
		t.Fatal("incorrect child")
	}
	var result map[string]any
	n.Call(&result, "submitpackage", res.Package)
	if result["package_msg"] != "success" {
		t.Fatal(result)
	}
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 141, TxIDHex(parent)) || !inBlock(t, n, 141, TxIDHex(child)) {
		t.Fatal("pair not mined")
	}
	if err := n.RPC.Call(nil, "createpstbcpfp", raw, v, coin/10); err == nil {
		t.Fatal("accepted confirmed parent")
	}
}
