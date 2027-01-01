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
	fx, lowFund := newPSTBFixtureWithLowCoin(t, n)
	// Leave one koinu for the parent. The one output pays the migration
	// address, so the migration key also signs the fee-paying child.
	payments := map[string]any{fx.migAddr: 110.00999999}
	const paid = 110*coin + 999999
	rec := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, payments)
	// A second, low-priority sweep for the RPC rejection check.
	low := newLowPrioritySweep(t, n, fx, lowFund)
	toHeight(t, n, 130, fx.miner.Address)
	pub := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub, low.pub}, BlockOptions{})
	anchor := getAnchor(t, n, TxIDHex(pub), rec)["anchor"]
	toHeight(t, n, 140, fx.destAddr)
	sweep := mustSweep(t, n, fx.sweepInputs, payments, fx.sweepWIFs, anchor, nil)
	raw := sweep["hex"].(string)
	parent := decodeTx(t, raw)
	const v = 0
	if len(parent.Vout) != 1 || parent.Vout[0].Value != paid {
		t.Fatal("missing the one output", parent.Vout)
	}
	// The parent alone: refused over P2P (fLimitFree = true); the RPC
	// refusal is checked with a low-priority sweep, because Core's
	// sendrawtransaction (fLimitFree = false) admits this high-priority one.
	expectP2PSweepAloneRejected(t, parent, "parent alone", n)
	expectRPCInsufficientPriority(t, low.sweep(t, n), "low-priority parent alone", n)
	invalid := decodeTx(t, raw)
	invalid.Vin[len(invalid.Vin)-1].Witness[0][10] ^= 1
	// Core createpstbcpfp checks the sweep without its signatures
	// (PrecheckPSTBPackageParent, src/wallet/pstbcpfp.cpp:148-154) and then
	// dry-runs the package with them (pstbcpfp.cpp:249): a bad SHRINCS
	// signature gives node_accepts false and node_reason
	// "parent-invalid:bad-dip-spend" (pstbpackage.cpp ScriptChecks), and
	// nothing is sent.
	var bad map[string]any
	if err := n.RPC.Call(&bad, "createpstbcpfp", TxHex(invalid), v, coin/10); err != nil {
		t.Fatalf("invalid parent signature: %v", err)
	}
	if bad["node_accepts"] != false || bad["node_reason"] != "parent-invalid:bad-dip-spend" || len(n.RawMempool()) != 0 {
		t.Fatalf("invalid parent signature accepted by the node check: %v", bad)
	}
	for _, bad := range []struct {
		index int
		fee   int64
	}{{1, coin / 10}, {2, coin / 10}, {3, coin / 10}, {v, 0}, {v, -1}, {v, 1}, {v, paid}, {v, paid - 1}} {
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
	if len(child.Vin) != 1 || child.Vin[0].PrevHash != parent.TxHash() || child.Vin[0].PrevIdx != uint32(v) || len(child.Vout) != 1 || child.Vout[0].Value != paid-coin/10 || !bytes.Equal(child.Vout[0].PkScript, parent.Vout[v].PkScript) {
		t.Fatal("incorrect child")
	}
	// Only n receives submitpackage. The miner learns both transactions over P2P.
	relay := pstbNode(f)
	relay.Start()
	relayBlocks(t, n, relay)
	miner := pstbNode(f)
	miner.Start()
	relayBlocks(t, n, miner)
	f.ConnectNodes(n, relay)
	f.ConnectNodes(relay, miner)
	f.SyncBlocks(n, relay, miner)
	// The parent alone is refused by every node and relayed by none.
	expectP2PSweepAloneRejected(t, parent, "parent alone", n, relay, miner)
	var result map[string]any
	n.Call(&result, "submitpackage", res.Package)
	if result["package_msg"] != "success" {
		t.Fatal(result)
	}
	waitMempool(t, f, relay, TxIDHex(parent), true)
	waitMempool(t, f, relay, TxIDHex(child), true)
	waitMempool(t, f, miner, TxIDHex(parent), true)
	waitMempool(t, f, miner, TxIDHex(child), true)
	t.Logf("remote miner received parent and child via P2P, package %d koinu / %d vB", res.Total, res.Size)
	miner.Generate(1, fx.destAddr)
	f.SyncBlocks(n, relay, miner)
	if !inBlock(t, n, 141, TxIDHex(parent)) || !inBlock(t, n, 141, TxIDHex(child)) {
		t.Fatal("pair not mined")
	}
	if err := n.RPC.Call(nil, "createpstbcpfp", raw, v, coin/10); err == nil {
		t.Fatal("accepted confirmed parent")
	}
}
