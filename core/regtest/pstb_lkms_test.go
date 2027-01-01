//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// lkmsInfo reads the wallet-wide summary.
func lkmsSummary(t *testing.T, n *Node) map[string]any {
	t.Helper()
	var info map[string]any
	n.Call(&info, "getlegacymigrationinfo")
	return info["summary"].(map[string]any)
}

// TestPSTBLegacyKeyMigrationSafety runs the wallet checks on a node whose
// wallet holds legacy key A (two coins, vouts 0 and 2 of the fixture).
//
//   - A plan for one coin of A: createpstbsweep and schedulepstbsweeps
//     refuse by default; allow_incomplete signs and is reported.
//   - The node still accepts that consensus-valid sweep by
//     sendrawtransaction and it confirms: the checks are wallet policy.
//   - The key is then known_exposed, and the evidence stays.
//   - A group for the remaining coin is prepared and signed by the
//     wallet, funded, released with preflight, and completes.
func TestPSTBLegacyKeyMigrationSafety(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	fx := newPSTBFixture(t, n)
	if err := n.RPC.Call(nil, "importprivkey", fx.a.WIF, "lkms-a", true); err != nil {
		t.Fatalf("importprivkey: %v", err)
	}
	pubA := hex.EncodeToString(fx.a.PubKey)
	f.WaitFor("wallet sees both coins of A", 30*time.Second, func() bool {
		s := lkmsSummary(t, n)
		return s["total_utxos"] == float64(2) && s["coverage_status"] == "incomplete"
	})

	// A plan for one coin of A only.
	a0 := fx.sweepInputs[:1]
	keys := []string{fx.a.WIF}
	rec := createRecord(t, n, a0, keys, fx.migAddr, nil)
	toHeight(t, n, 130, fx.miner.Address)
	carrier := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{carrier}, BlockOptions{})
	anchor := getAnchor(t, n, TxIDHex(carrier), rec)
	toHeight(t, n, 140, fx.destAddr)

	req, _ := signerInputs(t, keys)
	err := n.RPC.Call(nil, "createpstbsweep", a0, req, anchor["anchor"])
	if err == nil || !strings.Contains(err.Error(), "in no active plan") || !strings.Contains(err.Error(), "may expose the remaining coins") {
		t.Fatalf("incomplete sweep signed by default: %v", err)
	}
	var sweep map[string]any
	n.Call(&sweep, "createpstbsweep", a0, req, anchor["anchor"], map[string]any{"allow_incomplete": true})
	l := sweep["lkms"].(map[string]any)
	if l["override"] != true || l["coverage_status"] != "incomplete" {
		t.Fatalf("override not reported: %v", l)
	}
	raw, id := sweep["hex"].(string), sweep["txid"].(string)
	if err := n.RPC.Call(nil, "schedulepstbsweeps", []string{raw}); err == nil || !strings.Contains(err.Error(), "in no active plan") {
		t.Fatalf("incomplete schedule accepted: %v", err)
	}
	// The node accepts the valid sweep: LKMS never changes consensus or relay.
	if _, err := n.SendRawTransaction(raw); err != nil {
		t.Fatalf("node rejected a valid sweep: %v", err)
	}
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 141, id) {
		t.Fatal("sweep not confirmed")
	}
	f.WaitFor("key A known exposed", 30*time.Second, func() bool {
		return lkmsSummary(t, n)["exposure_status"] == "known_exposed"
	})

	// A group for what is left of A (vout 2): complete coverage.
	var g map[string]any
	n.Call(&g, "preparepstbgroup", fx.migAddr, map[string]any{"keys": []string{pubA}})
	if g["complete"] != true || g["coverage_status"] != "complete" || len(g["batches"].([]any)) != 1 {
		t.Fatalf("group: %v", g)
	}
	gid := g["group_id"].(string)
	batch := g["batches"].([]any)[0].(map[string]any)
	if batch["outpoints"].([]any)[0] != TxIDHex(fx.fund)+":2" {
		t.Fatalf("batch %v", batch)
	}
	if err := n.RPC.Call(nil, "releasepstbgroup", gid); err == nil || !strings.Contains(err.Error(), "batch_unfunded") {
		t.Fatalf("unfunded release: %v", err)
	}
	fund := publishRecord(t, n, 3, fx.miner, batch["funding_script"].(string))
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
	n.Call(&g, "getpstbgroup", gid)
	if g["group_status"] != "awaiting_maturity" || g["release_ready"] != false {
		t.Fatalf("before maturity: %v %v", g["group_status"], g["blocking_reasons"])
	}
	toHeight(t, n, 151, fx.destAddr)
	n.Call(&g, "getpstbgroup", gid)
	if g["group_status"] != "ready" || g["release_ready"] != true {
		t.Fatalf("at maturity: %v %v", g["group_status"], g["blocking_reasons"])
	}
	var dry map[string]any
	n.Call(&dry, "releasepstbgroup", gid, map[string]any{"dry_run": true})
	if dry["would_broadcast"] != true {
		t.Fatalf("dry run: %v", dry)
	}
	var rel map[string]any
	n.Call(&rel, "releasepstbgroup", gid)
	if rel["broadcast"] != true {
		t.Fatalf("release: %v", rel)
	}
	row := rel["batches"].([]any)[0].(map[string]any)
	if row["broadcast"] != true {
		t.Fatalf("batch release: %v", row)
	}
	n.Generate(1, fx.destAddr)
	n.Call(&g, "getpstbgroup", gid)
	if g["group_status"] != "completed" {
		t.Fatalf("after confirmation: %v %v", g["group_status"], g["blocking_reasons"])
	}
	s := lkmsSummary(t, n)
	if s["exposure_status"] != "known_exposed" || s["total_utxos"] != float64(0) {
		t.Fatalf("summary: %v", s)
	}
	var info map[string]any
	n.Call(&info, "getlegacymigrationinfo")
	if info["migration_locks"] != float64(0) {
		t.Fatal("locks left after completion")
	}
}
