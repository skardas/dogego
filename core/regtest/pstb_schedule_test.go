//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// gettxout can find the old funding coin through the index while the
// chainstate snapshot is still loading. Wait for the pre-restart tip.
func restartScheduleNode(t *testing.T, f *Framework, n *Node, fx *pstbFixture, extra ...string) {
	t.Helper()
	tip := n.BestBlockHash()
	n.Restart(extra...)
	f.WaitFor("schedule chainstate restored at "+tip, DefaultTimeout, func() bool {
		var stats utxoStats
		if n.RPC.Call(&stats, "gettxoutsetinfo") != nil || stats.BestBlock != tip || stats.TxOuts == 0 {
			return false
		}
		var out txOutInfo
		return n.RPC.Call(&out, "gettxout", TxIDHex(fx.fund), 0, false) == nil && out.Value == 60
	})
}

func waitSchedule(t *testing.T, f *Framework, n *Node, status string) {
	t.Helper()
	f.WaitFor("PSTB schedule: "+status, 15*time.Second, func() bool {
		var rows []map[string]any
		n.Call(&rows, "listpstbschedules")
		if len(rows) != 1 {
			return false
		}
		if _, ok := rows[0]["hex"]; ok {
			t.Fatal("signed bytes in status")
		}
		return strings.HasPrefix(rows[0]["status"].(string), status)
	})
}

// C2 uses a separate migration key and the same test legacy key. The test
// assumes disclosure at broadcast; it does not simulate key recovery.
func TestPSTBScheduledSweepRival(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	fx := newPSTBFixture(t, n)
	a := fx.sweepInputs[:1]
	keys := []string{fx.a.WIF}
	c1 := createRecord(t, n, a, keys, fx.migAddr, map[string]any{fx.destAddr: 59.9})
	toHeight(t, n, 130, fx.miner.Address)
	carrier := publishRecord(t, n, 2, fx.miner, c1["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{carrier}, BlockOptions{})
	anchor := getAnchor(t, n, TxIDHex(carrier), c1)
	owner := mustSweep(t, n, a, map[string]any{fx.destAddr: 59.9}, keys, anchor["anchor"], nil)
	raw, id := owner["hex"].(string), owner["txid"].(string)
	var job map[string]any
	n.Call(&job, "schedulepstbsweeps", []string{raw})
	if job["id"] != id || job["first_height"] != float64(141) {
		t.Fatalf("job %v", job)
	}
	if err := n.RPC.Call(nil, "schedulepstbsweeps", []string{raw}); err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Fatalf("duplicate schedule: %v", err)
	}
	toHeight(t, n, 139, fx.destAddr)
	restartScheduleNode(t, f, n, fx)
	waitSchedule(t, f, n, "waiting for maturity")
	if inMempool(t, n, id) {
		t.Fatal("premature broadcast")
	}
	peer := pstbNode(f)
	peer.Start()
	relayBlocks(t, n, peer)
	f.ConnectNodes(n, peer)
	peer.Generate(1, fx.destAddr)
	f.SyncBlocks(n, peer)
	waitMempool(t, f, n, id, true)
	waitMempool(t, f, peer, id, true)
	var got string
	peer.Call(&got, "getrawtransaction", id, false)
	if got != raw {
		t.Fatal("scheduled sweep changed")
	}
	// Only now does the rival create C2. Fund the carrier independently.
	rivalDest := newP2MRAddr(t, peer, "D", false)
	c2 := createRecord(t, peer, a, keys, newP2MRAddr(t, peer, "B", false), map[string]any{rivalDest: 59.8})
	if c1["record"] == c2["record"] {
		t.Fatal("identical commitments")
	}
	rival := fundOutputsP2MR(t, peer, fx, c2["scriptPubKey"].(string))
	peer.Generate(1, fx.destAddr)
	f.SyncBlocks(n, peer)
	if !inBlock(t, n, 141, id) || !inBlock(t, n, 141, rival) {
		t.Fatal("expected owner sweep and C2 in block 141")
	}
	waitSchedule(t, f, n, "confirmed")
	p2 := getAnchor(t, peer, rival, c2)
	if p2["csv_height"] != float64(151) {
		t.Fatal(p2)
	}
	toHeight(t, peer, 150, fx.destAddr)
	f.SyncBlocks(n, peer)
	if getTxOut(t, n, TxIDHex(fx.fund), 0, false) != nil {
		t.Fatal("A still available")
	}
	if out := getTxOut(t, n, id, len(a), false); out == nil || out.Value != 59.9 {
		t.Fatalf("owner output %v", out)
	}
	_, err := createSweep(t, peer, a, map[string]any{rivalDest: 59.8}, keys, p2["anchor"], nil)
	if err == nil || !strings.Contains(err.Error(), "not an unspent confirmed coin") {
		t.Fatalf("C2 at maturity: %v", err)
	}
	t.Logf("C1 at 131, automatic sweep and C2 at 141, C2 for block 151: %v", err)
}

func TestPSTBScheduledGroup(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	fx := newPSTBFixture(t, n)
	toHeight(t, n, 130, fx.miner.Address)
	var raws, ids []string
	for i, vout := range []int{0, 2} {
		inputs := fx.sweepInputs[vout : vout+1]
		keys := []string{fx.a.WIF}
		rec := createRecord(t, n, inputs, keys, newP2MRAddr(t, n, "B", false), map[string]any{fx.destAddr: []float64{59.9, 9.9}[i]})
		carrier := publishRecord(t, n, int64(2+i), fx.miner, rec["scriptPubKey"].(string))
		mineOK(t, n, []*wire.Tx{carrier}, BlockOptions{})
		p := getAnchor(t, n, TxIDHex(carrier), rec)
		sweep := mustSweep(t, n, inputs, map[string]any{fx.destAddr: []float64{59.9, 9.9}[i]}, keys, p["anchor"], nil)
		raws = append(raws, sweep["hex"].(string))
		ids = append(ids, sweep["txid"].(string))
	}
	var job map[string]any
	n.Call(&job, "schedulepstbsweeps", raws[:1])
	if err := n.RPC.Call(nil, "schedulepstbsweeps", raws[1:]); err == nil || !strings.Contains(err.Error(), "sharing a legacy key") {
		t.Fatalf("split schedules: %v", err)
	}
	n.Call(nil, "cancelpstbschedule", ids[0])
	n.Call(&job, "schedulepstbsweeps", raws)
	if job["first_height"] != float64(142) {
		t.Fatal(job)
	}
	toHeight(t, n, 140, fx.destAddr)
	waitSchedule(t, f, n, "waiting for maturity")
	if inMempool(t, n, ids[0]) {
		t.Fatal("first key revealed before group maturity")
	}
	restartScheduleNode(t, f, n, fx, "-walletbroadcast=0")
	n.Generate(1, fx.destAddr)
	waitSchedule(t, f, n, "broadcast disabled")
	for _, id := range ids {
		if inMempool(t, n, id) {
			t.Fatal("broadcast disabled")
		}
	}
	n.Call(nil, "cancelpstbschedule", ids[0])
	restartScheduleNode(t, f, n, fx)
	var rows []any
	n.Call(&rows, "listpstbschedules")
	if len(rows) != 0 {
		t.Fatal("cancellation lost")
	}
	n.Call(&job, "schedulepstbsweeps", raws)
	for _, id := range ids {
		waitMempool(t, f, n, id, true)
	}
	n.Generate(1, fx.destAddr)
	for _, id := range ids {
		if !inBlock(t, n, 142, id) {
			t.Fatal("missing sweep", id)
		}
	}
}

// An anchor from a discarded block must not release the signed transaction
// even after the original maturity height is reached on the new branch.
func TestPSTBScheduledStaleAnchor(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	fx := newPSTBFixture(t, n)
	rec := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9})
	toHeight(t, n, 130, fx.miner.Address)
	carrier := publishRecord(t, n, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{carrier}, BlockOptions{})
	p := getAnchor(t, n, TxIDHex(carrier), rec)
	sw := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, p["anchor"], nil)
	raw := sw["hex"].(string)
	bad := decodeTx(t, raw)
	bad.Vout[len(bad.Vout)-1].Value--
	if err := n.RPC.Call(nil, "schedulepstbsweeps", []string{TxHex(bad)}); err == nil {
		t.Fatal("invalid sweep scheduled")
	}
	n.Call(nil, "schedulepstbsweeps", []string{raw})
	n.Call(nil, "invalidateblock", n.BestBlockHash())
	f.WaitFor("record disconnected", DefaultTimeout, func() bool { return n.BlockCount() == 130 })
	for h := 131; h <= 140; h++ {
		mineOK(t, n, nil, BlockOptions{})
	}
	waitSchedule(t, f, n, "blocked:")
	var rows []map[string]any
	n.Call(&rows, "listpstbschedules")
	if len(rows) != 1 {
		t.Fatal("missing blocked schedule", rows)
	}
	if first, ok := rows[0]["first_height"]; !ok || first != nil {
		t.Fatal("reported maturity for a disconnected commitment", rows)
	}
	if inMempool(t, n, sw["txid"].(string)) {
		t.Fatal("stale anchor relayed")
	}
	if getTxOut(t, n, TxIDHex(fx.fund), 0, false) == nil {
		t.Fatal("funding coin missing")
	}
}
