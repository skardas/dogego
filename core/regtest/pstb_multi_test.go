//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/wire"
)

// multiPlan is one record of the same-key tests: its legacy coins and keys.
type multiPlan struct {
	inputs []map[string]any
	wifs   []string
	rec    map[string]any
}

// fundCommitments pays several commitment outputs from one sponsor coin
// (slot 2, 3 or 4 of fundSponsors). The last output is change.
func fundCommitments(t *testing.T, n *Node, slot int64, outs []Output) *wire.Tx {
	t.Helper()
	i := uint32(slot - 2)
	sponsor := mustKey(t, "C", 901+int(i))
	prev := Prev{OutPoint: OutPoint{TxID: blockAt(t, n, 113).Tx[1], Vout: i}, Value: 10 * coin, PkScript: sponsor.PkScript()}
	var total int64
	for _, o := range outs {
		total += o.Value
	}
	outs = append(outs, Output{Value: 10*coin - total - coin/100, PkScript: sponsor.PkScript()})
	return spendP2MR(t, []Prev{prev}, []*P2MRKey{sponsor}, outs)
}

func commitmentOut(t *testing.T, rec map[string]any, value int64) Output {
	t.Helper()
	spk, err := hex.DecodeString(rec["scriptPubKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return Output{Value: value, PkScript: spk}
}

// statefulNext reads the saved next stateful position of addr from the
// node's key file.
func statefulNext(t *testing.T, n *Node, addr string) uint64 {
	t.Helper()
	spk, err := chain.P2MRScriptFromAddress(chain.Regtest, addr)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := p2mr.ParseScriptPubKey(spk)
	b, err := os.ReadFile(filepath.Join(n.ChainDir(), "p2mr_wallet.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Entries []struct {
			Root string `json:"root"`
			Keys []struct {
				Next uint64 `json:"next"`
			} `json:"keys"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.Entries {
		if e.Root == hex.EncodeToString(root[:]) {
			return e.Keys[0].Next
		}
	}
	t.Fatal("key not in the node wallet")
	return 0
}

// pstbFundingRow returns the listpstbrecords row of one funding.
func pstbFundingRow(t *testing.T, n *Node, rec map[string]any, txid string, vout int) (map[string]any, map[string]any) {
	t.Helper()
	var rows []map[string]any
	n.Call(&rows, "listpstbrecords")
	for _, r := range rows {
		if r["record"] != rec["record"] {
			continue
		}
		for _, f := range r["fundings"].([]any) {
			f := f.(map[string]any)
			if f["txid"] == txid && f["vout"] == float64(vout) {
				return r, f
			}
		}
		t.Fatalf("funding %s:%d missing in %v", txid, vout, r["fundings"])
	}
	t.Fatalf("record %v not listed", rec["record"])
	return nil, nil
}

func expectFunding(t *testing.T, n *Node, rec map[string]any, txid string, vout int, status string, fields map[string]any) map[string]any {
	t.Helper()
	row, f := pstbFundingRow(t, n, rec, txid, vout)
	if !strings.HasPrefix(f["status"].(string), status) {
		t.Fatalf("funding %s:%d status %q, want %q", txid, vout, f["status"], status)
	}
	for k, v := range fields {
		if f[k] != v {
			t.Fatalf("funding %s:%d %s = %v, want %v", txid, vout, k, f[k], v)
		}
	}
	return row
}

// TestPSTBMultiSameKey uses one stateful migration key for many commitments:
// the same template funded three times at two heights, another template on
// the same coins, a template on other coins with the same output value, and
// overlapping coin sets. A stateless key covers the same coins once more.
// Each sweep has its own release signature. Spending one commitment leaves
// the others refundable, each at its own height.
func TestPSTBMultiSameKey(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	miner := DeterministicKey(1)
	generatePSTBFunding(n, miner.Address)
	keys := []*Key{DeterministicKey(31), DeterministicKey(32), DeterministicKey(33), DeterministicKey(34)}
	var outs []Output
	for _, k := range []*Key{keys[0], keys[1], keys[2], keys[3], keys[0]} {
		outs = append(outs, Output{Value: 10 * coin, PkScript: k.PkScript()})
	}
	legacy := fundOutputs(t, n, 1, miner, outs)
	mineOK(t, n, []*wire.Tx{legacy}, BlockOptions{})
	lid := TxIDHex(legacy)
	plan := func(vouts ...int) multiPlan {
		var p multiPlan
		seen := map[string]bool{}
		for _, v := range vouts {
			p.inputs = append(p.inputs, outRef(lid, uint32(v)))
			w := []*Key{keys[0], keys[1], keys[2], keys[3], keys[0]}[v].WIF
			if !seen[w] {
				p.wifs = append(p.wifs, w)
				seen[w] = true
			}
		}
		return p
	}
	prepareP2MR(t, n, miner)
	mig := newP2MRAddr(t, n, "B", true)
	migStateless := newP2MRAddr(t, n, "B", false)
	dest := newP2MRAddr(t, n, "D", false)
	activateMigration(t, n, miner, dest) // 130

	// The stateful option must match the key. A record never moves the
	// stateful position.
	req, _ := signerInputs(t, []string{keys[0].WIF})
	req["stateful"] = false
	if err := n.RPC.Call(nil, "createpstbrecord", []map[string]any{outRef(lid, 0)}, req, mig); err == nil || !strings.Contains(err.Error(), "stateful") {
		t.Fatalf("mismatched stateful option: %v", err)
	}
	a, a2, b, cd, de, s := plan(0), plan(0), plan(1), plan(2, 3), plan(3, 4), plan(1)
	a.rec = createRecord(t, n, a.inputs, a.wifs, mig, nil)                         // coin 0, 10 DOGE
	again := createRecord(t, n, a.inputs, a.wifs, mig, nil)                        // same template
	a2.rec = createRecord(t, n, a2.inputs, a2.wifs, mig, map[string]any{"": 9.99}) // same coin, other template
	b.rec = createRecord(t, n, b.inputs, b.wifs, mig, nil)                         // other coin, same value
	cd.rec = createRecord(t, n, cd.inputs, cd.wifs, mig, nil)                      // coins 2, 3
	de.rec = createRecord(t, n, de.inputs, de.wifs, mig, map[string]any{"": 19.5}) // coins 3, 4: overlap on 3
	s.rec = createRecord(t, n, s.inputs, s.wifs, migStateless, nil)                // coin 1 again, stateless key
	if again["record"] != a.rec["record"] || a.rec["migration_stateful"] != true || s.rec["migration_stateful"] != false {
		t.Fatalf("records %v %v", again["record"], a.rec["record"])
	}
	if a.rec["output_koinu"] != b.rec["output_koinu"] || a.rec["pq_key"] != b.rec["pq_key"] || a.rec["record"] == b.rec["record"] {
		t.Fatal("expected two templates of one key with the same output value")
	}
	if statefulNext(t, n, mig) != 0 {
		t.Fatal("records moved the stateful position")
	}

	// One sponsor transaction funds seven commitments; a later one funds
	// the first template a third time.
	f1 := fundCommitments(t, n, 2, []Output{
		commitmentOut(t, a.rec, coin/100),  // 0: A
		commitmentOut(t, a.rec, 3*coin/2),  // 1: A again, larger
		commitmentOut(t, a2.rec, 3*coin/2), // 2: A2
		commitmentOut(t, b.rec, coin/100),  // 3: B
		commitmentOut(t, cd.rec, coin/100), // 4: CD
		commitmentOut(t, de.rec, 3*coin/2), // 5: DE
		commitmentOut(t, s.rec, coin/100),  // 6: S (stateless)
	})
	mineOK(t, n, []*wire.Tx{f1}, BlockOptions{}) // 131
	toHeight(t, n, 133, dest)
	f2 := fundCommitments(t, n, 3, []Output{commitmentOut(t, a.rec, 3*coin/2)})
	mineOK(t, n, []*wire.Tx{f2}, BlockOptions{}) // 134
	id1, id2 := TxIDHex(f1), TxIDHex(f2)
	anchor := func(p multiPlan, txid string, vout int) map[string]any {
		return map[string]any{"txid": txid, "vout": vout, "record": p.rec["record"]}
	}
	// listpstbrecords finds every funding, each with its own heights.
	expectFunding(t, n, a.rec, id1, 0, "waiting: sweep from height 141", map[string]any{"amount": float64(coin / 100), "confirmation_height": float64(131), "maturity_height": float64(141), "refund_height": float64(431)})
	expectFunding(t, n, a.rec, id1, 1, "waiting", map[string]any{"amount": float64(3 * coin / 2)})
	expectFunding(t, n, a.rec, id2, 0, "waiting: sweep from height 144", map[string]any{"confirmation_height": float64(134), "maturity_height": float64(144), "refund_height": float64(434)})
	if row := expectFunding(t, n, a.rec, id1, 0, "waiting", nil); len(row["fundings"].([]any)) != 3 || row["status"] != "legacy_unspent" {
		t.Fatalf("record A row %v", row)
	}

	// Sign every sweep before maturity (offline). Each one takes one
	// stateful position; the stateless key takes none.
	sign := func(p multiPlan, txid string, vout int) map[string]any {
		t.Helper()
		return mustSweep(t, n, p.inputs, nil, p.wifs, anchor(p, txid, vout), nil)
	}
	sA, sA1, sA2, sB, sCD, sDE, sS := sign(a, id1, 0), sign(a, id1, 1), sign(a2, id1, 2), sign(b, id1, 3), sign(cd, id1, 4), sign(de, id1, 5), sign(s, id1, 6)
	if got := statefulNext(t, n, mig); got != 6 {
		t.Fatalf("6 stateful sweeps used %d positions", got)
	}
	if sS["signature"] != "stateless" || sA["signature"] != "stateful" {
		t.Fatal("signature modes", sS["signature"], sA["signature"])
	}
	// Asking again for the same funding sends the same bytes.
	if re := sign(a, id1, 0); re["hex"] != sA["hex"] || re["reused_signature"] != true || statefulNext(t, n, mig) != 6 {
		t.Fatal("repeat sweep used a new position")
	}
	if _, err := createSweep(t, n, a.inputs, nil, a.wifs, anchor(a, id2, 0), nil); err != nil {
		t.Fatalf("offline sweep of the later funding: %v", err)
	}
	if statefulNext(t, n, mig) != 7 {
		t.Fatal("third funding position")
	}
	sigs := map[string]bool{}
	for _, sw := range []map[string]any{sA, sA1, sA2, sB, sCD, sDE, sS} {
		sig := string(releaseWitness(t, sw))
		if sigs[sig] {
			t.Fatal("two sweeps share a release signature")
		}
		sigs[sig] = true
	}

	// The scheduler never holds two sweeps of the same coins.
	var job map[string]any
	n.Call(&job, "schedulepstbsweeps", []string{sA["hex"].(string)})
	for _, raws := range [][]string{{sA1["hex"].(string)}, {sA2["hex"].(string)}, {sB["hex"].(string), sS["hex"].(string)}} {
		if err := n.RPC.Call(nil, "schedulepstbsweeps", raws); err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("conflicting schedule accepted: %v", err)
		}
	}
	n.Call(nil, "cancelpstbschedule", job["id"])

	toHeight(t, n, 140, dest) // next block 141: fundings from 131 qualify
	sendExpectErr(t, n, mustSweepHex(t, n, a, anchor(a, id2, 0)), "non-BIP68-final", "funding from 134 at 141")
	// Substitution: each release signature fits only its own sweep.
	for _, pair := range [][2]map[string]any{{sA, sA1}, {sA1, sA}, {sA, sA2}, {sB, sA}, {sA, sB}, {sCD, sDE}} {
		bad := decodeTx(t, pair[1]["hex"].(string))
		bad.Vin[len(bad.Vin)-1].Witness[0] = releaseWitness(t, pair[0])
		// Core: dip::Check with signatures fails first, "bad-dip-spend".
		sendExpectErr(t, n, TxHex(bad), "bad-dip-spend", "substituted release signature")
	}
	// Merge: the signed inputs of A and B (same key, same value) with one
	// output and A's commitment.
	ta, tb := decodeTx(t, sA["hex"].(string)), decodeTx(t, sB["hex"].(string))
	merged := &wire.Tx{Version: 2, LockTime: ta.LockTime, Vin: []wire.TxIn{ta.Vin[0], tb.Vin[0], ta.Vin[1]}, Vout: ta.Vout}
	// Core: dip::Check with signatures fails first, "bad-dip-spend".
	sendExpectErr(t, n, TxHex(merged), "bad-dip-spend", "merged legacy inputs")

	// Confirm A, B and CD. B and S spend the same coin with the same fee:
	// the second one is a conflict.
	idA, err := n.SendRawTransaction(sA["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	idB, err := n.SendRawTransaction(sB["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sendExpectErr(t, n, sS["hex"].(string), "insufficient fee", "conflicting sweep of coin 1")
	idCD, err := n.SendRawTransaction(sCD["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	expectFunding(t, n, a.rec, id1, 0, "sweep_pending", nil)
	n.Generate(1, dest) // 141
	for _, id := range []string{idA, idB, idCD} {
		if !inBlock(t, n, 141, id) {
			t.Fatal("sweep not mined", id)
		}
	}
	for _, sw := range []map[string]any{sA1, sA2, sDE, sS} {
		sendExpectErr(t, n, sw["hex"].(string), "bad-txns-inputs-spent", "sweep of spent coins")
	}
	expectFunding(t, n, a.rec, id1, 0, "swept", map[string]any{"sweep_txid": idA})
	expectFunding(t, n, a.rec, id1, 1, "waiting: refund from height 431", map[string]any{"can_sweep": false})
	expectFunding(t, n, a.rec, id2, 0, "waiting: refund from height 434", nil)
	if row := expectFunding(t, n, a2.rec, id1, 2, "waiting: refund", nil); row["status"] != "legacy_spent" {
		t.Fatalf("A2 row %v", row)
	}
	if row := expectFunding(t, n, de.rec, id1, 5, "waiting: refund", nil); row["status"] != "legacy_partly_spent" || row["legacy_unspent"] != float64(1) {
		t.Fatalf("DE row %v", row)
	}

	// Reorg: the sweeps return to the pool and the fundings can be swept
	// again; after the block comes back the state is the same as before.
	tip := n.BestBlockHash()
	n.Call(nil, "invalidateblock", tip)
	waitMempool(t, f, n, idA, true)
	if row := expectFunding(t, n, a.rec, id1, 0, "sweep_pending", nil); row["status"] != "legacy_unspent" {
		t.Fatalf("A row after reorg %v", row)
	}
	n.Call(nil, "reconsiderblock", tip)
	f.WaitFor("tip restored", DefaultTimeout, func() bool { return n.BestBlockHash() == tip })
	expectFunding(t, n, a.rec, id1, 0, "swept", nil)

	// Restart: records, fundings and saved signatures stay.
	n.Restart()
	f.WaitFor("chainstate restored", DefaultTimeout, func() bool { return n.BestBlockHash() == tip && getTxOut(t, n, id1, 1, false) != nil })
	if _, fr := pstbFundingRow(t, n, a.rec, id1, 1); fr["has_release_signature"] != true || fr["sweep_txid"] != sA1["txid"] {
		t.Fatalf("funding after restart %v", fr)
	}

	// Independent refunds: 431 for the fundings from 131, 434 for 134.
	toHeight(t, n, 429, dest)
	if err := n.RPC.Call(nil, "createpstbrefund", anchor(a, id1, 1), coin/50); err == nil {
		t.Fatal("refund at 430")
	}
	n.Generate(1, dest) // 430, next 431
	var refunds []string
	for _, ref := range []map[string]any{anchor(a, id1, 1), anchor(a2, id1, 2), anchor(de, id1, 5)} {
		var r map[string]any
		n.Call(&r, "createpstbrefund", ref, coin/50)
		id, err := n.SendRawTransaction(r["hex"].(string))
		if err != nil {
			t.Fatalf("refund %v: %v", ref, err)
		}
		refunds = append(refunds, id)
	}
	if err := n.RPC.Call(nil, "createpstbrefund", anchor(a, id2, 0), coin/50); err == nil {
		t.Fatal("refund of the later funding at 431")
	}
	n.Generate(1, dest) // 431
	for _, id := range refunds {
		if !inBlock(t, n, 431, id) {
			t.Fatal("refund not mined")
		}
	}
	expectFunding(t, n, a.rec, id1, 1, "refunded", map[string]any{"refund_txid": refunds[0]})
	expectFunding(t, n, a2.rec, id1, 2, "refunded", nil)
	toHeight(t, n, 433, dest)
	var r map[string]any
	n.Call(&r, "createpstbrefund", anchor(a, id2, 0), coin/50)
	rid, err := n.SendRawTransaction(r["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	n.Generate(1, dest)
	if !inBlock(t, n, 434, rid) {
		t.Fatal("later refund not mined")
	}
	expectFunding(t, n, a.rec, id2, 0, "refunded", nil)
	// Refunds are stateless: the stateful key used 7 positions in total.
	if got := statefulNext(t, n, mig); got != 7 {
		t.Fatalf("stateful positions %d", got)
	}
}

func mustSweepHex(t *testing.T, n *Node, p multiPlan, anchor map[string]any) string {
	t.Helper()
	return mustSweep(t, n, p.inputs, nil, p.wifs, anchor, nil)["hex"].(string)
}

func releaseWitness(t *testing.T, sweep map[string]any) []byte {
	t.Helper()
	tx := decodeTx(t, sweep["hex"].(string))
	return tx.Vin[len(tx.Vin)-1].Witness[0]
}
