//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// lkmsWalletFiles are the wallet files a backup copies: the wallet, the
// P2MR keys, the PSTB records and the LKMS state. The SHRINCS guard
// directory is not part of a backup: it stays shared on this machine.
var lkmsWalletFiles = []string{"wallet.json", "p2mr_wallet.json", "pstb_wallet_records.json", "pstb_wallet_lkms.json"}

type lkmsDiskBatch struct {
	BatchID   string   `json:"batch_id"`
	PlanID    string   `json:"plan_id"`
	Outpoints []string `json:"outpoints"`
	SweepHex  string   `json:"sweep_hex"`
	Legacy    int64    `json:"legacy_total"`
	SweepTxid string   `json:"sweep_txid"`
	Released  bool     `json:"released"`
}

type lkmsDiskGroup struct {
	GroupID   string          `json:"group_id"`
	Cancelled bool            `json:"cancelled"`
	Plans     []string        `json:"plans"`
	Batches   []lkmsDiskBatch `json:"batches"`
}

type lkmsDisk struct {
	Groups   []lkmsDiskGroup            `json:"groups"`
	Locks    map[string][]string        `json:"migration_locks"`
	Exposure map[string]json.RawMessage `json:"exposure"`
	Pending  []string                   `json:"pending_plans"`
}

// lkmsFindFile returns the path of a wallet file under the node datadir.
func lkmsFindFile(t *testing.T, n *Node, name string) string {
	t.Helper()
	var found string
	_ = filepath.WalkDir(n.DataDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == name && found == "" {
			found = p
		}
		return nil
	})
	return found
}

func lkmsReadDisk(t *testing.T, n *Node) lkmsDisk {
	t.Helper()
	var d lkmsDisk
	p := lkmsFindFile(t, n, "pstb_wallet_lkms.json")
	if p == "" {
		return d
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatalf("lkms file: %v", err)
	}
	return d
}

func (d lkmsDisk) group(id string) lkmsDiskGroup {
	for _, g := range d.Groups {
		if g.GroupID == id {
			return g
		}
	}
	return lkmsDiskGroup{}
}

// lkmsRecordCoins counts, for each legacy outpoint, the records in the
// record file whose signed T0 spends it.
func lkmsRecordCoins(t *testing.T, n *Node) (map[string]int, int) {
	t.Helper()
	var f struct {
		Records []struct {
			Base string `json:"signed_base"`
		} `json:"records"`
	}
	p := lkmsFindFile(t, n, "pstb_wallet_records.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range f.Records {
		tx := decodeTx(t, r.Base)
		for _, in := range tx.Vin {
			var id [32]byte
			for i := range id {
				id[i] = in.PrevHash[31-i]
			}
			out[fmt.Sprintf("%x:%d", id, in.PrevIdx)]++
		}
	}
	return out, len(f.Records)
}

// lkmsGuardPositions counts the SHRINCS positions reserved in the shared
// guard directory (one sub directory per used position).
func lkmsGuardPositions(t *testing.T, f *Framework) int {
	t.Helper()
	root := filepath.Join(f.Root, "shrincs-reservations")
	keys, _ := os.ReadDir(root)
	count := 0
	for _, k := range keys {
		if !k.IsDir() {
			continue
		}
		pos, _ := os.ReadDir(filepath.Join(root, k.Name()))
		for _, p := range pos {
			if p.IsDir() {
				count++
			}
		}
	}
	return count
}

// lkmsWaitDead waits until the node process has gone (it killed itself).
func lkmsWaitDead(t *testing.T, n *Node) {
	t.Helper()
	select {
	case <-n.exited:
	case <-time.After(DefaultTimeout):
		t.Fatalf("node%d did not stop at the crash point", n.Index)
	}
	n.cmd = nil
	if n.logFile != nil {
		n.logFile.Close()
		n.logFile = nil
	}
}

// lkmsStartAtTip starts the node and waits for the chainstate at tip.
func lkmsStartAtTip(t *testing.T, f *Framework, n *Node, tip string, extra ...string) {
	t.Helper()
	n.Start(extra...)
	f.WaitFor(fmt.Sprintf("node%d chainstate at %s", n.Index, tip), DefaultTimeout, func() bool {
		var stats utxoStats
		return n.RPC.Call(&stats, "gettxoutsetinfo") == nil && stats.BestBlock == tip && stats.TxOuts > 0
	})
}

// lkmsRestartWithCrash restarts the node with DOGEGO_LKMS_CRASH_AT set, so
// the node kills itself (SIGKILL) at that point of the next LKMS call.
func lkmsRestartWithCrash(t *testing.T, f *Framework, n *Node, point string) {
	t.Helper()
	tip := n.BestBlockHash()
	n.Stop()
	os.Setenv("DOGEGO_LKMS_CRASH_AT", point)
	defer os.Unsetenv("DOGEGO_LKMS_CRASH_AT")
	lkmsStartAtTip(t, f, n, tip)
}

// lkmsBackup stops the node, copies its wallet files and starts it again.
func lkmsBackup(t *testing.T, f *Framework, n *Node) map[string][]byte {
	t.Helper()
	tip := n.BestBlockHash()
	n.Stop()
	out := map[string][]byte{}
	for _, name := range lkmsWalletFiles {
		p := lkmsFindFile(t, n, name)
		if p == "" {
			t.Fatalf("backup: %s not found", name)
		}
		rel, _ := filepath.Rel(n.DataDir, p)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[rel] = b
	}
	lkmsStartAtTip(t, f, n, tip)
	return out
}

// lkmsRestoreNode makes a node with a fresh datadir that holds only the
// backed up wallet files.
func lkmsRestoreNode(t *testing.T, f *Framework, backup map[string][]byte) *Node {
	t.Helper()
	n := pstbNode(f)
	n.Opts.Wallet = true
	for rel, b := range backup {
		p := filepath.Join(n.DataDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

func lkmsGroup(t *testing.T, n *Node, id string) map[string]any {
	t.Helper()
	var g map[string]any
	n.Call(&g, "getpstbgroup", id)
	return g
}

func lkmsBatches(g map[string]any) []map[string]any {
	var out []map[string]any
	for _, b := range g["batches"].([]any) {
		out = append(out, b.(map[string]any))
	}
	return out
}

func lkmsInfo(t *testing.T, n *Node) map[string]any {
	t.Helper()
	var info map[string]any
	n.Call(&info, "getlegacymigrationinfo")
	return info
}

func lkmsRaw(t *testing.T, n *Node, txid string) string {
	t.Helper()
	var raw string
	n.Call(&raw, "getrawtransaction", txid, false)
	return raw
}

func lkmsHasReason(g map[string]any, reason string) bool {
	for _, r := range g["blocking_reasons"].([]any) {
		if r == reason {
			return true
		}
	}
	return false
}

func lkmsExposure(g map[string]any) any {
	return g["summary"].(map[string]any)["exposure_status"]
}

// lkmsFundFrom spends output 1 (the change) of an earlier sponsor
// transaction into a commitment output for script, with new change.
func lkmsFundFrom(t *testing.T, prev *wire.Tx, slot int64, script string) *wire.Tx {
	t.Helper()
	spk, err := hex.DecodeString(script)
	if err != nil {
		t.Fatal(err)
	}
	sponsor := mustKey(t, "C", 901+int(slot-2))
	in := prevOf(prev, 1)
	return spendP2MR(t, []Prev{in}, []*P2MRKey{sponsor}, []Output{{Value: pstbFunding, PkScript: spk}, {Value: in.Value - pstbFunding - coin/10, PkScript: sponsor.PkScript()}})
}

// TestPSTBLKMSCrashAndRestore runs a wallet group through real process
// crashes (SIGKILL) and wallet backups:
//
//   - The node dies inside preparepstbgroup after the first batch record
//     is saved and before the group is saved. After restart no group and
//     no lock exist, the record is listed as pending, and the next call
//     takes it back: no coin ever has two records.
//   - The node dies inside releasepstbgroup after the signed sweeps are
//     saved and before anything is sent. After restart the release sends
//     exactly the saved bytes, and no new SHRINCS position is used.
//   - A stale wallet backup (made before the release) restored in a fresh
//     datadir cannot sign again with the old positions: the shared guard
//     refuses, nothing is sent. After it syncs, the group is completed.
//   - A current backup restored in a fresh datadir shows the same groups,
//     locks, exposure and stateful positions.
func TestPSTBLKMSCrashAndRestore(t *testing.T) {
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
		return lkmsSummary(t, n)["total_utxos"] == float64(2)
	})
	fundID := TxIDHex(fx.fund)
	coinsA := []string{fundID + ":0", fundID + ":2"}
	groupReq := map[string]any{"keys": []string{pubA}, "max_inputs": 1}

	// 1. Crash after the first batch record is saved.
	lkmsRestartWithCrash(t, f, n, "prepare_record_saved")
	tip := n.BestBlockHash()
	if err := n.RPC.Call(nil, "preparepstbgroup", fx.migAddr, groupReq); err == nil {
		t.Fatal("preparepstbgroup returned although the node was killed")
	}
	lkmsWaitDead(t, n)
	lkmsStartAtTip(t, f, n, tip)
	disk := lkmsReadDisk(t, n)
	info := lkmsInfo(t, n)
	if len(disk.Groups) != 0 || len(disk.Locks) != 0 || len(disk.Pending) != 1 {
		t.Fatalf("after the crash: groups %d locks %d pending %v", len(disk.Groups), len(disk.Locks), disk.Pending)
	}
	if info["migration_locks"] != float64(0) || len(info["groups"].([]any)) != 0 || len(info["pending_records"].([]any)) != 1 {
		t.Fatalf("info after the crash: %v %v %v", info["migration_locks"], info["groups"], info["pending_records"])
	}
	pending := disk.Pending[0]
	t.Logf("crash in preparepstbgroup: no group, no lock, 1 pending record %s", pending)

	var g map[string]any
	n.Call(&g, "preparepstbgroup", fx.migAddr, groupReq)
	if g["complete"] != true || len(lkmsBatches(g)) != 2 {
		t.Fatalf("group after restart: %v", g)
	}
	rec := g["recovered_records"].([]any)
	if len(rec) != 1 || rec[0] != pending || !slices.Contains(g["plans"].([]any), any(pending)) {
		t.Fatalf("pending record not taken back: %v plans %v", rec, g["plans"])
	}
	gid := g["group_id"].(string)
	coins, nrec := lkmsRecordCoins(t, n)
	if nrec != 2 || coins[coinsA[0]] != 1 || coins[coinsA[1]] != 1 {
		t.Fatalf("records: %d, coins %v", nrec, coins)
	}
	info = lkmsInfo(t, n)
	if info["migration_locks"] != float64(2) || len(info["pending_records"].([]any)) != 0 || len(lkmsReadDisk(t, n).Pending) != 0 {
		t.Fatalf("info after the group: locks %v pending %v", info["migration_locks"], info["pending_records"])
	}

	// 2. Fund both batches and wait for maturity.
	bs := lkmsBatches(g)
	mineOK(t, n, []*wire.Tx{
		publishRecord(t, n, 2, fx.miner, bs[0]["funding_script"].(string)),
		publishRecord(t, n, 3, fx.miner, bs[1]["funding_script"].(string)),
	}, BlockOptions{})
	toHeight(t, n, 140, fx.destAddr)
	g = lkmsGroup(t, n, gid)
	if g["group_status"] != "ready" || g["release_ready"] != true {
		t.Fatalf("not ready at 140: %v %v", g["group_status"], g["blocking_reasons"])
	}
	s0 := g["stateful_remaining"].(float64)
	p0 := lkmsGuardPositions(t, f)

	// 3. A backup before the release, restored in a fresh datadir and
	// synced to this tip, then stopped.
	stale := lkmsBackup(t, f, n)
	n2 := lkmsRestoreNode(t, f, stale)
	n2.Start()
	f.ConnectNodes(n, n2)
	f.SyncBlocks(n, n2)
	g2 := lkmsGroup(t, n2, gid)
	if g2["group_status"] != "ready" || g2["stateful_remaining"] != s0 {
		t.Fatalf("restored stale backup: %v %v", g2["group_status"], g2["stateful_remaining"])
	}
	f.DisconnectNodes(n, n2)
	tip140 := n.BestBlockHash()
	n2.Stop()

	// 4. Crash after the signed sweeps are saved, before broadcast.
	lkmsRestartWithCrash(t, f, n, "release_sweeps_saved")
	if err := n.RPC.Call(nil, "releasepstbgroup", gid); err == nil {
		t.Fatal("releasepstbgroup returned although the node was killed")
	}
	lkmsWaitDead(t, n)
	lkmsStartAtTip(t, f, n, tip140)
	saved := lkmsReadDisk(t, n).group(gid)
	if len(saved.Batches) != 2 {
		t.Fatalf("saved group: %v", saved)
	}
	for _, b := range saved.Batches {
		if b.SweepHex == "" || b.SweepTxid == "" || b.Released || inMempool(t, n, b.SweepTxid) {
			t.Fatalf("saved batch after the crash: %+v", b)
		}
	}
	g = lkmsGroup(t, n, gid)
	s1 := g["stateful_remaining"].(float64)
	p1 := lkmsGuardPositions(t, f)
	if s1 != s0-2 || p1 != p0+2 {
		t.Fatalf("positions after signing: remaining %v -> %v, guard %d -> %d", s0, s1, p0, p1)
	}
	if g["group_status"] != "ready" {
		t.Fatalf("after the crash: %v %v", g["group_status"], g["blocking_reasons"])
	}
	t.Logf("crash in releasepstbgroup: 2 sweeps saved, not sent; stateful remaining %v -> %v, guard positions %d -> %d", s0, s1, p0, p1)

	var rel map[string]any
	n.Call(&rel, "releasepstbgroup", gid)
	if rel["broadcast"] != true {
		t.Fatalf("release after restart: %v", rel)
	}
	for i, row := range rel["batches"].([]any) {
		r := row.(map[string]any)
		b := saved.Batches[i]
		if r["broadcast"] != true || r["sweep_txid"] != b.SweepTxid || lkmsRaw(t, n, b.SweepTxid) != b.SweepHex {
			t.Fatalf("batch %d not sent with the saved bytes: %v", i, r)
		}
	}
	g = lkmsGroup(t, n, gid)
	if g["stateful_remaining"] != s1 || lkmsGuardPositions(t, f) != p1 {
		t.Fatalf("a new SHRINCS position was used: %v, guard %d", g["stateful_remaining"], lkmsGuardPositions(t, f))
	}
	n.Generate(1, fx.destAddr)
	g = lkmsGroup(t, n, gid)
	info = lkmsInfo(t, n)
	if g["group_status"] != "completed" || info["migration_locks"] != float64(0) || lkmsExposure(g) != "known_exposed" {
		t.Fatalf("after confirmation: %v locks %v exposure %v", g["group_status"], info["migration_locks"], lkmsExposure(g))
	}
	tip141 := n.BestBlockHash()

	// 5. The stale backup tries to release with the old positions while
	// it does not know about the sweeps. The guard refuses the reused
	// positions and nothing is sent.
	n.Stop()
	lkmsStartAtTip(t, f, n2, tip140)
	err := n2.RPC.Call(&rel, "releasepstbgroup", gid)
	text := fmt.Sprint(err, rel)
	if err == nil && rel["broadcast"] == true {
		t.Fatalf("stale backup released: %v", rel)
	}
	if !strings.Contains(text, "SHRINCS position") {
		t.Fatalf("stale backup: want a SHRINCS position refusal, got %s", text)
	}
	if lkmsGuardPositions(t, f) != p1 || len(n2.RawMempool()) != 0 {
		t.Fatalf("stale backup used a position or sent a tx: guard %d mempool %v", lkmsGuardPositions(t, f), n2.RawMempool())
	}
	t.Logf("stale backup release refused: %s", text)
	lkmsStartAtTip(t, f, n, tip141)
	f.ConnectNodes(n, n2)
	f.SyncBlocks(n, n2)
	f.WaitFor("stale backup sees the completed group", DefaultTimeout, func() bool {
		return lkmsGroup(t, n2, gid)["group_status"] == "completed"
	})
	info2 := lkmsInfo(t, n2)
	if info2["migration_locks"] != float64(0) || lkmsSummary(t, n2)["exposure_status"] != "known_exposed" {
		t.Fatalf("stale backup after sync: locks %v exposure %v", info2["migration_locks"], lkmsSummary(t, n2)["exposure_status"])
	}
	f.DisconnectNodes(n, n2)
	n2.Stop()

	// 6. A current backup in a fresh datadir matches the node.
	current := lkmsBackup(t, f, n)
	n3 := lkmsRestoreNode(t, f, current)
	n3.Start()
	f.ConnectNodes(n, n3)
	f.SyncBlocks(n, n3)
	f.WaitFor("current backup sees the completed group", DefaultTimeout, func() bool {
		return lkmsGroup(t, n3, gid)["group_status"] == "completed"
	})
	g, g3 := lkmsGroup(t, n, gid), lkmsGroup(t, n3, gid)
	for _, k := range []string{"group_status", "stateful_remaining", "coverage_status"} {
		if fmt.Sprint(g[k]) != fmt.Sprint(g3[k]) {
			t.Fatalf("restored %s: %v, node %v", k, g3[k], g[k])
		}
	}
	if fmt.Sprint(g["plans"]) != fmt.Sprint(g3["plans"]) || lkmsExposure(g3) != "known_exposed" {
		t.Fatalf("restored plans/exposure: %v %v", g3["plans"], lkmsExposure(g3))
	}
	var tx1, tx3 []string
	for i := range lkmsBatches(g) {
		tx1 = append(tx1, lkmsBatches(g)[i]["sweep_txid"].(string))
		tx3 = append(tx3, lkmsBatches(g3)[i]["sweep_txid"].(string))
	}
	sort.Strings(tx1)
	sort.Strings(tx3)
	info3 := lkmsInfo(t, n3)
	if !slices.Equal(tx1, tx3) || info3["migration_locks"] != float64(0) || lkmsSummary(t, n3)["exposure_status"] != "known_exposed" {
		t.Fatalf("restored sweeps %v vs %v, locks %v", tx3, tx1, info3["migration_locks"])
	}
	t.Logf("current backup restored: status %v, stateful remaining %v, locks 0, exposure known_exposed", g3["group_status"], g3["stateful_remaining"])
}

// lkmsMutate decodes raw, changes it with f and encodes it again.
func lkmsMutate(t *testing.T, raw string, f func(tx *wire.Tx)) string {
	t.Helper()
	tx := decodeTx(t, raw)
	f(tx)
	return TxHex(tx)
}

// TestPSTBLKMSReorgAndBatchSafety prepares the groups before H_S and runs:
//
//   - mixed maturity: one batch mature and one not, the group is not ready;
//     after the second matures it is ready;
//   - signature substitution between the two batches and input merging
//     across them: the node refuses every changed sweep;
//   - a conflicting sweep for a group coin (another wallet with the same
//     key): the group is conflicted and cannot be released;
//   - reorg below the second commitment's maturity: the release is
//     blocked (funding_immature); after the chain grows the wallet sends
//     the same saved bytes again;
//   - reorg below H_S: the release is blocked (activation_not_reached) and
//     the key stays known_exposed; later the same bytes are sent again and
//     no new SHRINCS position is used.
func TestPSTBLKMSReorgAndBatchSafety(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Opts.Wallet = true
	n.Start()
	fx := legacyFixture(t, n)
	prepareP2MR(t, n, fx.miner)
	fx.initAddresses(t, n)
	toHeight(t, n, 118, fx.miner.Address)
	for _, k := range []*Key{fx.a, fx.c} {
		if err := n.RPC.Call(nil, "importprivkey", k.WIF, "", true); err != nil {
			t.Fatalf("importprivkey: %v", err)
		}
	}
	f.WaitFor("wallet sees the coins of A and C", 30*time.Second, func() bool {
		return lkmsSummary(t, n)["total_utxos"] == float64(3)
	})
	pubA, pubC := hex.EncodeToString(fx.a.PubKey), hex.EncodeToString(fx.c.PubKey)
	fundID := TxIDHex(fx.fund)

	var gA, gC map[string]any
	n.Call(&gA, "preparepstbgroup", fx.migAddr, map[string]any{"keys": []string{pubA}, "max_inputs": 1})
	n.Call(&gC, "preparepstbgroup", fx.migAddr, map[string]any{"keys": []string{pubC}})
	idA, idC := gA["group_id"].(string), gC["group_id"].(string)
	bA := lkmsBatches(gA)
	if len(bA) != 2 || len(lkmsBatches(gC)) != 1 {
		t.Fatalf("groups: %d and %d batches", len(bA), len(lkmsBatches(gC)))
	}
	// Another wallet with key C makes its own record for the same coin,
	// to another migration address (so another template and record).
	xIn := []map[string]any{outRef(fundID, 3)}
	recX := createRecord(t, n, xIn, []string{fx.c.WIF}, newP2MRAddr(t, n, "B", true), nil)
	if recX["record"] == lkmsBatches(gC)[0]["plan_id"] {
		t.Fatal("the other record is the group's record")
	}

	// A record that merges the coins of both A batches into one template
	// is not taken into the group next to them, nor as another group.
	recM := createRecord(t, n, []map[string]any{outRef(fundID, 0), outRef(fundID, 2)}, []string{fx.a.WIF}, fx.migAddr, nil)
	err := n.RPC.Call(nil, "preparepstbgroup", fx.migAddr, map[string]any{"group_id": idA, "records": []any{recM["record"]}})
	if err == nil || !strings.Contains(err.Error(), "spend the same coin") {
		t.Fatalf("merged record added to the group: %v", err)
	}
	t.Logf("merged record into group A: refused (%v)", err)
	err = n.RPC.Call(nil, "preparepstbgroup", fx.migAddr, map[string]any{"records": []any{recM["record"]}})
	if err == nil || !(strings.Contains(err.Error(), "already in another active group") || strings.Contains(err.Error(), "this group already exists")) {
		t.Fatalf("merged record as a second group: %v", err)
	}
	t.Logf("merged record as a new group: refused (%v)", err)

	// Batch 1 of A, the C group and the other record are funded at 121,
	// batch 2 of A at 125.
	toHeight(t, n, 120, fx.miner.Address)
	fundA1 := publishRecord(t, n, 2, fx.miner, bA[0]["funding_script"].(string))
	fundC := publishRecord(t, n, 3, fx.miner, lkmsBatches(gC)[0]["funding_script"].(string))
	fundX := publishRecord(t, n, 4, fx.miner, recX["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{fundA1, fundC, fundX}, BlockOptions{})
	toHeight(t, n, 124, fx.miner.Address)
	mineOK(t, n, []*wire.Tx{lkmsFundFrom(t, fundA1, 2, bA[1]["funding_script"].(string))}, BlockOptions{})
	activateMigration(t, n, fx.miner, fx.destAddr) // tip 130

	// Mixed maturity at 130: batch 1 matures at 131, batch 2 at 135.
	gA = lkmsGroup(t, n, idA)
	bA = lkmsBatches(gA)
	if gA["group_status"] != "awaiting_maturity" || gA["release_ready"] != false || !lkmsHasReason(gA, "funding_immature") ||
		bA[0]["mature"] != true || bA[1]["mature"] != false {
		t.Fatalf("mixed maturity: %v %v mature %v/%v", gA["group_status"], gA["blocking_reasons"], bA[0]["mature"], bA[1]["mature"])
	}
	if err := n.RPC.Call(nil, "releasepstbgroup", idA); err == nil || !strings.Contains(err.Error(), "funding_immature") {
		t.Fatalf("release with an immature batch: %v", err)
	}
	t.Logf("mixed maturity at 130: %v, blocked by %v", gA["group_status"], gA["blocking_reasons"])

	// The other wallet's sweep for coin C reaches the mempool first.
	anchorX := getAnchor(t, n, TxIDHex(fundX), recX)
	swX := mustSweep(t, n, xIn, nil, []string{fx.c.WIF}, anchorX["anchor"], map[string]any{"allow_incomplete": true})
	if _, err := n.SendRawTransaction(swX["hex"].(string)); err != nil {
		t.Fatalf("other wallet's sweep: %v", err)
	}
	f.WaitFor("C group conflicted", DefaultTimeout, func() bool {
		return lkmsGroup(t, n, idC)["group_status"] == "conflicted"
	})
	if err := n.RPC.Call(nil, "releasepstbgroup", idC); err == nil || !strings.Contains(err.Error(), "conflicted") {
		t.Fatalf("release of a conflicted group: %v", err)
	}

	toHeight(t, n, 134, fx.destAddr)
	if !inBlock(t, n, 131, swX["txid"].(string)) {
		t.Fatal("other wallet's sweep not mined")
	}
	gC = lkmsGroup(t, n, idC)
	if gC["group_status"] != "conflicted" || !lkmsHasReason(gC, "conflicted") {
		t.Fatalf("C group after the conflicting sweep confirmed: %v %v", gC["group_status"], gC["blocking_reasons"])
	}
	t.Logf("conflicting sweep %s confirmed: C group %v, blocked by %v", swX["txid"], gC["group_status"], gC["blocking_reasons"])
	gA = lkmsGroup(t, n, idA)
	if gA["group_status"] != "ready" || gA["release_ready"] != true {
		t.Fatalf("A at 134: %v %v", gA["group_status"], gA["blocking_reasons"])
	}

	// A dry run signs and saves both sweeps without sending them.
	var dry map[string]any
	n.Call(&dry, "releasepstbgroup", idA, map[string]any{"dry_run": true})
	if dry["would_broadcast"] != true {
		t.Fatalf("dry run: %v", dry)
	}
	saved := lkmsReadDisk(t, n).group(idA)
	h1, h2 := saved.Batches[0].SweepHex, saved.Batches[1].SweepHex
	if h1 == "" || h2 == "" {
		t.Fatalf("dry run did not save the sweeps: %+v", saved)
	}
	sAfter := lkmsGroup(t, n, idA)["stateful_remaining"].(float64)
	pAfter := lkmsGuardPositions(t, f)
	tx2 := decodeTx(t, h2)
	last := func(tx *wire.Tx) int { return len(tx.Vin) - 1 }
	bad := map[string]string{
		"release witness of batch 2 on batch 1": lkmsMutate(t, h1, func(tx *wire.Tx) {
			tx.Vin[last(tx)].Witness = tx2.Vin[last(tx2)].Witness
		}),
		"release signature only of batch 2 on batch 1": lkmsMutate(t, h1, func(tx *wire.Tx) {
			// The witness is [SHRINCS signature, commitment body, flag].
			// Only the signature is taken from batch 2; batch 1's body stays.
			w := slices.Clone(tx.Vin[last(tx)].Witness)
			w2 := tx2.Vin[last(tx2)].Witness
			if len(w) != 3 || len(w2) != 3 || len(w[0]) < 500 || slices.Equal(w[0], w2[0]) || len(w[1]) != 80 {
				t.Fatalf("release witness layout: %d/%d items", len(w), len(w2))
			}
			i := 0
			t.Logf("release signature: batch 1 %d bytes, batch 2 %d bytes", len(w[0]), len(w2[0]))
			w[i] = w2[i]
			tx.Vin[last(tx)].Witness = w
		}),
		"legacy signature of batch 2 on batch 1": lkmsMutate(t, h1, func(tx *wire.Tx) {
			tx.Vin[0].Script = tx2.Vin[0].Script
		}),
		"batch 2 legacy input merged into batch 1": lkmsMutate(t, h1, func(tx *wire.Tx) {
			c := tx.Vin[last(tx)]
			tx.Vin = append(tx.Vin[:last(tx)], tx2.Vin[0], c)
		}),
	}
	// The outputs of the smaller batch on the larger one (so the value
	// check passes and only the signatures decide).
	big, small := h1, tx2
	if saved.Batches[1].Legacy > saved.Batches[0].Legacy {
		big, small = h2, decodeTx(t, h1)
	}
	bad["outputs of the other batch"] = lkmsMutate(t, big, func(tx *wire.Tx) { tx.Vout = small.Vout })
	names := make([]string, 0, len(bad))
	for k := range bad {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, what := range names {
		// Core: a bad legacy signature is "mandatory-script-verify-flag-failed
		// (...)"; a bad release signature fails dip::Check, "bad-dip-spend".
		want := "verify"
		if strings.HasPrefix(what, "release ") {
			want = "bad-dip-spend"
		}
		sendExpectErr(t, n, bad[what], want, what)
	}
	if len(n.RawMempool()) != 0 {
		t.Fatalf("a changed sweep entered the mempool: %v", n.RawMempool())
	}

	var rel map[string]any
	n.Call(&rel, "releasepstbgroup", idA)
	if rel["broadcast"] != true || rel["resend"] != false {
		t.Fatalf("release: %v", rel)
	}
	for i, row := range rel["batches"].([]any) {
		b := saved.Batches[i]
		if row.(map[string]any)["broadcast"] != true || lkmsRaw(t, n, b.SweepTxid) != b.SweepHex {
			t.Fatalf("batch %d: not the dry-run bytes: %v", i, row)
		}
	}
	if lkmsGroup(t, n, idA)["stateful_remaining"] != sAfter || lkmsGuardPositions(t, f) != pAfter {
		t.Fatal("release after the dry run used a new SHRINCS position")
	}
	n.Generate(1, fx.destAddr) // 135
	gA = lkmsGroup(t, n, idA)
	if gA["group_status"] != "completed" || lkmsExposure(gA) != "known_exposed" {
		t.Fatalf("after confirmation: %v %v", gA["group_status"], lkmsExposure(gA))
	}

	resendSame := func(what string) {
		t.Helper()
		var r map[string]any
		n.Call(&r, "releasepstbgroup", idA)
		if r["resend"] != true {
			t.Fatalf("%s: not a resend: %v", what, r)
		}
		sent := 0
		for _, row := range r["batches"].([]any) {
			m := row.(map[string]any)
			i := slices.IndexFunc(saved.Batches, func(b lkmsDiskBatch) bool { return b.SweepTxid == m["sweep_txid"] })
			if i < 0 || m["broadcast"] != true || lkmsRaw(t, n, saved.Batches[i].SweepTxid) != saved.Batches[i].SweepHex {
				t.Fatalf("%s: resend is not the saved bytes: %v", what, m)
			}
			sent++
		}
		if lkmsGroup(t, n, idA)["stateful_remaining"] != sAfter || lkmsGuardPositions(t, f) != pAfter {
			t.Fatalf("%s: a new SHRINCS position was used", what)
		}
		t.Logf("%s: %d batch(es) sent again with the saved bytes", what, sent)
	}
	invalidate := func(h int64) {
		t.Helper()
		var hash string
		n.Call(&hash, "getblockhash", h)
		n.Call(nil, "invalidateblock", hash)
		f.WaitFor(fmt.Sprintf("tip at %d", h-1), DefaultTimeout, func() bool { return n.BlockCount() == h-1 })
	}

	// Reorg below the maturity of batch 2 (135), above H_S.
	invalidate(133) // tip 132
	f.WaitFor("batch 2 sweep out of the chain and the mempool", DefaultTimeout, func() bool {
		return !inMempool(t, n, saved.Batches[1].SweepTxid)
	})
	gA = lkmsGroup(t, n, idA)
	if gA["group_status"] != "reorg_pending" || !lkmsHasReason(gA, "funding_immature") || !lkmsHasReason(gA, "reorg_pending") || lkmsExposure(gA) != "known_exposed" {
		t.Fatalf("reorg below maturity: %v %v %v", gA["group_status"], gA["blocking_reasons"], lkmsExposure(gA))
	}
	if err := n.RPC.Call(nil, "releasepstbgroup", idA); err == nil || !strings.Contains(err.Error(), "funding_immature") {
		t.Fatalf("resend below maturity: %v", err)
	}
	t.Logf("reorg to 132: %v, blocked by %v, exposure %v", gA["group_status"], gA["blocking_reasons"], lkmsExposure(gA))
	toHeight(t, n, 134, fx.destAddr)
	gA = lkmsGroup(t, n, idA)
	if gA["group_status"] != "reorg_pending" || fmt.Sprint(gA["blocking_reasons"]) != "[reorg_pending]" {
		t.Fatalf("at 134 after the reorg: %v %v", gA["group_status"], gA["blocking_reasons"])
	}
	resendSame("reorg below maturity")
	n.Generate(1, fx.destAddr)
	if gA = lkmsGroup(t, n, idA); gA["group_status"] != "completed" {
		t.Fatalf("after resend: %v %v", gA["group_status"], gA["blocking_reasons"])
	}

	// Reorg below H_S: the sweeps are not final at height 129.
	invalidate(129) // tip 128
	f.WaitFor("sweeps out of the mempool", DefaultTimeout, func() bool {
		return !inMempool(t, n, saved.Batches[0].SweepTxid) && !inMempool(t, n, saved.Batches[1].SweepTxid)
	})
	gA = lkmsGroup(t, n, idA)
	if gA["group_status"] != "reorg_pending" || !lkmsHasReason(gA, "activation_not_reached") || lkmsExposure(gA) != "known_exposed" {
		t.Fatalf("reorg below H_S: %v %v %v", gA["group_status"], gA["blocking_reasons"], lkmsExposure(gA))
	}
	if err := n.RPC.Call(nil, "releasepstbgroup", idA); err == nil || !strings.Contains(err.Error(), "activation_not_reached") {
		t.Fatalf("resend below H_S: %v", err)
	}
	if lkmsSummary(t, n)["exposure_status"] != "known_exposed" {
		t.Fatalf("wallet exposure after reorg below H_S: %v", lkmsSummary(t, n)["exposure_status"])
	}
	t.Logf("reorg to 128: %v, blocked by %v, exposure %v", gA["group_status"], gA["blocking_reasons"], lkmsExposure(gA))
	activateMigration(t, n, fx.miner, fx.destAddr)
	toHeight(t, n, 134, fx.destAddr)
	resendSame("reorg below H_S")
	n.Generate(1, fx.destAddr)
	if gA = lkmsGroup(t, n, idA); gA["group_status"] != "completed" {
		t.Fatalf("after resend: %v %v", gA["group_status"], gA["blocking_reasons"])
	}
}
