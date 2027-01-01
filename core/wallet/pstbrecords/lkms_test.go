// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// reopen drops the process cache so the file is read again (restart).
func reopenLKMS(t *testing.T, dir string) *LKMSStore {
	t.Helper()
	abs, _ := filepath.Abs(dir)
	real, _ := filepath.EvalSymlinks(abs)
	lkmsOpenMu.Lock()
	delete(lkmsOpened, filepath.Join(real, LKMSFileName))
	lkmsOpenMu.Unlock()
	s, err := OpenLKMS(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func group(id string, plans map[string][]string) GroupMeta {
	g := GroupMeta{GroupID: id, GroupIDForm: GroupIDForm}
	for p, ops := range plans {
		g.Plans = append(g.Plans, p)
		g.Batches = append(g.Batches, GroupBatch{BatchID: p, PlanID: p, Outpoints: ops})
	}
	return g
}

func TestLKMSLocksAreReferenceCounted(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenLKMS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutGroup(group("g1", map[string][]string{"p1": {"a:0", "b:0"}})); err != nil {
		t.Fatal(err)
	}
	if err := s.LockPlan("p2", []string{"b:0"}); err != nil {
		t.Fatal(err)
	}
	if got := s.Holders("b:0"); !reflect.DeepEqual(got, []string{"p1", "p2"}) {
		t.Fatal(got)
	}
	// Remove only p1: b:0 stays locked by p2, a:0 is free.
	if err := s.ReleasePlans([]string{"p1"}); err != nil {
		t.Fatal(err)
	}
	if len(s.Holders("a:0")) != 0 || !reflect.DeepEqual(s.Holders("b:0"), []string{"p2"}) {
		t.Fatal(s.Locks())
	}
	// Restart keeps the lock.
	s = reopenLKMS(t, dir)
	if !reflect.DeepEqual(s.Holders("b:0"), []string{"p2"}) {
		t.Fatal("lock lost on restart")
	}
	_ = s.ReleasePlans([]string{"p2"})
	if len(s.Locks()) != 0 {
		t.Fatal(s.Locks())
	}
}

func TestLKMSGroupOverlapAndReplace(t *testing.T) {
	s, _ := OpenLKMS(t.TempDir())
	if err := s.PutGroup(group("g1", map[string][]string{"p1": {"a:0"}})); err != nil {
		t.Fatal(err)
	}
	if err := s.PutGroup(group("g2", map[string][]string{"p9": {"a:0"}})); err != ErrGroupOverlap {
		t.Fatal("overlap accepted", err)
	}
	// Updating the same group is not an overlap.
	g, _ := s.Group("g1")
	g.GroupStatus = "ready"
	if err := s.PutGroup(g); err != nil {
		t.Fatal(err)
	}
	// Replace: old cancelled, new active, in one write.
	next := group("g3", map[string][]string{"p1": {"a:0"}, "p2": {"c:0"}})
	if err := s.ReplaceGroup("g1", next); err != nil {
		t.Fatal(err)
	}
	old, _ := s.Group("g1")
	if !old.Cancelled || old.GroupStatus != "cancelled" {
		t.Fatal(old)
	}
	if !reflect.DeepEqual(s.Holders("c:0"), []string{"p2"}) || !reflect.DeepEqual(s.Holders("a:0"), []string{"p1"}) {
		t.Fatal(s.Locks())
	}
	// A cancelled group no longer blocks its coins.
	c, _ := s.Group("g3")
	c.Cancelled = true
	if err := s.PutGroup(c); err != nil {
		t.Fatal(err)
	}
	if err := s.PutGroup(group("g4", map[string][]string{"p5": {"a:0"}})); err != nil {
		t.Fatal(err)
	}
	if len(s.Groups()) != 3 {
		t.Fatal(len(s.Groups()))
	}
}

func TestLKMSExposureNeverCleared(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenLKMS(dir)
	first := Exposure{FirstSeenTxid: "tx1", Source: "mempool", Height: 7}
	if err := s.NoteExposure("k1", first); err != nil {
		t.Fatal(err)
	}
	// A later note (after a reorg, abandon or rescan) keeps the first.
	_ = s.NoteExposure("k1", Exposure{FirstSeenTxid: "tx2", Source: "pstb_sweep"})
	_ = s.NoteExposures(map[string]Exposure{"k1": {FirstSeenTxid: "tx3"}, "k2": {FirstSeenTxid: "tx4", Source: "wallet_spend"}})
	s = reopenLKMS(t, dir)
	if e, ok := s.ExposureOf("k1"); !ok || e != first {
		t.Fatal(e)
	}
	if e, ok := s.ExposureOf("k2"); !ok || e.FirstSeenTxid != "tx4" {
		t.Fatal(e)
	}
	// No API removes evidence. Group and lock writes keep it.
	_ = s.PutGroup(group("g", map[string][]string{"p": {"x:1"}}))
	_ = s.ReleasePlans([]string{"p"})
	if _, ok := s.ExposureOf("k1"); !ok {
		t.Fatal("evidence lost")
	}
}

func TestLKMSConcurrentWrites(t *testing.T) {
	s, _ := OpenLKMS(t.TempDir())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = s.LockPlan(fmt.Sprintf("p%d", i), []string{"shared:0", fmt.Sprintf("own%d:0", i)})
			_ = s.NoteExposure(fmt.Sprintf("k%d", i%4), Exposure{Source: "mempool"})
			_ = s.Groups()
		}(i)
	}
	wg.Wait()
	if len(s.Holders("shared:0")) != 16 || len(s.Locks()) != 17 {
		t.Fatal(len(s.Holders("shared:0")), len(s.Locks()))
	}
}

func TestLKMSFileRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, LKMSFileName), []byte(`{"version":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLKMS(dir); err == nil {
		t.Fatal("unknown version accepted")
	}
	// Another writer changed the file: refuse to overwrite it.
	dir2 := t.TempDir()
	s, _ := OpenLKMS(dir2)
	_ = s.LockPlan("p", []string{"a:0"})
	if err := os.WriteFile(filepath.Join(dir2, LKMSFileName), []byte(`{"version":1,"groups":[],"migration_locks":{},"exposure":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.LockPlan("q", []string{"b:0"}); err == nil {
		t.Fatal("overwrote a changed file")
	}
	t1, t2 := strings.Repeat("b", 64), strings.Repeat("A", 64)
	root := strings.Repeat("0f", 32)
	g1, err1 := GroupID([]string{t1 + ":1", t2 + ":0"}, root)
	g2, err2 := GroupID([]string{strings.ToLower(t2) + ":0", t1 + ":1"}, root)
	if err1 != nil || err2 != nil || g1 != g2 {
		t.Fatal("group id must not depend on order or case", err1, err2)
	}
	if _, err := GroupID([]string{"x:1"}, root); err == nil {
		t.Fatal("bad outpoint accepted")
	}
	if _, err := GroupID([]string{t1 + ":1"}, "ab"); err == nil {
		t.Fatal("bad root accepted")
	}
	if err := s.SetScheduleOverride("x", true); err == nil {
		t.Fatal("write after conflict")
	}
	s3, _ := OpenLKMS(t.TempDir())
	_ = s3.SetScheduleOverride("x", true)
	if !s3.ScheduleOverride("x") {
		t.Fatal()
	}
	_ = s3.SetScheduleOverride("x", false)
	if s3.ScheduleOverride("x") {
		t.Fatal()
	}
}

// The group ids of the shared fixture (wallet-vectors/coverage/pstb-coverage.json).
func TestLKMSGroupIDFixture(t *testing.T) {
	b, err := os.ReadFile(filepath.FromSlash("../../../wallet-vectors/coverage/pstb-coverage.json"))
	if os.IsNotExist(err) {
		t.Skip("fixture not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		GroupIDs []struct {
			Outpoints []string `json:"outpoints"`
			Root      string   `json:"migration_root"`
			Expected  string   `json:"expected"`
		} `json:"group_ids"`
	}
	if err := json.Unmarshal(b, &fx); err != nil || len(fx.GroupIDs) == 0 {
		t.Fatal("no group ids", err)
	}
	for _, g := range fx.GroupIDs {
		got, err := GroupID(g.Outpoints, g.Root)
		if err != nil || got != g.Expected {
			t.Fatalf("group id %s, want %s (%v)", got, g.Expected, err)
		}
	}
}
