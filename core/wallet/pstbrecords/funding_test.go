// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func reopen(t *testing.T, s *Store) *Store {
	t.Helper()
	openMu.Lock()
	delete(opened, s.path)
	openMu.Unlock()
	n, err := Open(filepath.Dir(s.path))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A file written before fundings were tracked loads unchanged, and the
// new file still has version 1 so older wallets read it too.
func TestOldRecordFileLoads(t *testing.T) {
	dir := t.TempDir()
	old := `{"version":1,"records":[{"record":"aa","signed_base":"11","migration_root":"22","pq_key":"33","label":"x"}]}`
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := s.Get("aa")
	if !ok || r.Base != "11" || r.Label != "x" || len(r.Fundings) != 0 {
		t.Fatalf("old record %+v", r)
	}
	if err := s.NoteFunding("aa", Funding{Txid: "f1", Vout: 1, Amount: 5, Height: 120}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, FileName))
	var f struct {
		Version int `json:"version"`
		Records []struct {
			C    string `json:"record"`
			Base string `json:"signed_base"`
		} `json:"records"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Version != 1 || f.Records[0].Base != "11" {
		t.Fatalf("new file %s %v", b, err)
	}
}

// One record keeps many fundings. Updates merge by outpoint, a repeated
// Put of the same template keeps them, and copies are independent.
func TestFundingsPerOutpoint(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.NoteFunding("aa", Funding{Txid: "f1"}); !errors.Is(err, ErrUnknownRecord) {
		t.Fatal("funding for an unknown record", err)
	}
	if err := s.Put(Record{C: "aa", Base: "11"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []Funding{
		{Txid: "f1", Vout: 0, Amount: 10, Height: 120},
		{Txid: "f1", Vout: 1, Amount: 20, Height: 121},
		{Txid: "f2", Vout: 0, Amount: 30, Height: 125, Coinbase: true},
		{Txid: "f1", Vout: 0, ReleaseSignature: "ab", SweepTxid: "s1"},
		{Txid: "f1", Vout: 1, RefundTxid: "r1"},
		{Txid: "f1", Vout: 0, Amount: 10, Height: 122}, // reorg: new height
	} {
		if err := s.NoteFunding("aa", f); err != nil {
			t.Fatal(err)
		}
	}
	// Preparing the same template again (same C) must not drop fundings.
	if err := s.Put(Record{C: "aa", Base: "11", Label: "again"}); err != nil {
		t.Fatal(err)
	}
	for _, st := range []*Store{s, reopen(t, s)} {
		r, _ := st.Get("aa")
		want := []Funding{
			{Txid: "f1", Vout: 0, Amount: 10, Height: 122, ReleaseSignature: "ab", SweepTxid: "s1"},
			{Txid: "f1", Vout: 1, Amount: 20, Height: 121, RefundTxid: "r1"},
			{Txid: "f2", Vout: 0, Amount: 30, Height: 125, Coinbase: true},
		}
		if r.Label != "again" || len(r.Fundings) != len(want) {
			t.Fatalf("record %+v", r)
		}
		for i := range want {
			if r.Fundings[i] != want[i] {
				t.Fatalf("funding %d: %+v, want %+v", i, r.Fundings[i], want[i])
			}
		}
		r.Fundings[0].ReleaseSignature = "changed"
		if again, _ := st.Get("aa"); again.Fundings[0].ReleaseSignature != "ab" {
			t.Fatal("Get returned shared fundings")
		}
		if all := st.All(); all[0].Fundings[0].ReleaseSignature != "ab" {
			t.Fatal("All")
		}
	}
}

// An unchanged funding does not rewrite the file.
func TestNoteFundingNoChangeNoWrite(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Record{C: "aa"}); err != nil {
		t.Fatal(err)
	}
	f := Funding{Txid: "f1", Amount: 1, Height: 120}
	if err := s.NoteFunding("aa", f); err != nil {
		t.Fatal(err)
	}
	// A stale on-disk change would make any write fail.
	if err := os.WriteFile(s.path, []byte(`{"version":1,"records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.NoteFunding("aa", f); err != nil {
		t.Fatal("rewrote an unchanged funding:", err)
	}
	if err := s.NoteFunding("aa", Funding{Txid: "f2"}); err == nil {
		t.Fatal("stale write accepted")
	}
}

// Concurrent funding updates all reach the file.
func TestConcurrentNoteFunding(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"aa", "bb"} {
		if err := s.Put(Record{C: c}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := []string{"aa", "bb"}[i%2]
			if err := s.NoteFunding(c, Funding{Txid: "f", Vout: uint32(i), Amount: int64(i + 1)}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	n := reopen(t, s)
	a, _ := n.Get("aa")
	b, _ := n.Get("bb")
	if len(a.Fundings) != 8 || len(b.Fundings) != 8 {
		t.Fatalf("fundings %d %d", len(a.Fundings), len(b.Fundings))
	}
}
