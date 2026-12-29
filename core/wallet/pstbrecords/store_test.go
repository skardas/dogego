// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPutGetPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Record{C: "aa", Base: "11", Birth: 5}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Record{C: "aa", Base: "22", Birth: 6}); err != nil {
		t.Fatal(err)
	}
	r, ok := s.Get("aa")
	if !ok || r.Base != "22" || len(s.All()) != 1 {
		t.Fatalf("got %+v %v", r, ok)
	}
	st, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v %v", st, err)
	}
	openMu.Lock()
	delete(opened, filepath.Join(dir, FileName))
	openMu.Unlock()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := s2.Get("aa"); !ok || r.Birth != 6 {
		t.Fatalf("reload %+v", r)
	}
}

func TestStaleWriteDoesNotReplaceRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "records")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err == nil {
		if other, err := Open(alias); err != nil || other != s {
			t.Fatalf("alias: %v", err)
		}
	}
	stale := &Store{path: s.path}
	r := Record{C: "aa", Base: "11", Keys: []string{"original"}}
	if err := s.Put(r); err != nil {
		t.Fatal(err)
	}
	r.Keys[0] = "mutated"
	got, _ := s.Get("aa")
	if got.Keys[0] != "original" {
		t.Fatal("caller mutated stored record")
	}
	if err := stale.Put(Record{C: "aa", Base: "22"}); err == nil {
		t.Fatal("accepted stale writer")
	}
	if _, ok := stale.Get("aa"); ok {
		t.Fatal("failed update visible")
	}
	openMu.Lock()
	delete(opened, s.path)
	openMu.Unlock()
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := fresh.Get("aa"); !ok || got.Base != "11" {
		t.Fatalf("lost record: %+v", got)
	}
}
