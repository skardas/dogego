// SPDX-License-Identifier: MIT

package pmkbrecords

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
	if err := s.Put(Record{C: "aa", S: "11", Birth: 5}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Record{C: "aa", S: "22", Birth: 6}); err != nil {
		t.Fatal(err)
	}
	r, ok := s.Get("aa")
	if !ok || r.S != "22" || len(s.All()) != 1 {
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
