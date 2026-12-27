// SPDX-License-Identifier: MIT

package p2mrkeys

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"dogego/consensus/p2mr"
)

func TestStorePoliciesAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, pol := range []string{"A", "B", "C", "D"} {
		e, err := s.New(pol, false, "")
		if err != nil {
			t.Fatalf("%s: %v", pol, err)
		}
		signers, err := s.Signers(e)
		if err != nil {
			t.Fatal(err)
		}
		_, root, err := p2mr.LeafForSigners(signers)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(root[:]) != e.Root {
			t.Fatalf("%s: root mismatch", pol)
		}
		if _, ok := s.Lookup(root); !ok {
			t.Fatal("lookup")
		}
	}
	if _, err := s.New("E", false, ""); err == nil {
		t.Fatal("bad policy accepted")
	}
	st, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v %v", st.Mode(), err)
	}
}

func TestStatefulPositionPersisted(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.New("B", true, "")
	if err != nil {
		t.Fatal(err)
	}
	signers, err := s.Signers(e)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		sig, err := signers[0].Sign([32]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if c, _ := p2mr.SignatureCost(p2mr.SuiteSHRINCS, sig); c != p2mr.CostSHRINCSStateful {
			t.Fatalf("cost %d", c)
		}
	}
	// Reload from disk: the next position survived.
	b, _ := os.ReadFile(filepath.Join(dir, FileName))
	openMu.Lock()
	delete(opened, filepath.Join(dir, FileName))
	openMu.Unlock()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := s2.Entries()
	if len(got) != 1 || got[0].Keys[0].Next != 3 {
		t.Fatalf("next position not persisted: %s", b)
	}
}
