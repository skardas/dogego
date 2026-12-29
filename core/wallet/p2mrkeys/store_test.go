// SPDX-License-Identifier: MIT

package p2mrkeys

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"dogego/consensus/p2mr"
)

func TestStorePoliciesAndPersistence(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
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
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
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

// Concurrent signing RPCs each call Signers(Lookup(root)); every signature
// must still use a distinct stateful position, and the stored position must
// never move backwards.
func TestStatefulPositionsNeverReused(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.New("B", true, "")
	if err != nil {
		t.Fatal(err)
	}
	var root [32]byte
	rb, _ := hex.DecodeString(e.Root)
	copy(root[:], rb)
	const workers, each = 4, 2 // within the test structure capacity
	used := make(chan uint64, workers*each)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				ent, ok := s.Lookup(root)
				if !ok {
					t.Error("lookup")
					return
				}
				signers, err := s.Signers(ent)
				if err != nil {
					t.Error(err)
					return
				}
				st := signers[0].(*p2mr.SHRINCSSigner).State
				_, ctr, err := st.Sign([32]byte{byte(w), byte(i)})
				if err != nil {
					t.Error(err)
					return
				}
				used <- ctr
			}
		}(w)
	}
	wg.Wait()
	close(used)
	seen := map[uint64]bool{}
	for c := range used {
		if seen[c] {
			t.Fatalf("position %d used twice", c)
		}
		seen[c] = true
	}
	if got := s.Entries()[0].Keys[0].Next; got != workers*each {
		t.Fatalf("stored next %d, want %d", got, workers*each)
	}
	// Lookup hands out copies: editing one cannot move the stored state.
	ent, _ := s.Lookup(root)
	ent.Keys[0].Next = 0
	if s.Entries()[0].Keys[0].Next != workers*each {
		t.Fatal("Lookup returned the live entry")
	}
}

// A signer that is not the store's own cannot roll the position back.
func TestStatefulPersistIsMonotonic(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.New("B", true, "")
	if err != nil {
		t.Fatal(err)
	}
	signers, _ := s.Signers(e)
	st := signers[0].(*p2mr.SHRINCSSigner).State
	for i := 0; i < 3; i++ {
		if _, _, err := st.Sign([32]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	persist := s.states[e.Root+":0"]
	s.mu.Unlock()
	if persist == nil {
		t.Fatal("no cached signer")
	}
	// Simulate a stale writer through the persist path.
	s.mu.Lock()
	delete(s.states, e.Root+":0")
	s.entries[0].Keys[0].Next = 3
	s.mu.Unlock()
	stale, _ := s.Signers(e)
	s.mu.Lock()
	s.entries[0].Keys[0].Next = 5 // another writer moved ahead meanwhile
	s.mu.Unlock()
	if _, _, err := stale[0].(*p2mr.SHRINCSSigner).State.Sign([32]byte{9}); err == nil {
		t.Fatal("stale signer reused a position")
	}
	if s.Entries()[0].Keys[0].Next != 5 {
		t.Fatal("position moved backwards")
	}
}
