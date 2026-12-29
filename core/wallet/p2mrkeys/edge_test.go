// SPDX-License-Identifier: MIT

package p2mrkeys

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
)

// restart forgets the process-wide Store for dir, as a process restart would.
func restart(t *testing.T, dir string) *Store {
	t.Helper()
	openMu.Lock()
	for p := range opened {
		if filepath.Dir(p) == dir {
			delete(opened, p)
		}
	}
	openMu.Unlock()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rootOf(t *testing.T, e *Entry) [32]byte {
	t.Helper()
	var r [32]byte
	b, err := hex.DecodeString(e.Root)
	if err != nil || len(b) != 32 {
		t.Fatalf("root %q", e.Root)
	}
	copy(r[:], b)
	return r
}

// signOnce emulates one signp2mrtransaction input: Lookup, Signers, Sign.
// It returns the stateful position used and the signature.
func signOnce(t *testing.T, s *Store, root [32]byte, msg [32]byte) (uint64, []byte, error) {
	t.Helper()
	e, ok := s.Lookup(root)
	if !ok {
		t.Fatal("lookup")
	}
	signers, err := s.Signers(e)
	if err != nil {
		t.Fatal(err)
	}
	sg := signers[0].(*p2mr.SHRINCSSigner)
	sig, ctr, err := sg.State.Sign(msg)
	if err != nil {
		return 0, nil, err
	}
	if !shrincs.Verify(sg.PublicKey(), sig, msg) {
		t.Fatalf("position %d: signature rejected", ctr)
	}
	return ctr, sig, nil
}

func newStateful(t *testing.T, dir string) (*Store, [32]byte) {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.New("B", true, "")
	if err != nil {
		t.Fatal(err)
	}
	return s, rootOf(t, e)
}

// TestCrashAfterPersist: a signature was made (so the position was persisted
// first), then the process died, possibly mid-way through a later save that
// left a stale temp file. After restart the next position is past it.
func TestCrashAfterPersist(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	dir := t.TempDir()
	s, root := newStateful(t, dir)
	burned, _, err := signOnce(t, s, root, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	// Crash during a later save: the temp file is half written.
	if err := os.WriteFile(filepath.Join(dir, FileName+".tmp"), []byte(`{"version":1,"entr`), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := restart(t, dir)
	if got := s2.Entries()[0].Keys[0].Next; got != burned+1 {
		t.Fatalf("stored next %d, want %d", got, burned+1)
	}
	ctr, _, err := signOnce(t, s2, root, [32]byte{2})
	if err != nil || ctr <= burned {
		t.Fatalf("after restart: position %d (burned %d) %v", ctr, burned, err)
	}
	// The next save replaces the stale temp file.
	if b, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || len(b) == 0 {
		t.Fatal(err)
	}
}

// TestCorruptFileRefused: a torn keystore file must not be treated as empty
// (which would lose the positions); Open fails instead.
func TestCorruptFileRefused(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"version":1,"entries":[{"pol`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("corrupt keystore opened")
	}
	if _, err := Open(""); err == nil {
		t.Fatal("empty data directory accepted")
	}
}

// TestPersistFailureNoSignature makes the keystore directory read-only so
// the save fails: no signature, the position is not consumed, and after
// recovery every position is used once.
func TestPersistFailureNoSignature(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	s, root := newStateful(t, dir)
	if _, _, err := signOnce(t, s, root, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, FileName))
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	ctr, sig, err := signOnce(t, s, root, [32]byte{2})
	if err == nil || sig != nil {
		t.Fatalf("signed at %d although the reservation could not be saved", ctr)
	}
	if got := s.Entries()[0].Keys[0].Next; got != 1 {
		t.Fatalf("in-memory next moved to %d on failure", got)
	}
	after, _ := os.ReadFile(filepath.Join(dir, FileName))
	if string(before) != string(after) {
		t.Fatal("keystore changed on failure")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	used := map[uint64]bool{0: true}
	for i := 0; i < 3; i++ {
		ctr, _, err := signOnce(t, s, root, [32]byte{byte(10 + i)})
		if err != nil || used[ctr] {
			t.Fatalf("after recovery: position %d %v", ctr, err)
		}
		used[ctr] = true
	}
	if got := restart(t, dir).Entries()[0].Keys[0].Next; got != 4 {
		t.Fatalf("stored next %d, want 4", got)
	}
}

// TestExhaustionDocumentedFallback: once the stateful positions are used up
// the store's signer returns shrincs.ErrStateExhausted without moving the
// stored position, and (as shrincs documents) the caller can sign
// statelessly with the same key.
func TestExhaustionDocumentedFallback(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	dir := t.TempDir()
	s, root := newStateful(t, dir)
	capacity := shrincs.DefaultStructure.Capacity()
	for i := uint64(0); i < capacity; i++ {
		if ctr, _, err := signOnce(t, s, root, [32]byte{byte(i)}); err != nil || ctr != i {
			t.Fatalf("sign %d: position %d %v", i, ctr, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, _, err := signOnce(t, s, root, [32]byte{0xee}); !errors.Is(err, shrincs.ErrStateExhausted) {
			t.Fatalf("exhausted: %v", err)
		}
	}
	// p2mr.SHRINCSSigner.Sign surfaces the same error (no silent fallback).
	e, _ := s.Lookup(root)
	signers, _ := s.Signers(e)
	sg := signers[0].(*p2mr.SHRINCSSigner)
	if _, err := sg.Sign([32]byte{0xee}); !errors.Is(err, shrincs.ErrStateExhausted) {
		t.Fatalf("SHRINCSSigner.Sign: %v", err)
	}
	if got := restart(t, dir).Entries()[0].Keys[0].Next; got != capacity {
		t.Fatalf("stored next %d, want %d", got, capacity)
	}
	if testing.Short() {
		return
	}
	sig, err := sg.Key.SignStateless([32]byte{0xee}, nil)
	if err != nil || shrincs.IsStateful(sig[0]) || !shrincs.Verify(sg.PublicKey(), sig, [32]byte{0xee}) {
		t.Fatalf("stateless fallback: %v", err)
	}
}

// TestOneTxMoreInputsThanLeaves emulates signp2mrtransaction over a
// transaction with more inputs to the same stateful root than the key has
// positions: every position is used once and the extra inputs fail.
func TestOneTxMoreInputsThanLeaves(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	s, root := newStateful(t, t.TempDir())
	capacity := int(shrincs.DefaultStructure.Capacity())
	inputs := capacity + 3
	used := map[uint64]int{}
	failed := 0
	for vin := 0; vin < inputs; vin++ {
		ctr, _, err := signOnce(t, s, root, [32]byte{0x7e, byte(vin)})
		if errors.Is(err, shrincs.ErrStateExhausted) {
			failed++
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if prev, dup := used[ctr]; dup {
			t.Fatalf("position %d used by inputs %d and %d", ctr, prev, vin)
		}
		used[ctr] = vin
	}
	if len(used) != capacity || failed != inputs-capacity {
		t.Fatalf("signed %d, failed %d", len(used), failed)
	}
}

// TestRepeatedSameDigest signs one digest several times: each signature
// takes a new position.
func TestRepeatedSameDigest(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	s, root := newStateful(t, t.TempDir())
	m := [32]byte{0x5a}
	seen := map[uint64]string{}
	for i := 0; i < 4; i++ {
		ctr, sig, err := signOnce(t, s, root, m)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[ctr]; dup {
			t.Fatalf("position %d reused for the same digest", ctr)
		}
		for _, prev := range seen {
			if prev == string(sig) {
				t.Fatal("identical signature at two positions")
			}
		}
		seen[ctr] = string(sig)
	}
}

// TestRollbackRefused restores an older copy of p2mr_wallet.json (a backup
// taken before some stateful signatures) and restarts. DIP-P2MR (Wallet
// safety) requires signers to prevent reuse across backups: the reopened
// store must refuse stateful signing or skip past the used positions.
func TestRollbackRefused(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	dir := t.TempDir()
	s, root := newStateful(t, dir)
	path := filepath.Join(dir, FileName)
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var burned []uint64
	for i := 0; i < 2; i++ {
		ctr, _, err := signOnce(t, s, root, [32]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		burned = append(burned, ctr)
	}
	if err := os.WriteFile(path, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := restart(t, dir)
	ctr, _, err := signOnce(t, s2, root, [32]byte{0xbb})
	if err != nil {
		return // refusing stateful signing is acceptable
	}
	for _, b := range burned {
		if ctr <= b {
			t.Fatalf("position %d re-issued after restoring a backup", ctr)
		}
	}
}

// TestAliasedDataDirsShareSigner opens the same keystore through an
// absolute path, a symlink and a relative path. They must not yield
// independent stateful signers (which would both start at the same
// position).
func TestAliasedDataDirsShareSigner(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	base := t.TempDir()
	real := filepath.Join(base, "data")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	s1, root := newStateful(t, real)
	s2, err := Open(link)
	if err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(base); err != nil {
		t.Fatal(err)
	}
	s3, err := Open("data")
	os.Chdir(wd)
	if err != nil {
		t.Fatal(err)
	}
	used := map[uint64]string{}
	for name, s := range map[string]*Store{"absolute": s1, "symlink": s2, "relative": s3} {
		if _, ok := s.Lookup(root); !ok {
			// A Store opened before the entry existed does not see it;
			// that alone means it is a second, independent store.
			t.Fatalf("%s: separate store without the entry", name)
		}
		ctr, _, err := signOnce(t, s, root, [32]byte{byte(len(used))})
		if err != nil {
			continue
		}
		if prev, dup := used[ctr]; dup {
			t.Fatalf("position %d used via %s and %s", ctr, prev, name)
		}
		used[ctr] = name
	}
}

func TestIndependentWalletCopies(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	a, b := t.TempDir(), t.TempDir()
	s, root := newStateful(t, a)
	buf, err := os.ReadFile(filepath.Join(a, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(b, FileName), buf, 0600); err != nil {
		t.Fatal(err)
	}
	other, err := Open(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = signOnce(t, s, root, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = signOnce(t, other, root, [32]byte{2}); err == nil {
		t.Fatal("reused reservation")
	}
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	if _, _, err = signOnce(t, s, root, [32]byte{3}); err == nil {
		t.Fatal("missing guard accepted")
	}
}
