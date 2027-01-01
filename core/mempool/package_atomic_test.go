// SPDX-License-Identifier: MIT

package mempool

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func pkgAtomicTx(t *testing.T, prev [32]byte, vout uint32, pad int) (string, [32]byte, []byte) {
	t.Helper()
	return indexTestTx(t, prev, vout, pad)
}

func TestAddPackageAllOrNothing(t *testing.T) {
	coin := [32]byte{0xa1}
	pid, ph, parent := pkgAtomicTx(t, coin, 0, 1)
	cid, _, child := pkgAtomicTx(t, ph, 0, 1)
	_, _, rival := pkgAtomicTx(t, ph, 0, 2) // spends the parent output like child

	t.Run("capacity", func(t *testing.T) {
		p := New(1)
		var adds atomic.Int32
		p.SetOnAdd(func([]byte) { adds.Add(1) })
		seq := p.ChangeSequence()
		_, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child}})
		if !errors.Is(err, ErrPackageMempoolFull) || p.Count() != 0 || p.ChangeSequence() != seq {
			t.Fatalf("err %v count %d", err, p.Count())
		}
		time.Sleep(20 * time.Millisecond)
		if adds.Load() != 0 {
			t.Fatal("notification for a failed package")
		}
	})
	t.Run("conflict_second_member", func(t *testing.T) {
		p := New(10)
		// A pooled tx already spends the coin the second member needs.
		_, _, other := pkgAtomicTx(t, [32]byte{0xb2}, 0, 1)
		_, oh, _ := pkgAtomicTx(t, [32]byte{0xb2}, 0, 1)
		if err := p.Add(other); err != nil {
			t.Fatal(err)
		}
		_, _, c2 := pkgAtomicTx(t, oh, 0, 3)  // spends other:0 (pooled spender none yet)
		_, _, dbl := pkgAtomicTx(t, oh, 0, 4) // second spender of other:0
		if err := p.Add(dbl); err != nil {
			t.Fatal(err)
		}
		_, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, c2}})
		if !errors.Is(err, ErrSpendConflict) || p.ContainsTxID(pid) {
			t.Fatalf("partial package: err %v parent pooled %v", err, p.ContainsTxID(pid))
		}
	})
	t.Run("duplicate_input_inside_package", func(t *testing.T) {
		p := New(10)
		_, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child, rival}})
		if !errors.Is(err, ErrSpendConflict) || p.Count() != 0 {
			t.Fatalf("err %v count %d", err, p.Count())
		}
	})
	t.Run("duplicate_member", func(t *testing.T) {
		p := New(10)
		if _, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, parent}}); err == nil || p.Count() != 0 {
			t.Fatal("duplicate member accepted")
		}
	})
	t.Run("present_member_skipped", func(t *testing.T) {
		p := New(10)
		if err := p.Add(parent); err != nil {
			t.Fatal(err)
		}
		res, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child}})
		if err != nil || !res.Present[0] || res.Added[0] || !res.Added[1] || !p.ContainsTxID(cid) || p.Count() != 2 {
			t.Fatalf("res %+v err %v", res, err)
		}
	})
	t.Run("paused", func(t *testing.T) {
		p := New(10)
		p.SetPaused(true)
		if _, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child}}); !errors.Is(err, ErrPoolPaused) || p.Count() != 0 {
			t.Fatal(err)
		}
	})
}

func TestAddPackageReplaceInOneStep(t *testing.T) {
	coin := [32]byte{0xc3}
	oldID, oh, old := pkgAtomicTx(t, coin, 0, 1)
	oldChildID, _, oldChild := pkgAtomicTx(t, oh, 0, 1)
	newID, nh, repl := pkgAtomicTx(t, coin, 0, 5)
	newChildID, _, newChild := pkgAtomicTx(t, nh, 0, 5)
	p := New(10)
	for _, r := range [][]byte{old, oldChild} {
		if err := p.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	// The expected removal set is stale (the child is missing): nothing changes.
	if _, err := p.AddPackage(PackageInsert{Raws: [][]byte{repl, newChild}, Replace: []string{oldID}, ExpectRemoved: []string{oldID}}); !errors.Is(err, ErrPackageChanged) {
		t.Fatal(err)
	}
	if !p.ContainsTxID(oldID) || !p.ContainsTxID(oldChildID) || p.ContainsTxID(newID) {
		t.Fatal("pool changed on a stale replacement")
	}
	res, err := p.AddPackage(PackageInsert{Raws: [][]byte{repl, newChild}, Replace: []string{oldID}, ExpectRemoved: []string{oldID, oldChildID}})
	if err != nil || len(res.Replaced) != 2 || p.ContainsTxID(oldID) || p.ContainsTxID(oldChildID) || !p.ContainsTxID(newID) || !p.ContainsTxID(newChildID) {
		t.Fatalf("res %+v err %v", res, err)
	}
}

func TestAddPackageEvictsOnlyCheaperLeaves(t *testing.T) {
	coin := [32]byte{0xd4}
	_, ph, parent := pkgAtomicTx(t, coin, 0, 1)
	cid, _, child := pkgAtomicTx(t, ph, 0, 1)
	pid := TxIDDisplayHex(ph)
	lowID, _, low := pkgAtomicTx(t, [32]byte{0xd5}, 0, 1)
	maps := func(lowFee int64) func() (map[string]int64, map[string]int) {
		return func() (map[string]int64, map[string]int) {
			return map[string]int64{lowID: lowFee}, map[string]int{lowID: len(low)}
		}
	}
	// Room for two: the package (two members) must push the pooled tx out.
	p := New(2)
	if err := p.Add(low); err != nil {
		t.Fatal(err)
	}
	_, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child}, FeeKoinu: 1000, VSize: 200, EvictionMaps: maps(1_000_000)})
	if !errors.Is(err, ErrPackageMempoolFull) || !p.ContainsTxID(lowID) || p.ContainsTxID(pid) {
		t.Fatalf("a cheaper package evicted a better tx: %v", err)
	}
	res, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child}, FeeKoinu: 1_000_000, VSize: 200, EvictionMaps: maps(1)})
	if err != nil || p.ContainsTxID(lowID) || !p.ContainsTxID(pid) || !p.ContainsTxID(cid) || len(res.Evicted) != 1 {
		t.Fatalf("res %+v err %v", res, err)
	}
	if p.MinRelayFeePerKB() == 0 {
		t.Fatal("eviction must raise the rolling minimum fee")
	}
}

func TestDependentParentLeavesWithChild(t *testing.T) {
	coin := [32]byte{0xe6}
	_, ph, parent := pkgAtomicTx(t, coin, 0, 1)
	cid, _, child := pkgAtomicTx(t, ph, 0, 1)
	pid := TxIDDisplayHex(ph)
	p := New(2)
	if _, err := p.AddPackage(PackageInsert{Raws: [][]byte{parent, child}, DependentParent: true}); err != nil {
		t.Fatal(err)
	}
	if !p.IsDependentParent(pid) {
		t.Fatal("parent not marked")
	}
	newID, _, better := pkgAtomicTx(t, [32]byte{0xe7}, 0, 1)
	fees := map[string]int64{pid: 0, cid: 10, newID: 1_000_000}
	sizes := map[string]int{pid: len(parent), cid: len(child), newID: len(better)}
	if err := p.AddWithEviction(better, fees, sizes); err != nil {
		t.Fatal(err)
	}
	if p.ContainsTxID(cid) || p.ContainsTxID(pid) || !p.ContainsTxID(newID) {
		t.Fatalf("below-floor parent stayed without its child: parent %v child %v", p.ContainsTxID(pid), p.ContainsTxID(cid))
	}
	if p.IsDependentParent(pid) {
		t.Fatal("stale dependent mark")
	}
}

func TestPruneExpiredRemovesDescendants(t *testing.T) {
	p := New(100)
	p.SetPolicy(300, 1)
	coin := [32]byte{0xf8}
	pid, ph, parent := pkgAtomicTx(t, coin, 0, 1)
	cid, _, child := pkgAtomicTx(t, ph, 0, 1)
	for _, r := range [][]byte{parent, child} {
		if err := p.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	p.addedAt[pid] = time.Now().Unix() - 7200 // only the parent is old
	p.mu.Unlock()
	if n := p.PruneExpired(); n != 2 || p.ContainsTxID(cid) || p.ContainsTxID(pid) {
		t.Fatalf("pruned %d; child left without parent: %v", n, p.ContainsTxID(cid))
	}
}

func TestAddPackageConcurrentConflicts(t *testing.T) {
	coin := [32]byte{0x19}
	aID, ah, a := pkgAtomicTx(t, coin, 0, 1)
	acID, _, ac := pkgAtomicTx(t, ah, 0, 1)
	bID, bh, b := pkgAtomicTx(t, coin, 0, 2)
	bcID, _, bc := pkgAtomicTx(t, bh, 0, 2)
	for round := 0; round < 50; round++ {
		p := New(10)
		var wg sync.WaitGroup
		var okA, okB atomic.Int32
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if i%2 == 0 {
					if _, err := p.AddPackage(PackageInsert{Raws: [][]byte{a, ac}}); err == nil {
						okA.Add(1)
					}
				} else if _, err := p.AddPackage(PackageInsert{Raws: [][]byte{b, bc}}); err == nil {
					okB.Add(1)
				}
			}(i)
		}
		wg.Wait()
		hasA := p.ContainsTxID(aID) && p.ContainsTxID(acID)
		hasB := p.ContainsTxID(bID) && p.ContainsTxID(bcID)
		if p.Count() != 2 || hasA == hasB || (hasA && okB.Load() != 0) || (hasB && okA.Load() != 0) {
			t.Fatalf("round %d: count %d A %v B %v okA %d okB %d", round, p.Count(), hasA, hasB, okA.Load(), okB.Load())
		}
		if p.TotalBytes() != map[bool]int{true: len(a) + len(ac), false: len(b) + len(bc)}[hasA] {
			t.Fatal("byte accounting")
		}
	}
}
