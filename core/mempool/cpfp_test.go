// SPDX-License-Identifier: MIT

package mempool

import (
	"sync"
	"testing"
)

func TestValidatedPairAtomic(t *testing.T) {
	prev := [32]byte{1}
	pid, h, parent := indexTestTx(t, prev, 0, 1)
	cid, _, child := indexTestTx(t, h, 0, 1)
	_, _, other := indexTestTx(t, prev, 0, 2)
	for _, tc := range []struct {
		name     string
		max      int
		conflict bool
		second   []byte
	}{
		{"capacity", 1, false, child}, {"conflict", 3, true, child}, {"unrelated", 2, false, other}, {"malformed", 2, false, []byte{0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := New(tc.max)
			if tc.conflict {
				if err := pool.Add(other); err != nil {
					t.Fatal(err)
				}
			}
			seq := pool.ChangeSequence()
			if err := pool.AddValidatedPair(parent, tc.second); err == nil || pool.ChangeSequence() != seq || pool.ContainsTxID(pid) || pool.ContainsTxID(cid) {
				t.Fatal("partial or invalid package")
			}
		})
	}
	pool := New(2)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = pool.AddValidatedPair(parent, child) }()
	}
	wg.Wait()
	if pool.Count() != 2 || !pool.ContainsTxID(pid) || !pool.ContainsTxID(cid) || pool.TotalBytes() != len(parent)+len(child) || !pool.SpendsOutpoint(pid, 0) {
		t.Fatal("inconsistent package indexes")
	}
}
