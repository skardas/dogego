// SPDX-License-Identifier: MIT

package store

import (
	"encoding/binary"
	"sync"
	"testing"

	"dogego/pow"
)

// Rejected siblings trigger background reconciliation as the next header
// arrives. Once both operations finish the cache must reflect the last write,
// even when the height just went down. A monotonic max would break rewinds.
func TestSegmentReconcileDuringSiblingReplacement(t *testing.T) {
	genesis := make([]byte, 80)
	j, err := OpenHeaderChain(t.TempDir(), genesis)
	if err != nil {
		t.Fatal(err)
	}
	if j.seg == nil {
		t.Fatal("need segmented journal")
	}
	parent := pow.BlockHashLE(genesis)
	sibling := make([]byte, 80)
	copy(sibling[4:36], parent[:])

	check := func(height int64, header []byte) {
		t.Helper()
		tip, err := j.TipHeight()
		if err != nil || tip != height {
			t.Fatalf("tip = %d, %v, want %d", tip, err, height)
		}
		count, err := j.Count()
		if err != nil || count != height+1 {
			t.Fatalf("count = %d, %v, want %d", count, err, height+1)
		}
		live, hash, ok := j.TipSnapshotNoWait()
		if !ok || live != height || hash != pow.BlockHashHex(header) {
			t.Fatalf("live tip = %d %s, want %d %s", live, hash, height, pow.BlockHashHex(header))
		}
	}
	overlap := func(write func() error) {
		t.Helper()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				j.ReconcileCountCacheFromDisk()
			}()
		}
		close(start)
		err := write()
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
	}
	for nonce := uint32(1); nonce <= 16; nonce++ {
		binary.LittleEndian.PutUint32(sibling[76:], nonce)
		overlap(func() error { return j.AppendWireHeaderBatch(sibling) })
		check(1, sibling)
		overlap(func() error { return j.TruncateToHeight(0) })
		check(0, genesis)
	}
}
