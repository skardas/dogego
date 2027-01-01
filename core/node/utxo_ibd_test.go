// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"testing"
	"time"

	"dogego/store"
)

func TestSyncUtxoCacheBulkIBDPassBudget(t *testing.T) {
	c := &BlockStoreCtx{
		Utxo:          nil,
		Journal:       nil,
		Raw:           nil,
		TxIndex:       nil,
		contiguousTip: 8000,
	}
	// nil deps: SyncUtxoCache returns early without panic.
	if err := c.SyncUtxoCache(); err != nil {
		t.Fatalf("nil deps: %v", err)
	}
}

func TestUtxoIBDSyncStrideBacklog(t *testing.T) {
	// Document expected stride tightening when chainActive lags stored bodies.
	cases := []struct {
		cont, utxoTip int64
		wantMax       int64
	}{
		{8000, 7500, 128},
		{8000, 6500, 64},
		{8000, 3000, 32},
	}
	for _, tc := range cases {
		interval := int64(128)
		backlog := tc.cont - tc.utxoTip
		if backlog > 4096 {
			interval = 32
		} else if backlog > 1024 {
			interval = 64
		}
		if interval > tc.wantMax {
			t.Fatalf("cont=%d utxo=%d interval=%d want<=%d", tc.cont, tc.utxoTip, interval, tc.wantMax)
		}
	}
}

// A sync under u.mu can move the contiguous tip, and the tip callback calls
// onContiguousAdvance again on the same goroutine. That nested call must
// return at once: mu is not reentrant (a header reorg during the startup
// replay ramp deadlocked the node this way).
func TestUtxoIBDSyncNestedAdvanceDoesNotBlock(t *testing.T) {
	u := newUtxoIBDSync("")
	u.mu.Lock() // held by the running sync
	u.syncing.Store(true)
	done := make(chan struct{})
	go func() {
		u.onContiguousAdvance(&BlockStoreCtx{contiguousTip: 100}, &store.UtxoCache{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("nested onContiguousAdvance blocked on the sync lock")
	}
	u.syncing.Store(false)
	u.mu.Unlock()
}
