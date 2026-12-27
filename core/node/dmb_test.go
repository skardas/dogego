// SPDX-License-Identifier: MIT

package node

import (
	"sync/atomic"
	"testing"
	"time"

	"dogego/chain"
	"dogego/wire"
)

func TestChooseDMBCandidate(t *testing.T) {
	svc := map[string]uint64{
		"a": chain.ServiceNetwork | chain.ServiceWitness,
		"b": chain.ServiceNetwork | chain.ServiceDMB, // no witness
		"c": chain.ServiceNetwork | chain.ServiceWitness | chain.ServiceDMB,
	}
	look := func(a string) (uint64, bool) { s, ok := svc[a]; return s, ok }
	if got := chooseDMBCandidate("orig", []string{"a", "b", "c"}, look); got != "c" {
		t.Fatalf("got %s", got)
	}
	if got := chooseDMBCandidate("orig", []string{"a", "b", "x"}, look); got != "orig" {
		t.Fatalf("got %s", got)
	}
}

func sweepRaw(t *testing.T, tag byte) []byte {
	t.Helper()
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: [32]byte{tag}, Sequence: 0xffffffff, Witness: [][]byte{[]byte("DMS2....")}}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDMBWalletTracksOnlySweeps(t *testing.T) {
	w := &dmbWallet{pending: map[string]struct{}{}}
	w.NoteLocalTx(sweepRaw(t, 1))
	plain := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{2}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, _ := plain.Serialize()
	w.NoteLocalTx(raw)
	if len(w.pending) != 1 {
		t.Fatalf("pending %d", len(w.pending))
	}
	// Disabled relay, non-DMB peers and peers without tx relay are skipped.
	now := time.Now()
	if w.PeerReady(chain.MainnetDogecoin, chain.ServiceWitness|chain.ServiceDMB, true, nil, nil, now) != nil {
		t.Fatal("sent without a pool")
	}
	SetWalletBroadcast(false)
	defer SetWalletBroadcast(true)
	if w.PeerReady(chain.Regtest, chain.ServiceWitness|chain.ServiceDMB, true, nil, func([]byte) error { return nil }, now) != nil {
		t.Fatal("sent with -walletbroadcast=0")
	}
}

// Blocks arriving faster than the settle delay push a pending reorg step
// back, but never past dmbReorgMaxDefer; runs never overlap.
func TestDMBReorgSchedulerCapsDeferral(t *testing.T) {
	oldSettle, oldMax := dmbReorgSettle, dmbReorgMaxDefer
	dmbReorgSettle, dmbReorgMaxDefer = 40*time.Millisecond, 200*time.Millisecond
	defer func() { dmbReorgSettle, dmbReorgMaxDefer = oldSettle, oldMax }()
	var s dmbReorgScheduler
	if s.deferIfPending() {
		t.Fatal("nothing pending")
	}
	ran := make(chan time.Time, 4)
	var inRun, overlap atomic.Int32
	start := time.Now()
	s.schedule(func() {
		if inRun.Add(1) > 1 {
			overlap.Store(1)
		}
		time.Sleep(20 * time.Millisecond)
		inRun.Add(-1)
		ran <- time.Now()
	})
	// Keep pushing back every 10ms (a fast catch-up).
	stop := time.After(400 * time.Millisecond)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	var at time.Time
loop:
	for {
		select {
		case at = <-ran:
			break loop
		case <-tick.C:
			s.deferIfPending()
		case <-stop:
			t.Fatal("step starved by continuous advances")
		}
	}
	if d := at.Sub(start); d > 300*time.Millisecond {
		t.Fatalf("ran after %v, cap is %v", d, dmbReorgMaxDefer)
	}
	if s.active() {
		t.Fatal("still pending after run")
	}
	// Two steps queued while one runs are executed by serialized runs.
	s.schedule(func() { time.Sleep(30 * time.Millisecond); ran <- time.Now() })
	time.Sleep(50 * time.Millisecond)
	s.schedule(func() { ran <- time.Now() })
	s.run()
	for i := 0; i < 2; i++ {
		select {
		case <-ran:
		case <-time.After(time.Second):
			t.Fatal("step lost")
		}
	}
	if overlap.Load() != 0 {
		t.Fatal("runs overlapped")
	}
}

// Gossiped NODE_DMB bits do not count for the last-slot preference; only
// bits a tried peer reported in its own version message do.
func TestVerifiedServicesOfIgnoresGossip(t *testing.T) {
	b := NewAddrBook()
	addr := "8.8.8.8:22556"
	b.NoteServices(addr, chain.ServiceNetwork|chain.ServiceWitness|chain.ServiceDMB)
	if _, ok := b.VerifiedServicesOf(addr); ok {
		t.Fatal("gossiped services trusted")
	}
	if got := chooseDMBCandidate("orig", []string{addr}, b.VerifiedServicesOf); got != "orig" {
		t.Fatalf("gossip-only DMB address chosen: %s", got)
	}
	b.NoteSuccess(addr)
	b.NoteVerifiedServices(addr, chain.ServiceNetwork|chain.ServiceWitness|chain.ServiceDMB)
	if got := chooseDMBCandidate("orig", []string{addr}, b.VerifiedServicesOf); got != addr {
		t.Fatalf("verified DMB address not chosen: %s", got)
	}
}
