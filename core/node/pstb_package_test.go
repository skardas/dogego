// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"dogego/consensus"
	"dogego/wire"
)

func cacheTx(i int, pad int) ([]byte, *wire.Tx) {
	tx := &wire.Tx{
		Version: 2,
		Vin:     []wire.TxIn{{PrevHash: [32]byte{byte(i), byte(i >> 8), 0xcc}, PrevIdx: uint32(i), Sequence: 1}},
		Vout:    []wire.TxOut{{Value: 1, PkScript: make([]byte, pad)}},
	}
	raw, err := tx.Serialize()
	if err != nil {
		panic(err)
	}
	return raw, tx
}

func TestPSTBParentCacheLimits(t *testing.T) {
	c := newPSTBParentCache()
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	tick := func() { now = now.Add(time.Second) }

	// Per peer: at most 10; a peer at the limit gets no new entry and keeps
	// its old ones (Core pstbrelay.cpp Keep: "not keeping low-fee PSTB
	// parent ... peer=%d already has %u", MAX_LOWFEE_PARENTS_PER_PEER).
	var first, eleventh string
	for i := 0; i < 12; i++ {
		raw, tx := cacheTx(i, 10)
		id := fmt.Sprintf("%x", reverse(tx.TxHash()))
		switch i {
		case 0:
			first = id
		case 10:
			eleventh = id
		}
		if got := c.Add(raw, tx, "peerA"); got != (i < pstbCacheMaxPerPeer) {
			t.Fatalf("add %d: %v", i, got)
		}
		tick()
	}
	if n, _, per := c.Stats(); n != pstbCacheMaxPerPeer || per["peerA"] != pstbCacheMaxPerPeer {
		t.Fatalf("per-peer limit: %d %v", n, per)
	}
	if !c.Contains(first) {
		t.Fatal("an old entry of the peer was evicted for a new one")
	}
	if c.Contains(eleventh) {
		t.Fatal("entry over the per-peer limit cached")
	}
	// Total: at most 100 over many peers.
	for i := 100; i < 400; i++ {
		raw, tx := cacheTx(i, 10)
		c.Add(raw, tx, fmt.Sprintf("peer%d", i%40))
		tick()
	}
	if n, _, per := c.Stats(); n != pstbCacheMaxEntries {
		t.Fatalf("total limit: %d", n)
	} else {
		for p, k := range per {
			if k > pstbCacheMaxPerPeer {
				t.Fatalf("peer %s has %d", p, k)
			}
		}
	}
	// Bytes: at most 5 MB.
	big := newPSTBParentCache()
	big.now = c.now
	for i := 0; i < 20; i++ {
		raw, tx := cacheTx(1000+i, 400_000)
		big.Add(raw, tx, fmt.Sprintf("p%d", i))
		tick()
	}
	if n, b, _ := big.Stats(); b > pstbCacheMaxBytes || n == 0 || n >= 20 {
		t.Fatalf("byte limit: %d entries %d bytes", n, b)
	}
	if raw, tx := cacheTx(5000, pstbCacheMaxBytes+1); big.Add(raw, tx, "x") {
		t.Fatal("oversized entry cached")
	}
	// Expiry after 20 minutes.
	exp := newPSTBParentCache()
	exp.now = func() time.Time { return now }
	raw, tx := cacheTx(7000, 10)
	id := fmt.Sprintf("%x", reverse(tx.TxHash()))
	exp.Add(raw, tx, "p")
	now = now.Add(pstbCacheExpiry - time.Second)
	if !exp.Contains(id) {
		t.Fatal("expired too early")
	}
	now = now.Add(2 * time.Second)
	if exp.Contains(id) {
		t.Fatal("not expired after 20 minutes")
	}
	// Disconnect cleanup and duplicates.
	d := newPSTBParentCache()
	raw, tx = cacheTx(8000, 10)
	d.Add(raw, tx, "gone")
	d.Add(raw, tx, "other") // duplicate: stays with the first peer
	if n, _, _ := d.Stats(); n != 1 {
		t.Fatal("duplicate stored twice")
	}
	if d.RemovePeer("gone") != 1 || len(d.IDs()) != 0 {
		t.Fatal("disconnect cleanup")
	}
}

type spentUtxo map[[32]byte]bool

func (s spentUtxo) UnspentOutpoint(h [32]byte, _ uint32) (int64, []byte, bool) {
	return 1, nil, !s[h]
}

func TestPSTBParentCachePruneSpent(t *testing.T) {
	c := newPSTBParentCache()
	rawA, a := cacheTx(1, 10)
	rawB, b := cacheTx(2, 10)
	c.Add(rawA, a, "p")
	c.Add(rawB, b, "p")
	if n := c.PruneSpent(spentUtxo{a.Vin[0].PrevHash: true}); n != 1 || len(c.IDs()) != 1 {
		t.Fatalf("pruned %d, left %v", n, c.IDs())
	}
}

func reverse(h [32]byte) [32]byte {
	for i := 0; i < 16; i++ {
		h[i], h[31-i] = h[31-i], h[i]
	}
	return h
}

// A peer that does not take the package only sees a fee reject: no
// misbehaviour for package failures that are policy.
func TestPackagePolicyErrIsNotMisbehaviour(t *testing.T) {
	for _, r := range []string{consensus.PackageReasonFeeTooLow, consensus.PackageReasonMempoolFull, consensus.PackageReasonConflict,
		consensus.PackageReasonMissingInputs, consensus.PackageReasonTooLarge, consensus.PackageReasonNotPSTBPair, consensus.PackageReasonMaxFee} {
		err := packagePolicyErr(&consensus.PackageError{Reason: r})
		if !errors.Is(err, consensus.ErrMinRelayFee) || !mempoolRejectIsPolicy(err) {
			t.Fatalf("%s: %v", r, err)
		}
	}
	// An invalid member keeps its own error (a bad signature is still punished).
	inner := errors.New("mandatory-script-verify-flag-failed")
	if err := packagePolicyErr(&consensus.PackageError{Reason: "child-invalid:x", Err: inner}); err != inner {
		t.Fatalf("invalid child: %v", err)
	}
}
