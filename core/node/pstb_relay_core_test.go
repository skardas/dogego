// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"testing"
	"time"

	"dogego/consensus"
	"dogego/mempool"
)

// Core pstbrelay::ProcessChild runs before AlreadyHave and
// AcceptToMemoryPool (net_processing.cpp:2039-2048): a tx with one input
// whose parent is a kept sweep is tried as a package and then the handler
// returns, whatever the result. A failed package sends no reject, adds
// nothing to recentRejects, keeps no orphan and requests nothing; only a
// member DoS scores (pstbrelay.cpp ProcessChild). Here the package fails
// with "package-not-pstb-pair" (the fixture chain has no PSTB phase), a
// failure of no member, so nobody scores and the sweep stays kept.
func TestPSTBChildOfKeptSweepHandledLikeCore(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("198.51.100.40:22556", false, false)
	parent, child := pstbShapePair(t, f)
	pid := mempool.TxIDDisplayHex(parent.TxHash())
	if !pstbParents.Add(txRaw(t, parent), parent, "198.51.100.41:22556") {
		t.Fatal("sweep not kept")
	}
	t.Cleanup(func() { pstbParents.Remove(pid) })

	acc, err := f.pm.processTxMessage(a.addr, a.link.mw, txRaw(t, child), f.env())
	if err == nil || len(acc) != 0 {
		t.Fatalf("package accepted: %v %d", err, len(acc))
	}
	if errors.Is(err, consensus.ErrOrphanTx) {
		t.Fatalf("child went the orphan path: %v", err)
	}
	if _, ok := a.nextCmd("reject", 300*time.Millisecond); ok {
		t.Fatal("reject sent for a child handled by ProcessChild")
	}
	cid := mempool.TxIDDisplayHex(child.TxHash())
	if f.orphans.Contains(cid) {
		t.Fatal("child kept as an orphan")
	}
	if txRelay.RecentlyRejected(child.TxHash(), f.env().tip()) {
		t.Fatal("child added to recentRejects")
	}
	if n := txRelay.requests.Count(a.addr); n != 0 {
		t.Fatalf("parent requested (%d announcements)", n)
	}
	if s := f.mb.Score(a.addr); s != 0 {
		t.Fatalf("child peer score %d", s)
	}
	if s := f.mb.Score("198.51.100.41:22556"); s != 0 {
		t.Fatalf("sweep peer score %d", s)
	}
	if !pstbParents.Contains(pid) {
		t.Fatal("sweep dropped after a failure of no member")
	}
}
