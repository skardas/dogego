// SPDX-License-Identifier: MIT

package node

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/rpc"
	"dogego/secp256k1"
	"dogego/wire"
)

const testFee = 1_000_000 // 0.01 DOGE

// P1: recentRejects is cleared when the tip changes
// (net_processing.cpp:981-989).
func TestRecentRejectsResetOnTipChange(t *testing.T) {
	resetTxRelay(t)
	h := [32]byte{0x01, 0x02}
	txRelay.AddRecentReject(h, "100:aa")
	if !txRelay.RecentlyRejected(h, "100:aa") {
		t.Fatal("reject not kept at the same tip")
	}
	if txRelay.RecentlyRejected(h, "101:bb") {
		t.Fatal("reject kept across a tip change")
	}
	if txRelay.RecentlyRejected(h, "100:aa") {
		t.Fatal("filter not cleared by the tip change")
	}
}

// P1 minimum proof: a rejected tx is not downloaded again, from the same
// or another peer, until the tip changes.
func TestTxRelayRejectedTxNotRequestedAgain(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("198.51.100.1:22556", false, false)
	b := f.addPeer("198.51.100.2:22556", false, false)
	// Non-standard version: IsStandardTx "version", DoS 0,
	// REJECT_NONSTANDARD (validation.cpp:641).
	bad := f.sign(f.funding, 0, 100_00000000-testFee, nil, func(tx *wire.Tx) { tx.Version = 7 })
	raw := txRaw(t, bad)
	_, err := f.pm.processTxMessage(a.addr, a.link.mw, raw, f.env())
	if err == nil {
		t.Fatal("non-standard tx accepted")
	}
	m, ok := a.nextCmd("reject", 2*time.Second)
	if !ok {
		t.Fatal("no reject sent")
	}
	rj, err := wire.DecodeRejectPayload(m.pl)
	if err != nil || rj.Code != wire.RejectNonstandard || rj.Reason != "version" {
		t.Fatalf("reject %+v err %v", rj, err)
	}
	if s := f.mb.Score(a.addr); s != 0 {
		t.Fatalf("score %d, want 0", s)
	}
	h := bad.TxHash()
	if !txRelay.RecentlyRejected(h, f.env().tip()) {
		t.Fatal("rejected tx not in recentRejects")
	}
	// Another peer announces it: no announcement, no getdata.
	inv, _ := wire.EncodeInvPayload([]wire.InvEntry{{Type: wire.InvTypeTx, Hash: h}})
	f.pm.handleTxInv(b.addr, inv, f.env())
	if n := txRelay.requests.Count(b.addr); n != 0 {
		t.Fatalf("rejected tx announced for download (%d)", n)
	}
	// The same tx sent again is not re-validated and not answered.
	if _, err := f.pm.processTxMessage(b.addr, b.link.mw, raw, f.env()); !errors.Is(err, errTxAlreadyHave) {
		t.Fatalf("second copy err %v, want already have", err)
	}
	if _, ok := b.nextCmd("reject", 200*time.Millisecond); ok {
		t.Fatal("second copy answered with reject")
	}
	// A new tip clears the filter (Core resets recentRejects per tip).
	if txRelay.RecentlyRejected(h, "new-tip") {
		t.Fatal("reject survived a tip change")
	}
}

// P1: an orphan whose parent is in recentRejects is dropped and its own
// txid rejected (net_processing.cpp:2041-2047, 2076-2082).
func TestTxRelayOrphanWithRejectedParentDropped(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("198.51.100.3:22556", false, false)
	parent := f.sign(f.funding, 1, 100_00000000-testFee, nil, func(tx *wire.Tx) { tx.Version = 7 })
	if _, err := f.pm.processTxMessage(a.addr, a.link.mw, txRaw(t, parent), f.env()); err == nil {
		t.Fatal("non-standard parent accepted")
	}
	child := f.sign(parent, 0, 100_00000000-2*testFee, nil, nil)
	_, err := f.pm.processTxMessage(a.addr, a.link.mw, txRaw(t, child), f.env())
	if !errors.Is(err, errOrphanRejectedParents) {
		t.Fatalf("child err %v, want orphan with rejected parents", err)
	}
	if f.orphans.Contains(mempool.TxIDDisplayHex(child.TxHash())) {
		t.Fatal("orphan with rejected parent kept")
	}
	if !txRelay.RecentlyRejected(child.TxHash(), f.env().tip()) {
		t.Fatal("orphan txid not rejected")
	}
	if n := txRelay.requests.Count(a.addr); n != 0 {
		t.Fatalf("rejected parent requested (%d announcements)", n)
	}
	if s := f.mb.Score(a.addr); s != 0 {
		t.Fatalf("score %d", s)
	}
}

// P8/P9 minimum proof: an orphan accepted after its parent is relayed, and
// relay goes to every peer, the primary included, but not back to the
// peer that sent it (it knows the tx).
func TestTxRelayAcceptedOrphanRelayedToAllPeers(t *testing.T) {
	f := newRelayFixture(t)
	primary := f.addPeer("203.0.113.10:22556", false, true)
	inbound := f.addPeer("203.0.113.11:40000", true, false)
	src := f.addPeer("203.0.113.12:22556", false, false)

	parent := f.sign(f.funding, 2, 100_00000000-testFee, nil, nil)
	child := f.sign(parent, 0, 100_00000000-2*testFee, nil, nil)
	_, err := f.pm.processTxMessage(src.addr, src.link.mw, txRaw(t, child), f.env())
	if !errors.Is(err, consensus.ErrOrphanTx) {
		t.Fatalf("child err %v, want orphan", err)
	}
	// The missing parent is now an announcement of the sender (Core adds
	// it with AddTxAnnouncement, net_processing.cpp:2048-2057).
	if n := txRelay.requests.Count(src.addr); n != 1 {
		t.Fatalf("parent announcements %d, want 1", n)
	}
	if got, _ := txRelay.requests.GetRequestable(src.addr, time.Now()); len(got) != 1 || got[0] != parent.TxHash() {
		t.Fatalf("requestable %v", got)
	}
	if txRelay.orphanPeer(mempool.TxIDDisplayHex(child.TxHash())) != src.addr {
		t.Fatal("orphan sender not recorded")
	}
	acc, err := f.pm.processTxMessage(src.addr, src.link.mw, txRaw(t, parent), f.env())
	if err != nil || len(acc) != 1 {
		t.Fatalf("parent err %v acc %d", err, len(acc))
	}
	if !f.pool.ContainsTxID(mempool.TxIDDisplayHex(child.TxHash())) {
		t.Fatal("orphan not accepted after its parent")
	}
	if f.orphans.Contains(mempool.TxIDDisplayHex(child.TxHash())) {
		t.Fatal("accepted orphan still in the orphan pool")
	}
	for _, p := range []*fakePeer{primary, inbound} {
		q := toSend(p)
		if !q[parent.TxHash()] || !q[child.TxHash()] {
			t.Fatalf("peer %s queue %v: want parent and orphan child", p.addr, q)
		}
	}
	if q := toSend(src); len(q) != 0 {
		t.Fatalf("source peer queue %v, want empty", q)
	}
	// The primary's trickle sends the parent before the child (fewer
	// ancestors first) and puts both in mapRelay.
	inv := f.flush(primary)
	if len(inv) != 2 || inv[0].Hash != parent.TxHash() || inv[1].Hash != child.TxHash() {
		t.Fatalf("primary inv %+v", inv)
	}
	for _, e := range inv {
		if _, ok := txRelay.relayGet(e.Hash); !ok {
			t.Fatal("announced tx not in mapRelay")
		}
	}
	// A second relay of the same tx is suppressed by filterInventoryKnown.
	f.pm.RelayTransaction(parent.TxHash())
	if q := toSend(primary); len(q) != 0 {
		t.Fatalf("known tx queued again: %v", q)
	}
}

// P7: an orphan that turns out invalid punishes the peer that sent it, with
// Core's nDoS (net_processing.cpp:1301-1312), not the parent's sender.
func TestTxRelayInvalidOrphanPunishesSender(t *testing.T) {
	f := newRelayFixture(t)
	bad := f.addPeer("198.51.100.20:22556", false, false)
	good := f.addPeer("198.51.100.21:22556", false, false)
	parent := f.sign(f.funding, 3, 100_00000000-testFee, nil, nil)
	sec := make([]byte, 32)
	sec[0] = 0x99
	wrong, _ := secp256k1.PrivKeyFromBytes(sec)
	child := f.sign(parent, 0, 100_00000000-2*testFee, wrong, nil)
	if _, err := f.pm.processTxMessage(bad.addr, bad.link.mw, txRaw(t, child), f.env()); !errors.Is(err, consensus.ErrOrphanTx) {
		t.Fatalf("child err %v", err)
	}
	if _, err := f.pm.processTxMessage(good.addr, good.link.mw, txRaw(t, parent), f.env()); err != nil {
		t.Fatalf("parent err %v", err)
	}
	if f.orphans.Contains(mempool.TxIDDisplayHex(child.TxHash())) {
		t.Fatal("invalid orphan kept")
	}
	if !txRelay.RecentlyRejected(child.TxHash(), f.env().tip()) {
		t.Fatal("invalid orphan not in recentRejects")
	}
	if !f.ban.IsBanned(net.ParseIP("198.51.100.20")) {
		t.Fatal("sender of the invalid orphan not banned (mandatory script failure, DoS 100)")
	}
	if f.ban.IsBanned(net.ParseIP("198.51.100.21")) || f.mb.Score(good.addr) != 0 {
		t.Fatal("parent sender punished")
	}
	if f.pm.linkFor(bad.addr) != nil {
		t.Fatal("banned peer still connected")
	}
	if q := toSend(good); !q[parent.TxHash()] && len(q) != 0 {
		t.Fatalf("queue %v", q)
	}
}

// P6: a witness inv is handled like MSG_TX and never scored; a witness tx
// before activation is rejected "no-witness-yet" with DoS 0 and stays out
// of recentRejects (validation.cpp:635, net_processing.cpp:2078).
func TestTxRelayWitnessBeforeActivation(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("198.51.100.30:22556", false, false)
	h := [32]byte{0xab, 0xcd}
	inv, _ := wire.EncodeInvPayload([]wire.InvEntry{{Type: wire.InvTypeWitnessTx, Hash: h}})
	f.pm.handleTxInv(a.addr, inv, f.env())
	if n := txRelay.requests.Count(a.addr); n != 1 {
		t.Fatalf("witness inv announcements %d, want 1", n)
	}
	if s := f.mb.Score(a.addr); s != 0 {
		t.Fatalf("witness inv scored %d", s)
	}
	e := f.env()
	e.Deps.Net = chain.MainnetDogecoin
	if chain.IsWitnessScheduled(e.Deps.Net) {
		t.Skip("mainnet schedules witness in this build")
	}
	tx := f.sign(f.funding, 4, 100_00000000-testFee, nil, nil)
	tx.Vin[0].Witness = [][]byte{{0x01}}
	_, err := f.pm.processTxMessage(a.addr, a.link.mw, txRaw(t, tx), e)
	if !errors.Is(err, ErrWitnessTxRejected) {
		t.Fatalf("err %v", err)
	}
	m, ok := a.nextCmd("reject", 2*time.Second)
	if !ok {
		t.Fatal("no reject")
	}
	rj, _ := wire.DecodeRejectPayload(m.pl)
	if rj.Code != wire.RejectNonstandard || rj.Reason != "no-witness-yet" {
		t.Fatalf("reject %+v", rj)
	}
	if s := f.mb.Score(a.addr); s != 0 {
		t.Fatalf("score %d", s)
	}
	if txRelay.RecentlyRejected(tx.TxHash(), e.tip()) {
		t.Fatal("witness tx put in recentRejects")
	}
}

func oversizedInvPayload(t *testing.T, n int) []byte {
	t.Helper()
	entries := make([]wire.InvEntry, n)
	for i := range entries {
		entries[i] = wire.InvEntry{Type: wire.InvTypeTx, Hash: [32]byte{byte(i), byte(i >> 8), byte(i >> 16)}}
	}
	var buf bytes.Buffer
	_ = wire.WriteCompactSize(&buf, uint64(n))
	for _, e := range entries {
		var b [36]byte
		b[0] = byte(e.Type)
		copy(b[4:], e.Hash[:])
		buf.Write(b[:])
	}
	return buf.Bytes()
}

// P3: inv or getdata with more than MAX_INV_SZ entries scores 20 and is
// dropped (net_processing.cpp:1714-1718, 1787-1791).
func TestOversizedInvAndGetDataScore20(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("198.51.100.40:22556", false, false)
	big := oversizedInvPayload(t, maxInvSz+1)
	if onPeerInv(a.addr, f.mb, big) {
		t.Fatal("oversized inv processed")
	}
	if s := f.mb.Score(a.addr); s != 20 {
		t.Fatalf("score %d want 20", s)
	}
	serve := GetDataServeEnv{}
	if f.pm.onPeerGetData(a.addr, f.mb, &serve, big) {
		t.Fatal("oversized getdata processed")
	}
	if s := f.mb.Score(a.addr); s != 40 {
		t.Fatalf("score %d want 40", s)
	}
	ok := oversizedInvPayload(t, maxInvSz)
	if !onPeerInv(a.addr, f.mb, ok) || !f.pm.onPeerGetData(a.addr, f.mb, &serve, ok) {
		t.Fatal("MAX_INV_SZ entries refused")
	}
	if s := f.mb.Score(a.addr); s != 40 {
		t.Fatalf("score %d want 40", s)
	}
}

// P11: the trickle sends at most 35 txs per round, fewest ancestors and
// then highest feerate first, skips txs the peer knows, and clears the
// queue of a peer that does not want tx invs until filterload/filterclear.
func TestTrickleLimitOrderKnownAndRelayFlag(t *testing.T) {
	f := newRelayFixture(t)
	p := f.addPeer("203.0.113.20:22556", false, false)
	var hashes [][32]byte
	for i := 0; i < 40; i++ {
		tx := f.sign(f.funding, uint32(10+i), 100_00000000-int64(testFee+i*10_000), nil, nil)
		if err := f.pool.Add(txRaw(t, tx)); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, tx.TxHash())
	}
	known := hashes[39] // highest fee
	p.link.txRelayState().AddKnown(known)
	for _, h := range hashes {
		f.pm.RelayTransaction(h)
	}
	if q := toSend(p); len(q) != 39 || q[known] {
		t.Fatalf("queue has %d entries (known queued: %v)", len(q), q[known])
	}
	first := f.flush(p)
	if len(first) != inventoryBroadcastMax {
		t.Fatalf("first round %d invs, want %d", len(first), inventoryBroadcastMax)
	}
	// Highest fee first: hashes[38] down to hashes[4].
	for i, e := range first {
		if want := hashes[38-i]; e.Hash != want {
			t.Fatalf("inv %d out of feerate order", i)
		}
	}
	second := f.flush(p)
	if len(second) != 4 {
		t.Fatalf("second round %d invs, want 4", len(second))
	}
	for _, e := range append(first, second...) {
		if e.Hash == known {
			t.Fatal("known tx announced")
		}
	}

	// fRelayTxes = false: the queue is dropped at the trickle.
	q := f.addPeer("203.0.113.21:22556", false, false)
	q.link.peer.RelayTxes = false
	f.pm.RelayTransaction(hashes[0])
	if inv := f.flush(q); len(inv) != 0 {
		t.Fatalf("peer with fRelayTxes=false got %d invs", len(inv))
	}
	if len(toSend(q)) != 0 {
		t.Fatal("queue kept for fRelayTxes=false")
	}
	HandleFilterClear(f.pm, q.addr) // fRelayTxes = true (net_processing.cpp:2762)
	f.pm.RelayTransaction(hashes[0])
	if inv := f.flush(q); len(inv) != 1 {
		t.Fatalf("after filterclear got %d invs, want 1", len(inv))
	}
}

// P11: the trickle runs on a Poisson timer, 5 s for inbound and 2 s for
// outbound peers (net_processing.cpp:3261-3267).
func TestTrickleIntervals(t *testing.T) {
	f := newRelayFixture(t)
	in := f.addPeer("203.0.113.30:40001", true, false)
	out := f.addPeer("203.0.113.31:22556", false, false)
	mean := func(p *fakePeer) time.Duration {
		st := p.link.txRelayState()
		var snap txRelayLinkSnap
		for _, s := range f.pm.txRelaySnapshot() {
			if s.addr == p.addr {
				snap = s
			}
		}
		now := time.Now()
		var sum time.Duration
		const n = 4000
		for i := 0; i < n; i++ {
			st.mu.Lock()
			st.nextInvSend = time.Time{}
			st.mu.Unlock()
			f.pm.txRelayHasWork(snap, st, RelayEnv{}, now)
			st.mu.Lock()
			sum += st.nextInvSend.Sub(now)
			st.mu.Unlock()
		}
		return sum / n
	}
	if m := mean(in); m < 4500*time.Millisecond || m > 5500*time.Millisecond {
		t.Fatalf("inbound mean %v, want about 5s", m)
	}
	if m := mean(out); m < 1800*time.Millisecond || m > 2200*time.Millisecond {
		t.Fatalf("outbound mean %v, want about 2s", m)
	}
	// Nothing queued at the due time: no send is pending afterwards, so a
	// tx queued later waits for the next Poisson time.
	st := out.link.txRelayState()
	st.mu.Lock()
	due := st.trickleDue
	st.mu.Unlock()
	if due {
		t.Fatal("empty trickle round left a send pending")
	}
}

// P12: getdata is answered from mapRelay, or from the mempool only for txs
// that entered it before the peer's last BIP35 mempool request; never from
// the tx index (net_processing.cpp:1183-1203).
func TestServeTxCoreRules(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("203.0.113.40:22556", true, false)
	tx := f.sign(f.funding, 5, 100_00000000-testFee, nil, nil)
	raw := txRaw(t, tx)
	if err := f.pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	env := GetDataServeEnv{Pool: f.pool}
	if _, ok := serveTx(env, tx.TxHash(), 0); ok {
		t.Fatal("mempool tx served without announcement or mempool request")
	}
	if _, ok := serveTx(env, tx.TxHash(), time.Now().Unix()-3600); ok {
		t.Fatal("tx newer than the mempool request served")
	}
	if got, ok := serveTx(env, tx.TxHash(), time.Now().Unix()); !ok || !bytes.Equal(got, raw) {
		t.Fatal("tx older than the mempool request not served")
	}
	txRelay.relayPut(tx.TxHash(), raw)
	if got, ok := serveTx(GetDataServeEnv{}, tx.TxHash(), 0); !ok || !bytes.Equal(got, raw) {
		t.Fatal("mapRelay tx not served")
	}
	_ = a
}

// P12/P19: the pooled parent of an announced PSTB child is served even if
// the parent was never announced (cpfp-spec section 6).
func TestServePSTBParentOfAnnouncedChild(t *testing.T) {
	f := newRelayFixture(t)
	parent, child := pstbShapePair(t, f)
	praw, craw := txRaw(t, parent), txRaw(t, child)
	if err := f.pool.Add(praw); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Add(craw); err != nil {
		t.Fatal(err)
	}
	env := GetDataServeEnv{Pool: f.pool}
	if _, ok := serveTx(env, parent.TxHash(), 0); ok {
		t.Fatal("parent served before the child was announced")
	}
	// A peer that sent us the child knows it before any announcement.
	known := true
	env.Known = func(h [32]byte) bool { return known && h == child.TxHash() }
	if got, ok := serveTx(env, parent.TxHash(), 0); !ok || !bytes.Equal(got, praw) {
		t.Fatal("parent not served to the peer that sent the PSTB child")
	}
	txRelay.relayPut(child.TxHash(), craw)
	known = false
	if _, ok := serveTx(env, parent.TxHash(), 0); ok {
		t.Fatal("parent served to a peer that was not sent the child")
	}
	known = true
	if got, ok := serveTx(env, parent.TxHash(), 0); !ok || !bytes.Equal(got, praw) {
		t.Fatal("parent of an announced PSTB child not served")
	}
	// Legacy path (no known-filter): only after the child was announced.
	env.Known = nil
	if _, ok := serveTx(env, parent.TxHash(), 0); !ok {
		t.Fatal("legacy: parent of an announced child not served")
	}
	resetTxRelay(t)
	if _, ok := serveTx(env, parent.TxHash(), 0); ok {
		t.Fatal("legacy: parent served before the child was announced")
	}
}

// pstbShapePair builds a [sweep, child] pair that passes the PSTB shape
// check (signatures are not valid for any chain; shape only).
func pstbShapePair(t *testing.T, f *relayFixture) (*wire.Tx, *wire.Tx) {
	t.Helper()
	sweep := pstbShapeSweep(t, f)
	child := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: sweep.TxHash(), PrevIdx: 0, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: 40_00000000, PkScript: f.pkScript}},
	}
	if !consensus.IsPSTBPairCandidate(sweep, child) {
		t.Fatal("test pair is not a PSTB pair")
	}
	return sweep, child
}

// P13: a BIP35 mempool request is answered on the next trickle with the
// pool's txs, and sets timeLastMempoolReq so getdata for them is served.
// Without NODE_BLOOM the peer is disconnected (net_processing.cpp:2608-2626).
func TestMempoolRequestAnsweredOnTrickle(t *testing.T) {
	f := newRelayFixture(t)
	p := f.addPeer("203.0.113.50:40002", true, false)
	f.pm.SetLocalServices(chain.ServiceNetwork)
	if f.pm.handleMempoolRequest(p.addr) {
		t.Fatal("mempool request accepted without NODE_BLOOM")
	}
	f.pm.SetLocalServices(chain.ServiceNetwork | chain.ServiceBloom)
	if !f.pm.handleMempoolRequest(p.addr) {
		t.Fatal("mempool request refused with NODE_BLOOM")
	}
	if p.link.mw.mempoolReqTime.Load() != 0 {
		t.Fatal("mempool request time set before the reply")
	}
	inv := f.flush(p)
	if len(inv) != f.pool.Count() {
		t.Fatalf("BIP35 reply %d invs, pool %d", len(inv), f.pool.Count())
	}
	if p.link.mw.mempoolReqTime.Load() == 0 || p.link.txRelayState().MempoolReqTime() == 0 {
		t.Fatal("timeLastMempoolReq not set")
	}
	if _, ok := serveTx(GetDataServeEnv{Pool: f.pool}, f.funding.TxHash(), p.link.mw.mempoolReqTime.Load()); !ok {
		t.Fatal("pooled tx not served after the BIP35 reply")
	}
}

// P14: feefilter values outside MoneyRange are ignored
// (net_processing.cpp:2769); the filter we send is rounded by
// FeeFilterRounder, at least the min relay fee, sent only to peers with
// version >= 70013, then on a Poisson timer.
func TestFeeFilterCoreRules(t *testing.T) {
	f := newRelayFixture(t)
	p := f.addPeer("203.0.113.60:22556", false, false)
	f.pm.handleFeeFilter(p.addr, wire.EncodeFeeFilterPayload(uint64(consensus.MaxMoney)+1))
	if v := f.pm.linkFor(p.addr).peerFeeFilter; v != 0 {
		t.Fatalf("out of range feefilter stored: %d", v)
	}
	f.pm.handleFeeFilter(p.addr, wire.EncodeFeeFilterPayload(500_000))
	if v := f.pm.linkFor(p.addr).peerFeeFilter; v != 500_000 {
		t.Fatalf("feefilter %d", v)
	}

	old := f.addPeer("203.0.113.61:22556", false, false)
	old.link.peer.ProtocolVersion = feeFilterVersion - 1
	f.flush(old)
	if _, ok := old.nextCmd("feefilter", 200*time.Millisecond); ok {
		t.Fatal("feefilter sent to a peer below FEEFILTER_VERSION")
	}

	q := f.addPeer("203.0.113.62:22556", false, false)
	st := q.link.txRelayState()
	var snap txRelayLinkSnap
	for _, s := range f.pm.txRelaySnapshot() {
		if s.addr == q.addr {
			snap = s
		}
	}
	now := time.Now()
	f.pm.maybeSendFeeFilter(snap, st, f.pool, now)
	m, ok := q.nextCmd("feefilter", 2*time.Second)
	if !ok {
		t.Fatal("no feefilter")
	}
	v, _ := wire.DecodeFeeFilterPayload(m.pl)
	if v < consensus.MinRelayTxFeePerKB() {
		t.Fatalf("feefilter %d below min relay fee %d", v, consensus.MinRelayTxFeePerKB())
	}
	st.mu.Lock()
	next := st.nextFeeFilterSend
	st.mu.Unlock()
	if !next.After(now) {
		t.Fatal("next feefilter time not scheduled")
	}
	// Same value again at the next due time: not re-sent.
	st.mu.Lock()
	st.nextFeeFilterSend = time.Time{}
	st.mu.Unlock()
	f.pm.maybeSendFeeFilter(snap, st, f.pool, now)
	if _, ok := q.nextCmd("feefilter", 200*time.Millisecond); ok {
		t.Fatal("unchanged feefilter re-sent")
	}
}

func TestFeeFilterRounderMatchesCore(t *testing.T) {
	r := newFeeFilterRounder(defaultMinRelayTxFeePerKB)
	// feeset = {0} U {50000 * 1.05^k <= 1e9} (policy/fees.cpp:491-498).
	if r.set[0] != 0 || r.set[1] != 50000 {
		t.Fatalf("feeset starts %v", r.set[:2])
	}
	last := r.set[len(r.set)-1]
	if last > maxFeeRatePerKB || last*feeSpacing <= maxFeeRatePerKB {
		t.Fatalf("feeset ends at %v", last)
	}
	if got := r.round(0); got != 0 {
		t.Fatalf("round(0)=%d", got)
	}
	in := map[uint64]bool{}
	for _, v := range r.set {
		in[uint64(v)] = true
	}
	up, down := 0, 0
	for i := 0; i < 3000; i++ {
		got := r.round(1_000_000)
		if !in[got] {
			t.Fatalf("round gave %d, not a bucket", got)
		}
		if got >= 1_000_000 {
			up++
		} else {
			down++
		}
	}
	// Down with probability 2/3 (policy/fees.cpp:503).
	if frac := float64(down) / 3000; math.Abs(frac-2.0/3) > 0.05 {
		t.Fatalf("rounded down %.2f of the time, want 0.67", frac)
	}
	if got := r.round(2e9); uint64(last) != got {
		t.Fatalf("round above MAX_FEERATE %d want %v", got, last)
	}
}

func TestPoissonNextSendMean(t *testing.T) {
	now := time.Now()
	var sum time.Duration
	const n = 20000
	for i := 0; i < n; i++ {
		d := poissonNextSend(now, 10*time.Second).Sub(now)
		if d < 0 {
			t.Fatal("negative delay")
		}
		sum += d
	}
	if m := sum / n; m < 9500*time.Millisecond || m > 10500*time.Millisecond {
		t.Fatalf("mean %v want about 10s", m)
	}
}

// P2: notfound ends the in-flight request so the next announcer is asked
// (net_processing.cpp:2777-2791); a large notfound is ignored.
func TestNotFoundMovesRequestToNextPeer(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("203.0.113.70:22556", false, false)
	b := f.addPeer("203.0.113.71:22556", false, false)
	h := [32]byte{0x55}
	inv, _ := wire.EncodeInvPayload([]wire.InvEntry{{Type: wire.InvTypeTx, Hash: h}})
	f.pm.handleTxInv(a.addr, inv, f.env())
	f.pm.handleTxInv(b.addr, inv, f.env())
	now := time.Now()
	ga, _ := txRelay.requests.GetRequestable(a.addr, now)
	gb, _ := txRelay.requests.GetRequestable(b.addr, now)
	if len(ga)+len(gb) != 1 {
		t.Fatalf("requestable a=%d b=%d, want one peer", len(ga), len(gb))
	}
	first, second := a, b
	if len(gb) == 1 {
		first, second = b, a
	}
	txRelay.requests.RequestedTx(first.addr, h, now.Add(getDataTxInterval))
	if g, _ := txRelay.requests.GetRequestable(second.addr, now); len(g) != 0 {
		t.Fatal("second peer asked while a request is in flight")
	}
	nf, _ := wire.EncodeNotFound([]wire.InvEntry{{Type: wire.InvTypeTx, Hash: h}})
	f.pm.handleTxNotFound(first.addr, nf)
	if g, _ := txRelay.requests.GetRequestable(second.addr, now); len(g) != 1 {
		t.Fatal("notfound did not move the request to the other peer")
	}
	// More than MAX_PEER_TX_IN_FLIGHT + MAX_BLOCKS_IN_TRANSIT_PER_PEER
	// entries: ignored.
	txRelay.requests.RequestedTx(second.addr, h, now.Add(getDataTxInterval))
	entries := []wire.InvEntry{{Type: wire.InvTypeTx, Hash: h}}
	for i := 0; i < maxPeerTxInFlight+maxBlocksInTransitPerPeer; i++ {
		entries = append(entries, wire.InvEntry{Type: wire.InvTypeTx, Hash: [32]byte{0x66, byte(i)}})
	}
	big, _ := wire.EncodeNotFound(entries)
	f.pm.handleTxNotFound(second.addr, big)
	if n := txRelay.requests.CountInFlight(second.addr); n != 1 {
		t.Fatalf("oversized notfound processed (in flight %d)", n)
	}
}

// P2: the send loop asks for announced txs with getdata, one request per
// tx across peers, and never for txs already known.
func TestSendTxRequestsGetData(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("203.0.113.80:22556", false, false)
	h := [32]byte{0x42, 0x42}
	inv, _ := wire.EncodeInvPayload([]wire.InvEntry{
		{Type: wire.InvTypeTx, Hash: h},
		{Type: wire.InvTypeTx, Hash: f.funding.TxHash()}, // in the mempool
	})
	f.pm.handleTxInv(a.addr, inv, f.env())
	var snap txRelayLinkSnap
	for _, s := range f.pm.txRelaySnapshot() {
		if s.addr == a.addr {
			snap = s
		}
	}
	f.pm.sendTxRequests(snap, f.pm.relayEnv, time.Now())
	m, ok := a.nextCmd("getdata", 2*time.Second)
	if !ok {
		t.Fatal("no getdata")
	}
	got, _ := wire.DecodeInvPayload(m.pl)
	if len(got) != 1 || got[0].Hash != h {
		t.Fatalf("getdata %+v", got)
	}
	if n := txRelay.requests.CountInFlight(a.addr); n != 1 {
		t.Fatalf("in flight %d", n)
	}
	// Answer: the tx arrives; the request is done.
	f.pm.handleTxNotFound(a.addr, m.pl)
	if n := txRelay.requests.CountInFlight(a.addr); n != 0 {
		t.Fatalf("in flight %d after notfound", n)
	}
}

// P4/P5: scores are per connection, start at 0 and end with it.
func TestMisbehaviorPerConnection(t *testing.T) {
	m := NewMisbehaviorTracker(rpc.NewMemoryBanManager())
	m.Note("1.2.3.4:1000", 60, "a")
	m.Note("1.2.3.4:2000", 60, "b")
	if m.Score("1.2.3.4:1000") != 60 || m.Score("1.2.3.4:2000") != 60 {
		t.Fatal("scores not per connection")
	}
	if m.ban.IsBanned(net.ParseIP("1.2.3.4")) {
		t.Fatal("two connections under the threshold summed into a ban")
	}
	m.Forget("1.2.3.4:1000")
	if m.Score("1.2.3.4:1000") != 0 || m.Score("1.2.3.4:2000") != 60 {
		t.Fatal("Forget dropped the wrong score")
	}
}

// P4: addnode peers are never punished; local peers are disconnected but
// not banned; a ban disconnects every connection of the address, the
// primary included (net_processing.cpp:2805-2830, net.cpp:494-502).
func TestMisbehaviorCorePunishment(t *testing.T) {
	f := newRelayFixture(t)
	add := f.addPeer("192.0.2.5:22556", false, false)
	f.pm.mu.Lock()
	f.pm.preferredAddrs = []string{add.addr}
	f.pm.mu.Unlock()
	f.mb.Note(add.addr, 100, "test")
	if f.ban.IsBanned(net.ParseIP("192.0.2.5")) || f.pm.linkFor(add.addr) == nil {
		t.Fatal("addnode peer punished")
	}

	local := f.addPeer("127.0.0.1:5555", true, false)
	f.mb.Note(local.addr, 100, "test")
	if f.ban.IsBanned(net.ParseIP("127.0.0.1")) {
		t.Fatal("local peer banned")
	}
	if f.pm.linkFor(local.addr) != nil {
		t.Fatal("local peer not disconnected")
	}

	prim := f.addPeer("192.0.2.9:22556", false, true)
	other := f.addPeer("192.0.2.9:40000", true, false)
	f.mb.Note(other.addr, 99, "test")
	if f.pm.linkFor(other.addr) == nil {
		t.Fatal("disconnected below the threshold")
	}
	f.mb.Note(other.addr, 1, "test")
	if !f.ban.IsBanned(net.ParseIP("192.0.2.9")) {
		t.Fatal("not banned at the threshold")
	}
	if f.pm.linkFor(other.addr) != nil || f.pm.linkFor(prim.addr) != nil {
		t.Fatal("ban did not disconnect every connection of the address")
	}
}

func TestMisbehaviorBanPolicy(t *testing.T) {
	ban := rpc.NewMemoryBanManager()
	m := NewMisbehaviorTracker(ban)
	m.SetBanPolicy(50, 3600)
	m.Note("192.0.2.77:22556", 49, "a")
	if ban.IsBanned(net.ParseIP("192.0.2.77")) {
		t.Fatal("banned below -banscore")
	}
	m.Note("192.0.2.77:22556", 1, "b")
	if !ban.IsBanned(net.ParseIP("192.0.2.77")) {
		t.Fatal("not banned at -banscore")
	}
}

// P3/P17: Core's nDoS per reject reason (validation.cpp line in comments of
// coreTxRejectTable). Reasons a Core peer can send for a tx that was valid
// at its own tip are all DoS 0.
func TestClassifyTxRejectCoreDoS(t *testing.T) {
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{}}, Vout: []wire.TxOut{{Value: 1}}}
	cases := []struct {
		err    error
		reason string
		code   int
		dos    int
		send   bool
	}{
		{consensus.ErrCoinbaseImmature, "bad-txns-premature-spend-of-coinbase", wire.RejectInvalid, 0, true},
		{consensus.ErrNonFinalTx, "non-final", wire.RejectNonstandard, 0, true},
		{consensus.ErrSequenceLock, "non-BIP68-final", wire.RejectNonstandard, 0, true},
		{consensus.ErrMinRelayFee, "mempool min fee not met", wire.RejectInsufficientFee, 0, true},
		{consensus.ErrTxSigops, "bad-txns-too-many-sigops", wire.RejectNonstandard, 0, true},
		{fmt.Errorf("input 0: %w", consensus.ErrSpendInMempool), "txn-mempool-conflict", rejectConflict, 0, false},
		{consensus.ErrAbsurdlyHighFee, "absurdly-high-fee", rejectHighFee, 0, false},
		{consensus.ErrTxInMempool, "txn-already-in-mempool", rejectAlreadyKnown, 0, false},
		{consensus.ErrSpendOnChain, "bad-txns-inputs-spent", wire.RejectDuplicate, 0, true},
		{consensus.ErrMempoolCoinbase, "coinbase", wire.RejectInvalid, 100, true},
		{errors.New("consensus: bad-txns-in-belowout (1 < 2)"), "bad-txns-in-belowout", wire.RejectInvalid, 100, true},
		{errors.New("consensus: bad-txns-vin-empty"), "bad-txns-vin-empty", wire.RejectInvalid, 10, true},
		{errors.New("consensus: script-verify: input 0: SIG_HIGH_S"), "non-mandatory-script-verify-flag (script-verify: input 0: SIG_HIGH_S)", wire.RejectNonstandard, 0, true},
		{errors.New("consensus: script-verify: input 0: EQUALVERIFY"), "mandatory-script-verify-flag-failed (script-verify: input 0: EQUALVERIFY)", wire.RejectInvalid, 100, true},
		// consensus.MempoolRejectReason words an error it cannot name like
		// Core CheckInputs (validation.cpp:1531); it is not a script
		// result, so it still scores 0.
		{errors.New("something DogeGo-only"), "mandatory-script-verify-flag-failed (something DogeGo-only)", wire.RejectInvalid, 0, true},
	}
	for _, c := range cases {
		st := classifyTxReject(c.err, tx)
		if !st.invalid || st.reason != c.reason || st.code != c.code || st.dos != c.dos || st.sendable() != c.send {
			t.Errorf("%v: got %+v sendable=%v, want reason %q code 0x%x dos %d send %v", c.err, st, st.sendable(), c.reason, c.code, c.dos, c.send)
		}
	}
	if st := classifyTxReject(consensus.ErrNodeSyncing, tx); st.invalid {
		t.Fatal("node syncing classified invalid")
	}
	long := classifyTxReject(errors.New("consensus: bad-txns-"+strings.Repeat("x", 200)), tx)
	if len(long.p2pReason()) != maxRejectMessageLength {
		t.Fatalf("reason length %d", len(long.p2pReason()))
	}
}

// P15: a reject is never sent with an internal code and the reason is cut
// at 111 characters.
func TestTxRejectMessageCoreShape(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("203.0.113.90:22556", false, false)
	tx := f.sign(f.funding, 6, 100_00000000-testFee, nil, nil)
	answerTxReject(tx, a.addr, a.link.mw, f.mb, classifyTxReject(fmt.Errorf("x: %w", consensus.ErrSpendInMempool), tx))
	if _, ok := a.nextCmd("reject", 200*time.Millisecond); ok {
		t.Fatal("reject sent with internal code 0x102")
	}
	answerTxReject(tx, a.addr, a.link.mw, f.mb, classifyTxReject(errors.New("consensus: bad-txns-"+strings.Repeat("y", 300)), tx))
	m, ok := a.nextCmd("reject", 2*time.Second)
	if !ok {
		t.Fatal("no reject")
	}
	rj, _ := wire.DecodeRejectPayload(m.pl)
	if len(rj.Reason) != maxRejectMessageLength || rj.Code != wire.RejectInvalid {
		t.Fatalf("reject code 0x%x reason length %d", rj.Code, len(rj.Reason))
	}
}

// Legacy direct inv (solo mode, wallet) also fills mapRelay so the peer can
// fetch what it was told about.
func TestLegacyInvFillsMapRelay(t *testing.T) {
	f := newRelayFixture(t)
	tx := f.sign(f.funding, 7, 100_00000000-testFee, nil, nil)
	raw := txRaw(t, tx)
	if err := f.pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() { _, _, _ = wire.ReadMessage(c2, relayTestMagic) }()
	if err := RelayTxToPeer(NewMsgWriter(c1, relayTestMagic), raw, 0, f.pool, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, ok := txRelay.relayGet(tx.TxHash()); !ok || !bytes.Equal(got, raw) {
		t.Fatal("legacy inv did not fill mapRelay")
	}
}

// P2: announcements per peer are capped at 5000; non-preferred (inbound)
// and overloaded peers are delayed 2 s each (net_processing.cpp:592-617).
func TestTxAnnouncementLimitsAndDelays(t *testing.T) {
	f := newRelayFixture(t)
	in := f.addPeer("203.0.113.100:40003", true, false)
	out := f.addPeer("203.0.113.101:22556", false, false)
	now := time.Now()
	h := [32]byte{0x71}
	f.pm.addTxAnnouncement(in.link, h, now)
	f.pm.addTxAnnouncement(out.link, h, now)
	if g, _ := txRelay.requests.GetRequestable(in.addr, now.Add(time.Second)); len(g) != 0 {
		t.Fatal("inbound announcement not delayed")
	}
	if g, _ := txRelay.requests.GetRequestable(out.addr, now); len(g) != 1 {
		t.Fatal("outbound announcement delayed")
	}
	for i := 0; i < maxPeerTxInFlight; i++ {
		hh := [32]byte{0x72, byte(i)}
		txRelay.requests.ReceivedInv(out.addr, hh, true, now)
		txRelay.requests.RequestedTx(out.addr, hh, now.Add(time.Minute))
	}
	h2 := [32]byte{0x73}
	f.pm.addTxAnnouncement(out.link, h2, now)
	if g, _ := txRelay.requests.GetRequestable(out.addr, now.Add(time.Second)); containsHash(g, h2) {
		t.Fatal("overloaded peer not delayed")
	}
	if g, _ := txRelay.requests.GetRequestable(out.addr, now.Add(2*time.Second)); !containsHash(g, h2) {
		t.Fatal("overloaded peer delay longer than 2s")
	}
	for i := txRelay.requests.Count(in.addr); i < maxPeerTxAnnouncements; i++ {
		txRelay.requests.ReceivedInv(in.addr, [32]byte{0x74, byte(i), byte(i >> 8)}, false, now)
	}
	f.pm.addTxAnnouncement(in.link, [32]byte{0x75}, now)
	if n := txRelay.requests.Count(in.addr); n != maxPeerTxAnnouncements {
		t.Fatalf("announcements %d, want cap %d", n, maxPeerTxAnnouncements)
	}
}

func containsHash(list [][32]byte, h [32]byte) bool {
	for _, x := range list {
		if x == h {
			return true
		}
	}
	return false
}

// A header of a block marked invalid locally is DoS 0 in Core
// (validation.cpp:3366); with bans now closing the primary too, scoring it
// would drop a Core primary that is simply on the other chain.
func TestHeadersMarkedInvalidNotMisbehaviour(t *testing.T) {
	_, _, mis := InboundHeadersErrorPolicy(errors.New("headers: block 9685e4257557… is marked invalid"))
	if mis {
		t.Fatal("header of a locally invalid block scored")
	}
}
