// SPDX-License-Identifier: MIT

package node

import (
	"crypto/rand"
	"encoding/binary"
	"hash/maphash"
	"sort"
	"sync"
	"time"
)

// Transaction download scheduling, a port of the TxRequestTracker that
// Dogecoin Core 1.14 (e979efe06) uses in net_processing.cpp (src/txrequest.h).
// Constants are net_processing.cpp:55-72.
const (
	maxPeerTxInFlight      = 100              // MAX_PEER_TX_IN_FLIGHT
	maxPeerTxAnnouncements = 5000             // MAX_PEER_TX_ANNOUNCEMENTS
	nonPrefPeerTxDelay     = 2 * time.Second  // NONPREF_PEER_TX_DELAY
	overloadedPeerTxDelay  = 2 * time.Second  // OVERLOADED_PEER_TX_DELAY
	getDataTxInterval      = 30 * time.Second // GETDATA_TX_INTERVAL
	maxGetDataSz           = 1000             // MAX_GETDATA_SZ
)

type txAnnState uint8

const (
	txAnnCandidate txAnnState = iota // announced, waiting for reqtime / its turn
	txAnnRequested                   // getdata sent, waiting until expiry
	txAnnCompleted                   // tx, notfound or timeout seen; kept to never ask this peer again
)

type txAnnouncement struct {
	peer      string
	hash      [32]byte
	state     txAnnState
	preferred bool
	reqtime   time.Time // CANDIDATE: earliest request time
	expiry    time.Time // REQUESTED: timeout
	seq       uint64    // announcement order
	priority  uint64    // random tie-break among candidates (Core: salted hash)
}

// txRequestTracker keeps one announcement per (peer, txhash) and decides
// which peer is asked for which transaction, following the rules in
// Core's txrequest.h:
//   - nothing is requested while another request for the same txhash is in
//     flight;
//   - a peer is never asked twice for the same txhash unless the
//     announcement was forgotten in between;
//   - a candidate is not requested before its reqtime;
//   - among ready candidates, preferred peers win, then a uniformly random
//     one (a salted hash, fixed per announcement);
//   - when only completed announcements remain for a txhash they are all
//     forgotten.
type txRequestTracker struct {
	mu     sync.Mutex
	byTx   map[[32]byte]map[string]*txAnnouncement
	byPeer map[string]map[[32]byte]*txAnnouncement
	// inFlight counts REQUESTED announcements per peer (CountInFlight).
	inFlight map[string]int
	seq      uint64
	seed     maphash.Seed
	salt     uint64
}

func newTxRequestTracker() *txRequestTracker {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &txRequestTracker{
		byTx:     map[[32]byte]map[string]*txAnnouncement{},
		byPeer:   map[string]map[[32]byte]*txAnnouncement{},
		inFlight: map[string]int{},
		seed:     maphash.MakeSeed(),
		salt:     binary.LittleEndian.Uint64(b[:]),
	}
}

func (t *txRequestTracker) priorityOf(peer string, h [32]byte) uint64 {
	var mh maphash.Hash
	mh.SetSeed(t.seed)
	var s [8]byte
	binary.LittleEndian.PutUint64(s[:], t.salt)
	_, _ = mh.Write(s[:])
	_, _ = mh.Write(h[:])
	_, _ = mh.WriteString(peer)
	return mh.Sum64()
}

// ReceivedInv adds a CANDIDATE announcement; no-op when one already exists
// for (peer, txhash) in any state.
func (t *txRequestTracker) ReceivedInv(peer string, h [32]byte, preferred bool, reqtime time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.byPeer[peer][h]; ok {
		return
	}
	t.seq++
	a := &txAnnouncement{peer: peer, hash: h, state: txAnnCandidate, preferred: preferred, reqtime: reqtime, seq: t.seq, priority: t.priorityOf(peer, h)}
	if t.byTx[h] == nil {
		t.byTx[h] = map[string]*txAnnouncement{}
	}
	t.byTx[h][peer] = a
	if t.byPeer[peer] == nil {
		t.byPeer[peer] = map[[32]byte]*txAnnouncement{}
	}
	t.byPeer[peer][h] = a
}

func (t *txRequestTracker) removeLocked(a *txAnnouncement) {
	if a.state == txAnnRequested {
		if t.inFlight[a.peer]--; t.inFlight[a.peer] <= 0 {
			delete(t.inFlight, a.peer)
		}
	}
	if m := t.byTx[a.hash]; m != nil {
		delete(m, a.peer)
		if len(m) == 0 {
			delete(t.byTx, a.hash)
		}
	}
	if m := t.byPeer[a.peer]; m != nil {
		delete(m, a.hash)
		if len(m) == 0 {
			delete(t.byPeer, a.peer)
		}
	}
}

func (t *txRequestTracker) setStateLocked(a *txAnnouncement, s txAnnState) {
	if a.state == s {
		return
	}
	if a.state == txAnnRequested {
		if t.inFlight[a.peer]--; t.inFlight[a.peer] <= 0 {
			delete(t.inFlight, a.peer)
		}
	}
	if s == txAnnRequested {
		t.inFlight[a.peer]++
	}
	a.state = s
}

// cleanupTxLocked forgets every announcement of h when only COMPLETED ones remain.
func (t *txRequestTracker) cleanupTxLocked(h [32]byte) {
	m := t.byTx[h]
	for _, a := range m {
		if a.state != txAnnCompleted {
			return
		}
	}
	for _, a := range m {
		t.removeLocked(a)
	}
}

// DisconnectedPeer forgets all announcements of a peer.
func (t *txRequestTracker) DisconnectedPeer(peer string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	anns := t.byPeer[peer]
	hashes := make([][32]byte, 0, len(anns))
	for h, a := range anns {
		hashes = append(hashes, h)
		t.removeLocked(a)
	}
	for _, h := range hashes {
		t.cleanupTxLocked(h)
	}
}

// ForgetTxHash forgets every announcement of a txhash (the tx was received,
// rejected or mined).
func (t *txRequestTracker) ForgetTxHash(h [32]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, a := range t.byTx[h] {
		t.removeLocked(a)
	}
}

// ReceivedResponse marks a CANDIDATE or REQUESTED announcement COMPLETED (tx
// or notfound received from that peer).
func (t *txRequestTracker) ReceivedResponse(peer string, h [32]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.byPeer[peer][h]
	if !ok {
		return
	}
	t.setStateLocked(a, txAnnCompleted)
	t.cleanupTxLocked(h)
}

// RequestedTx marks (peer, h) REQUESTED until expiry. Core only calls it for
// a txhash GetRequestable just returned for that peer.
func (t *txRequestTracker) RequestedTx(peer string, h [32]byte, expiry time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.byPeer[peer][h]
	if !ok || a.state != txAnnCandidate {
		return
	}
	t.setStateLocked(a, txAnnRequested)
	a.expiry = expiry
}

// Count is the number of tracked announcements of a peer (Core Count).
func (t *txRequestTracker) Count(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byPeer[peer])
}

// CountInFlight is the number of REQUESTED announcements of a peer.
func (t *txRequestTracker) CountInFlight(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inFlight[peer]
}

// HasCandidates reports whether the peer has announcements that may still
// be requested (cheap pre-check for the send loop).
func (t *txRequestTracker) HasCandidates(peer string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byPeer[peer]) > t.inFlight[peer]
}

// Size is the total number of announcements.
func (t *txRequestTracker) Size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, m := range t.byPeer {
		n += len(m)
	}
	return n
}

// txExpiredRequest is one request that timed out (Core's expired list).
type txExpiredRequest struct {
	peer string
	hash [32]byte
}

// GetRequestable first times out REQUESTED announcements whose expiry passed
// (they become COMPLETED), then returns the txhashes that should now be
// requested from peer, in announcement order.
func (t *txRequestTracker) GetRequestable(peer string, now time.Time) ([][32]byte, []txExpiredRequest) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var expired []txExpiredRequest
	if len(t.inFlight) > 0 {
		var done [][32]byte
		for p, n := range t.inFlight {
			if n == 0 {
				continue
			}
			for _, a := range t.byPeer[p] {
				if a.state == txAnnRequested && !a.expiry.After(now) {
					expired = append(expired, txExpiredRequest{peer: a.peer, hash: a.hash})
					done = append(done, a.hash)
				}
			}
		}
		for _, e := range expired {
			if a, ok := t.byPeer[e.peer][e.hash]; ok {
				t.setStateLocked(a, txAnnCompleted)
			}
		}
		for _, h := range done {
			t.cleanupTxLocked(h)
		}
	}
	var out []*txAnnouncement
	for h, a := range t.byPeer[peer] {
		if a.state != txAnnCandidate || a.reqtime.After(now) {
			continue
		}
		if t.bestCandidateLocked(h, now) == a {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	hashes := make([][32]byte, len(out))
	for i, a := range out {
		hashes[i] = a.hash
	}
	return hashes, expired
}

// bestCandidateLocked returns the ready candidate that should be requested
// for h, or nil when a request for h is already in flight.
func (t *txRequestTracker) bestCandidateLocked(h [32]byte, now time.Time) *txAnnouncement {
	var best *txAnnouncement
	for _, a := range t.byTx[h] {
		switch a.state {
		case txAnnRequested:
			return nil
		case txAnnCandidate:
			if a.reqtime.After(now) {
				continue
			}
			if best == nil || (a.preferred && !best.preferred) ||
				(a.preferred == best.preferred && a.priority < best.priority) {
				best = a
			}
		}
	}
	return best
}
