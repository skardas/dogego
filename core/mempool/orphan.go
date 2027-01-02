// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package mempool

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"dogego/wire"
)

const (
	DefaultMaxOrphans = 100
	MaxOrphansCap     = 1000
	// maxOrphanTxWeight matches Core MAX_STANDARD_TX_WEIGHT orphan admission (net_processing.cpp).
	maxOrphanTxWeight = 400_000
)

// OrphanPool holds transactions whose prevouts are not yet available (P2P orphan handling).
type OrphanPool struct {
	mu        sync.Mutex
	max       int
	byID      map[string][]byte
	byParent  map[string]map[string]struct{}
	byPeer    map[string]map[string]struct{} // peer addr -> orphan display txid
	expiresAt map[string]int64               // display txid -> unix expiry (Core COrphanTx nExpireTime)
	peerOf    map[string]string              // display txid -> peer that sent it (Core COrphanTx fromPeer)
	nextSweep int64                          // Core LimitOrphanTxSize nNextSweep
	now       func() int64                   // clock (tests)
}

// NewOrphanPool creates an orphan pool with Core-like default limits.
func NewOrphanPool(maxEntries int) *OrphanPool {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxOrphans
	}
	if maxEntries > MaxOrphansCap {
		maxEntries = MaxOrphansCap
	}
	return &OrphanPool{
		max:       maxEntries,
		byID:      make(map[string][]byte),
		byParent:  make(map[string]map[string]struct{}),
		byPeer:    make(map[string]map[string]struct{}),
		expiresAt: make(map[string]int64),
		peerOf:    make(map[string]string),
		now:       func() int64 { return time.Now().Unix() },
	}
}

// PeerOf returns the peer that sent the orphan (Core COrphanTx fromPeer),
// "" when unknown.
func (o *OrphanPool) PeerOf(displayTxid string) string {
	if o == nil {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.peerOf[displayTxid]
}

// MaxEntries returns the configured orphan pool capacity.
func (o *OrphanPool) MaxEntries() int {
	if o == nil {
		return 0
	}
	return o.max
}

// Count returns the number of stored orphan transactions.
func (o *OrphanPool) Count() int {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.byID)
}

// Contains returns true if the orphan pool already holds this display txid.
func (o *OrphanPool) Contains(displayTxid string) bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.byID[displayTxid]
	return ok
}

// SnapshotIDs returns display txids currently in the orphan pool (newest-unspecified order).
func (o *OrphanPool) SnapshotIDs(limit int) []string {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if limit <= 0 || limit > len(o.byID) {
		limit = len(o.byID)
	}
	out := make([]string, 0, limit)
	for id := range o.byID {
		out = append(out, id)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// GetRaw returns a copy of raw tx bytes for an orphan transaction by display txid.
func (o *OrphanPool) GetRaw(displayTxid string) ([]byte, bool) {
	if o == nil {
		return nil, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	raw, ok := o.byID[displayTxid]
	if !ok || len(raw) == 0 {
		return nil, false
	}
	return append([]byte(nil), raw...), true
}

// SerializedSizes returns display txid to serialized byte length for a capped sample.
// Legacy Dogecoin transactions use that length as virtual size.
func (o *OrphanPool) SerializedSizes(limit int) map[string]int {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if limit <= 0 || limit > len(o.byID) {
		limit = len(o.byID)
	}
	out := make(map[string]int, limit)
	n := 0
	for id, raw := range o.byID {
		if len(raw) > 0 {
			out[id] = len(raw)
		}
		n++
		if n >= limit {
			break
		}
	}
	return out
}

// Add stores raw tx bytes keyed by display txid; parentTxIDs lists missing mempool parents.
// fromPeer is the P2P peer that announced the tx (Core EraseOrphansFor on disconnect).
func (o *OrphanPool) Add(raw []byte, parentTxIDs []string, fromPeer string) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("orphan: empty tx")
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return "", fmt.Errorf("orphan: decode: %w", err)
	}
	// Core AddOrphanTx: ignore orphans with GetTransactionWeight >= MAX_STANDARD_TX_WEIGHT.
	if wt, werr := wire.TransactionWeight(tx); werr != nil || wt >= maxOrphanTxWeight {
		return "", fmt.Errorf("orphan: tx too large (weight %d)", wt)
	}
	id := txidDisplayHex(tx.TxHash())
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, dup := o.byID[id]; dup {
		return id, nil
	}
	cp := append([]byte(nil), raw...)
	o.byID[id] = cp
	o.expiresAt[id] = o.now() + OrphanTxExpireTime
	if fromPeer != "" {
		o.peerOf[id] = fromPeer
	}
	for _, p := range parentTxIDs {
		if p == "" {
			continue
		}
		if o.byParent[p] == nil {
			o.byParent[p] = make(map[string]struct{})
		}
		o.byParent[p][id] = struct{}{}
	}
	if fromPeer != "" {
		if o.byPeer[fromPeer] == nil {
			o.byPeer[fromPeer] = make(map[string]struct{})
		}
		o.byPeer[fromPeer][id] = struct{}{}
	}
	// Core LimitOrphanTxSize runs after the insert: the expiry sweep, then
	// random eviction down to the limit (the new orphan may go too).
	o.limitLocked()
	return id, nil
}

// limitLocked is Core LimitOrphanTxSize: every OrphanTxExpireInterval
// after the next expiry, drop expired orphans; then evict random orphans
// (the first txid at or after a random hash) while above the limit.
func (o *OrphanPool) limitLocked() int {
	now := o.now()
	if o.nextSweep <= now {
		minExp := now + OrphanTxExpireTime - OrphanTxExpireInterval
		for id, exp := range o.expiresAt {
			if exp <= now {
				o.removeLocked(id)
			} else if exp < minExp {
				minExp = exp
			}
		}
		o.nextSweep = minExp + OrphanTxExpireInterval
	}
	evicted := 0
	for len(o.byID) > o.max {
		ids := make([]string, 0, len(o.byID))
		for id := range o.byID {
			ids = append(ids, id)
		}
		// Core orders uint256 keys by their bytes from the last one, which
		// is the display hex order.
		sort.Strings(ids)
		var r [32]byte
		_, _ = rand.Read(r[:])
		target := hex.EncodeToString(r[:])
		i := sort.SearchStrings(ids, target)
		if i == len(ids) {
			i = 0
		}
		o.removeLocked(ids[i])
		evicted++
	}
	return evicted
}

// RemoveByPeer drops all orphans announced by a disconnected peer (Core EraseOrphansFor).
func (o *OrphanPool) RemoveByPeer(peer string) int {
	if o == nil || peer == "" {
		return 0
	}
	o.mu.Lock()
	ids := o.byPeer[peer]
	if len(ids) == 0 {
		o.mu.Unlock()
		return 0
	}
	toDrop := make([]string, 0, len(ids))
	for id := range ids {
		toDrop = append(toDrop, id)
	}
	delete(o.byPeer, peer)
	o.mu.Unlock()
	for _, id := range toDrop {
		o.Remove(id)
	}
	return len(toDrop)
}

// Clear drops every orphan. Used when chainActive is too far behind to validate txs.
func (o *OrphanPool) Clear() int {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	n := len(o.byID)
	o.byID = make(map[string][]byte)
	o.byParent = make(map[string]map[string]struct{})
	o.byPeer = make(map[string]map[string]struct{})
	o.expiresAt = make(map[string]int64)
	o.peerOf = make(map[string]string)
	o.mu.Unlock()
	return n
}

// Remove drops an orphan by display txid.
func (o *OrphanPool) Remove(displayTxid string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.removeLocked(displayTxid)
}

func (o *OrphanPool) removeLocked(displayTxid string) {
	raw, ok := o.byID[displayTxid]
	if !ok {
		return
	}
	delete(o.byID, displayTxid)
	delete(o.expiresAt, displayTxid)
	delete(o.peerOf, displayTxid)
	for peer, m := range o.byPeer {
		delete(m, displayTxid)
		if len(m) == 0 {
			delete(o.byPeer, peer)
		}
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return
	}
	for _, in := range tx.Vin {
		if isNullOutpoint(in) {
			continue
		}
		pid := txidDisplayHex(in.PrevHash)
		if m := o.byParent[pid]; m != nil {
			delete(m, displayTxid)
			if len(m) == 0 {
				delete(o.byParent, pid)
			}
		}
	}
}

// ChildrenOf returns orphan raw txs that list parentTxid as a missing parent (copy of payloads).
func (o *OrphanPool) ChildrenOf(parentTxid string) [][]byte {
	return o.ChildrenOfLimit(parentTxid, 0)
}

// ChildrenOfLimit bounds the number of candidate payloads copied for a relay request.
func (o *OrphanPool) ChildrenOfLimit(parentTxid string, limit int) [][]byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	ids := o.byParent[parentTxid]
	if len(ids) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(ids) {
		limit = len(ids)
	}
	out := make([][]byte, 0, limit)
	for id := range ids {
		if raw, ok := o.byID[id]; ok {
			out = append(out, append([]byte(nil), raw...))
			if len(out) == limit {
				break
			}
		}
	}
	return out
}

// EraseForBlock is Core PeerLogicValidation::SyncTransaction for the txs of
// a connected block (net_processing.cpp:833-855): every orphan that spends
// an outpoint a block tx spends is erased (the orphan is in the block, or
// the block conflicts with it). It returns the erased display txids.
func (o *OrphanPool) EraseForBlock(txs []*wire.Tx) []string {
	spent := make(map[[36]byte]struct{})
	for _, tx := range txs {
		for _, in := range tx.Vin {
			if isNullOutpoint(in) {
				continue
			}
			spent[orphanOutpointKey(in.PrevHash, in.PrevIdx)] = struct{}{}
		}
	}
	if len(spent) == 0 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	var erase []string
	for id, raw := range o.byID {
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		for _, in := range tx.Vin {
			if _, ok := spent[orphanOutpointKey(in.PrevHash, in.PrevIdx)]; ok {
				erase = append(erase, id)
				break
			}
		}
	}
	sort.Strings(erase)
	for _, id := range erase {
		o.removeLocked(id)
	}
	return erase
}

func orphanOutpointKey(h [32]byte, n uint32) [36]byte {
	var k [36]byte
	copy(k[:32], h[:])
	k[32], k[33], k[34], k[35] = byte(n), byte(n>>8), byte(n>>16), byte(n>>24)
	return k
}
