// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package mempool

import (
	"errors"
	"fmt"
	"math"

	"dogego/wire"
)

// ErrMempoolFull is Core's "mempool full": after the new tx was added,
// TrimToSize removed it again (its descendant score was the lowest).
var ErrMempoolFull = errors.New("mempool full")

// mallocUsage is Core memusage::MallocUsage on a 64-bit system.
func mallocUsage(alloc int) int {
	if alloc <= 0 {
		return 0
	}
	return ((alloc + 31) >> 4) << 4
}

// scriptUsage is the heap use of a CScript (prevector<28>): nothing when the
// script fits in the object.
func scriptUsage(n int) int {
	if n <= 28 {
		return 0
	}
	return mallocUsage(n)
}

// Sizes of Core 1.14 objects on a 64-bit system, used by entryUsage.
const (
	usageTxIn         = 96  // sizeof(CTxIn)
	usageTxOut        = 40  // sizeof(CTxOut)
	usageTransaction  = 88  // sizeof(CTransaction)
	usageMapTxEntry   = 336 // MallocUsage(sizeof(CTxMemPoolEntry) + 15 pointers)
	usageMapLinksNode = 160 // mapLinks node with two empty std::set
	usageTxHashes     = 40  // vTxHashes element (uint256, iterator)
	usageNextTxNode   = 64  // mapNextTx node, one per input
	usageSetNode      = 48  // one parent or child link (std::set node)
)

// entryUsage estimates what one pooled tx adds to Core
// CTxMemPool::DynamicMemoryUsage: the mapTx entry, the transaction objects
// (RecursiveDynamicUsage), one mapNextTx node per input, the mapLinks entry
// with its links to parents already in the pool, and vTxHashes. It is an
// approximation of Core's 64-bit memory accounting, not an exact copy: the
// real number depends on the allocator and on std::vector capacities.
func entryUsage(tx *wire.Tx, raw []byte, pooledParents int) int {
	if tx == nil {
		return len(raw) + usageMapTxEntry
	}
	u := usageMapTxEntry + usageMapLinksNode + usageTxHashes
	u += mallocUsage(usageTransaction)
	u += mallocUsage(len(tx.Vin) * usageTxIn)
	u += mallocUsage(len(tx.Vout) * usageTxOut)
	for i := range tx.Vin {
		u += scriptUsage(len(tx.Vin[i].Script))
		if w := tx.Vin[i].Witness; len(w) > 0 {
			u += mallocUsage(len(w) * 24)
			for _, item := range w {
				u += mallocUsage(len(item))
			}
		}
		u += usageNextTxNode
	}
	for i := range tx.Vout {
		u += scriptUsage(len(tx.Vout[i].PkScript))
	}
	// A link is stored twice: in the parent's children and the child's parents.
	u += 2 * usageSetNode * pooledParents
	return u
}

// DynamicMemoryUsage estimates Core CTxMemPool::DynamicMemoryUsage (see
// entryUsage). -maxmempool limits this number, as in Core, and
// getmempoolinfo reports it as "usage". It is never below the serialized
// size of the pooled txs.
func (p *Pool) DynamicMemoryUsage() int {
	if p == nil {
		return 0
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.usageLocked()
}

func (p *Pool) usageLocked() int {
	if p.usage < p.rawBytes {
		return p.rawBytes
	}
	return p.usage
}

// noteInsertUsageLocked records the usage of a newly stored entry.
func (p *Pool) noteInsertUsageLocked(rpcID string, tx *wire.Tx, raw []byte) {
	parents := 0
	if tx != nil {
		parents = len(p.parentsLocked(tx))
	}
	u := entryUsage(tx, raw, parents)
	if p.entryUsage == nil {
		p.entryUsage = make(map[string]int)
	}
	if rpcID != "" {
		p.entryUsage[rpcID] = u
	}
	p.usage += u
}

// noteRemoveUsageLocked drops the usage of a removed entry.
func (p *Pool) noteRemoveUsageLocked(rpcID string) {
	if u, ok := p.entryUsage[rpcID]; ok {
		p.usage -= u
		delete(p.entryUsage, rpcID)
	}
	if p.usage < 0 {
		p.usage = 0
	}
}

// overLimitLocked is the TrimToSize loop condition: DynamicMemoryUsage above
// -maxmempool (or more entries than a count-limited pool holds).
func (p *Pool) overLimitLocked() bool {
	if p.max > 0 && len(p.raw) > p.max {
		return true
	}
	return p.maxBytes > 0 && p.usageLocked() > p.maxBytes
}

// modifiedFeeLocked is Core GetModifiedFee. The fee maps callers pass hold
// modified fees already (BuildMempoolFeesKoinu applies the deltas).
func (p *Pool) modifiedFeeLocked(id string, fees map[string]int64) int64 {
	return fees[id]
}

// lowestDescendantScore returns the entry Core TrimToSize removes first: the
// lowest descendant score, max(own modified feerate, feerate with
// descendants). On a tie the newer entry goes first (Core
// CompareTxMemPoolEntryByDescendantScore). It also returns the modified fee
// and size of the entry with its descendants.
func (p *Pool) lowestDescendantScore(fees map[string]int64, sizes map[string]int) (id string, descFee int64, descSize int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	best := math.Inf(1)
	var bestTime int64
	for tid := range p.byTxid {
		own := sizes[tid]
		if own <= 0 {
			own = len(p.raw[p.byTxid[tid]])
		}
		if own <= 0 {
			continue
		}
		ownFee := p.modifiedFeeLocked(tid, fees)
		dFee, dSize := ownFee, own
		for _, d := range p.descendantsLocked(tid) {
			s := sizes[d]
			if s <= 0 {
				s = len(p.raw[p.byTxid[d]])
			}
			dFee += p.modifiedFeeLocked(d, fees)
			dSize += s
		}
		score := math.Max(float64(ownFee)/float64(own), float64(dFee)/float64(dSize))
		t := p.addedAt[tid]
		if score < best || (score == best && t >= bestTime) {
			best, bestTime = score, t
			id, descFee, descSize = tid, dFee, dSize
		}
	}
	return id, descFee, descSize
}

// TrimToSize is Core CTxMemPool::TrimToSize: while the pool is over its
// limit, remove the entry with the lowest descendant score together with its
// descendants, and raise the rolling minimum fee to the removed package
// feerate plus the incremental relay fee. A below-floor PSTB sweep left
// without its paying child is removed too. fees holds the modified fee of
// each pooled tx (prioritisetransaction deltas included) and sizes the policy
// sizes. It returns the removed txids.
func (p *Pool) TrimToSize(fees map[string]int64, sizes map[string]int) []string {
	if p == nil {
		return nil
	}
	var removed []string
	// Bound the work per call; each round removes at least one entry.
	for round := 0; round < 100_000; round++ {
		p.mu.RLock()
		over := p.overLimitLocked()
		p.mu.RUnlock()
		if !over {
			break
		}
		worst, dFee, dSize := p.lowestDescendantScore(fees, sizes)
		if worst == "" {
			break
		}
		p.mu.Lock()
		set := append([]string{worst}, p.descendantsLocked(worst)...)
		var outside []string
		for _, id := range set {
			if tx := p.txs[id]; tx != nil {
				outside = append(outside, p.parentsLocked(tx)...)
			}
		}
		var gone []string
		for _, id := range set {
			if p.removeByDisplayTxidLocked(id) {
				gone = append(gone, id)
			}
		}
		p.mu.Unlock()
		for _, id := range gone {
			p.notifyRemoved(id)
		}
		removed = append(removed, gone...)
		p.trackPackageRemoved(dFee, dSize)
		removed = append(removed, p.dropDependentParents(outside)...)
	}
	return removed
}

// AddWithEviction is Core's add then LimitMempoolSize: the tx is stored,
// expired entries are removed, then TrimToSize runs. If the new tx was
// removed by the trim, the result is ErrMempoolFull; entries the trim removed
// before it stay removed, as in Core. fees and sizes are needed only when the
// pool is over its limit after the add (nil maps count every fee as 0).
func (p *Pool) AddWithEviction(rawTx []byte, feesKoinu map[string]int64, sizes map[string]int) error {
	if len(rawTx) == 0 {
		return fmt.Errorf("empty tx")
	}
	tx, err := wire.DeserializeTx(rawTx)
	if err != nil {
		return err
	}
	candID := txidDisplayHex(tx.TxHash())
	if err := p.addUnlimited(rawTx); err != nil {
		return err
	}
	if p.limitOverridden() {
		// Core AcceptToMemoryPool with fOverrideMempoolLimit: no
		// LimitMempoolSize and no "mempool full" here.
		return nil
	}
	p.PruneExpired()
	p.TrimToSize(feesKoinu, sizes)
	if !p.ContainsTxID(candID) {
		return ErrMempoolFull
	}
	return nil
}

// addUnlimited stores rawTx without the size limit (the caller trims), still
// refusing a spend conflict under the lock.
func (p *Pool) addUnlimited(rawTx []byte) error {
	p.mu.Lock()
	if p.paused {
		p.mu.Unlock()
		return fmt.Errorf("mempool relay paused")
	}
	id := rawKey(rawTx)
	if _, ok := p.raw[id]; ok {
		p.mu.Unlock()
		return nil
	}
	stored := append([]byte(nil), rawTx...)
	tx, txErr := wire.DeserializeTx(stored)
	if txErr != nil {
		p.mu.Unlock()
		return txErr
	}
	for i := range tx.Vin {
		if !isNullOutpoint(tx.Vin[i]) && p.spenderLocked(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx) != "" {
			p.mu.Unlock()
			return ErrSpendConflict
		}
	}
	notify := p.insertLocked(id, stored, tx)
	p.mu.Unlock()
	notify()
	return nil
}

// WithLimitOverride runs fn with Core's fOverrideMempoolLimit: txs added
// through AddWithEviction meanwhile are stored without the expiry sweep and
// the size trim (Core DisconnectTip re-adds a disconnected block's txs this
// way). The caller then runs LimitMempoolSize once.
func (p *Pool) WithLimitOverride(fn func()) {
	if p == nil {
		fn()
		return
	}
	p.mu.Lock()
	p.limitOverride++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.limitOverride--
		p.mu.Unlock()
	}()
	fn()
}

func (p *Pool) limitOverridden() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.limitOverride > 0
}

// OverLimit reports whether the pool is above -maxmempool (the TrimToSize
// loop condition).
func (p *Pool) OverLimit() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.overLimitLocked()
}

// LimitMempoolSize is Core LimitMempoolSize (validation.cpp:577): remove
// the entries older than -mempoolexpiry, then TrimToSize. fees and sizes
// are needed only when the pool is over its limit. It returns the txids
// TrimToSize removed.
func (p *Pool) LimitMempoolSize(fees map[string]int64, sizes map[string]int) []string {
	if p == nil {
		return nil
	}
	p.PruneExpired()
	return p.TrimToSize(fees, sizes)
}
