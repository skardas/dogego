// SPDX-License-Identifier: MIT

package mempool

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"dogego/wire"
)

// ErrPackageMempoolFull is returned when a package does not fit: it pays no
// more than the lowest pooled package it would have to push out.
var ErrPackageMempoolFull = errors.New("mempool full")

// ErrPoolPaused is returned while relay is paused.
var ErrPoolPaused = errors.New("mempool relay paused")

// ErrPackageChanged is returned when the pool changed between validation and
// insertion (an expected replacement set no longer matches).
var ErrPackageChanged = errors.New("mempool changed during package admission")

// PackageInsert describes one atomic package insertion.
type PackageInsert struct {
	// Raws are the members in topological order. Members already in the pool
	// are skipped and reported in the result.
	Raws [][]byte
	// FeeKoinu and VSize price the package for eviction: the members not yet
	// pooled, as one unit (Core evicts by descendant score, so a parent and its
	// paying child leave or stay together).
	FeeKoinu int64
	VSize    int
	// Replace lists pooled txids the package replaces (BIP125, already
	// checked). They and all their descendants are removed in the same step.
	Replace []string
	// ExpectRemoved, when not nil, is the exact set Replace must remove;
	// a different set means the pool changed after the checks.
	ExpectRemoved []string
	// EvictionMaps builds pooled fee and size maps; called only when room is
	// needed. Nil disables eviction.
	EvictionMaps func() (map[string]int64, map[string]int)
	// DependentParent marks member 0 as a parent that stays only with its
	// child (a below-floor PSTB sweep): if the child is evicted, it goes too.
	DependentParent bool
}

// PackageInsertResult reports which members were added or already present and
// which pooled txs were removed (replacements and evictions).
type PackageInsertResult struct {
	Added     []bool
	Present   []bool
	Replaced  []string
	Evicted   []string
	TxIDs     []string
	Attempted int
}

// AddPackage inserts all members of a package or none of them, under one lock.
// No callback (relay, wallet, index) runs unless the whole package is stored.
// When the pool is over its limit after the insert, TrimToSize runs as in
// Core; if it removes a member, the whole package is removed again.
func (p *Pool) AddPackage(in PackageInsert) (PackageInsertResult, error) {
	var res PackageInsertResult
	n := len(in.Raws)
	if n == 0 {
		return res, fmt.Errorf("empty package")
	}
	ids := make([]string, n)
	txs := make([]*wire.Tx, n)
	stored := make([][]byte, n)
	res.TxIDs = make([]string, n)
	res.Added = make([]bool, n)
	res.Present = make([]bool, n)
	for i, raw := range in.Raws {
		if len(raw) == 0 {
			return res, fmt.Errorf("empty tx at index %d", i)
		}
		stored[i] = append([]byte(nil), raw...)
		tx, err := wire.DeserializeTx(stored[i])
		if err != nil {
			return res, err
		}
		txs[i] = tx
		h := sha256.Sum256(stored[i])
		ids[i] = fmt.Sprintf("%x", h[:16])
		res.TxIDs[i] = txidDisplayHex(tx.TxHash())
		for j := 0; j < i; j++ {
			if res.TxIDs[j] == res.TxIDs[i] {
				return res, fmt.Errorf("duplicate package member %s", res.TxIDs[i])
			}
		}
	}
	p.PruneExpired()
	res.Attempted = 1
	// When the package would put the pool over its limit and, as one unit,
	// it has a descendant score no better than the lowest pooled entry,
	// Core's trim would remove it first: refuse it without touching the pool.
	if in.EvictionMaps != nil && p.packageWouldOverflow(txs, stored) {
		fees, sizes := in.EvictionMaps()
		_, lf, ls := p.lowestDescendantScore(fees, sizes)
		vsize := in.VSize
		if vsize <= 0 {
			for _, r := range stored {
				vsize += len(r)
			}
		}
		if ls <= 0 || in.FeeKoinu*int64(ls) <= lf*int64(vsize) {
			return res, ErrPackageMempoolFull
		}
	}
	done, needRoom, err := p.tryAddPackage(in, ids, txs, stored, &res)
	if err != nil {
		return res, err
	}
	if needRoom || !done {
		return res, ErrPackageMempoolFull
	}
	// Core adds the members, then LimitMempoolSize trims the pool. If a
	// member was trimmed, the package is removed (removeRecursive on the
	// parent) and the result is package-mempool-full.
	p.mu.RLock()
	over := p.overLimitLocked()
	p.mu.RUnlock()
	if !over {
		return res, nil
	}
	var fees map[string]int64
	var sizes map[string]int
	if in.EvictionMaps != nil {
		fees, sizes = in.EvictionMaps()
	}
	fees = packageMemberFees(fees, res, in.FeeKoinu)
	res.Evicted = append(res.Evicted, p.TrimToSize(fees, sizes)...)
	lost := false
	for i := range txs {
		if res.Added[i] && !p.ContainsTxID(res.TxIDs[i]) {
			lost = true
		}
	}
	if !lost {
		return res, nil
	}
	for i := len(txs) - 1; i >= 0; i-- {
		if res.Added[i] && p.RemoveByTxID(res.TxIDs[i]) {
			res.Evicted = append(res.Evicted, res.TxIDs[i])
		}
	}
	for i := range res.Added {
		res.Added[i] = false
	}
	return res, ErrPackageMempoolFull
}

// pooledParentIDs lists the in-pool parents of a pooled tx.
func (p *Pool) pooledParentIDs(id string) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	tx := p.txs[id]
	if tx == nil {
		return nil
	}
	return p.parentsLocked(tx)
}

// packageEvictionSkip lists pooled txs that eviction must not touch: the
// in-pool ancestors of every member and the replaced txs (removed anyway).
func (p *Pool) packageEvictionSkip(txs []*wire.Tx, replace []string) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []string
	for _, tx := range txs {
		for _, a := range p.ancestorsLocked(tx) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	for _, r := range replace {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
		for _, d := range p.descendantsLocked(r) {
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// tryAddPackage does every check and, when the package fits, the whole
// insertion under one write lock. needRoom reports that only space is missing.
func (p *Pool) tryAddPackage(in PackageInsert, ids []string, txs []*wire.Tx, stored [][]byte, res *PackageInsertResult) (done, needRoom bool, err error) {
	p.mu.Lock()
	if p.paused {
		p.mu.Unlock()
		return false, false, ErrPoolPaused
	}
	// Removal set: replaced txs and their descendants.
	var removal []string
	for _, r := range in.Replace {
		if _, ok := p.txs[r]; !ok {
			continue
		}
		if !slices.Contains(removal, r) {
			removal = append(removal, r)
		}
		for _, d := range p.descendantsLocked(r) {
			if !slices.Contains(removal, d) {
				removal = append(removal, d)
			}
		}
	}
	if in.ExpectRemoved != nil {
		a := slices.Clone(removal)
		b := slices.Clone(in.ExpectRemoved)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			p.mu.Unlock()
			return false, false, ErrPackageChanged
		}
	}
	newCount, newBytes := 0, 0
	spent := make(map[spentOutpoint]int)
	for i, tx := range txs {
		res.Present[i] = p.raw[ids[i]] != nil || p.byTxid[res.TxIDs[i]] != ""
		if res.Present[i] {
			continue
		}
		if slices.Contains(removal, res.TxIDs[i]) {
			p.mu.Unlock()
			return false, false, ErrPackageChanged
		}
		for _, vin := range tx.Vin {
			if isNullOutpoint(vin) {
				continue
			}
			op := spentOutpoint{hash: vin.PrevHash, idx: vin.PrevIdx}
			if j, dup := spent[op]; dup && j != i {
				p.mu.Unlock()
				return false, false, ErrSpendConflict
			}
			spent[op] = i
			if s := p.spenderLocked(vin.PrevHash, vin.PrevIdx); s != "" && !slices.Contains(removal, s) {
				p.mu.Unlock()
				return false, false, ErrSpendConflict
			}
		}
		newCount++
		newBytes += len(stored[i])
	}
	if newCount == 0 {
		p.mu.Unlock()
		return true, false, nil
	}
	removedBytes := 0
	for _, id := range removal {
		if key, ok := p.byTxid[id]; ok {
			removedBytes += len(p.raw[key])
		}
	}
	// Without fee data the pool cannot trim, so a package that does not fit
	// is refused here. With EvictionMaps, AddPackage trims after the insert.
	if in.EvictionMaps == nil && ((p.max > 0 && len(p.raw)-len(removal)+newCount > p.max) ||
		(p.maxBytes > 0 && p.usageLocked()-removedBytes+newBytes > p.maxBytes)) {
		p.mu.Unlock()
		return false, true, nil
	}
	var removed []string
	for _, id := range removal {
		if p.removeByDisplayTxidLocked(id) {
			removed = append(removed, id)
		}
	}
	callbacks := make([]func(), 0, newCount)
	for i, tx := range txs {
		if res.Present[i] {
			continue
		}
		callbacks = append(callbacks, p.insertLocked(ids[i], stored[i], tx))
		res.Added[i] = true
	}
	if in.DependentParent && res.Added[0] && len(txs) > 1 {
		if p.dependentParent == nil {
			p.dependentParent = make(map[string]struct{})
		}
		p.dependentParent[res.TxIDs[0]] = struct{}{}
	}
	p.mu.Unlock()
	res.Replaced = removed
	for _, id := range removed {
		p.notifyRemoved(id)
	}
	for _, cb := range callbacks {
		cb()
	}
	return true, false, nil
}

// dropDependentParents removes below-floor package parents that no longer
// have an in-pool child (Core evicts such a parent with its child, since the
// parent's descendant score is the package feerate).
func (p *Pool) dropDependentParents(candidates []string) []string {
	var removed []string
	p.mu.Lock()
	for _, id := range candidates {
		if _, ok := p.dependentParent[id]; !ok {
			continue
		}
		if len(p.descendantsLocked(id)) > 0 {
			continue
		}
		if p.removeByDisplayTxidLocked(id) {
			removed = append(removed, id)
		}
	}
	p.mu.Unlock()
	for _, id := range removed {
		p.notifyRemoved(id)
	}
	return removed
}

// IsDependentParent reports whether txid was admitted only with its paying child.
func (p *Pool) IsDependentParent(txid string) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	_, ok := p.dependentParent[txid]
	return ok
}

// packageMemberFees fills in member fees the maps lack: the package fee, less
// the member fees that are known, counts as the fee of the last added member
// (in a PSTB package the child pays for the sweep).
func packageMemberFees(fees map[string]int64, res PackageInsertResult, pkgFee int64) map[string]int64 {
	out := make(map[string]int64, len(fees)+len(res.TxIDs))
	for k, v := range fees {
		out[k] = v
	}
	last := -1
	rest := pkgFee
	for i, id := range res.TxIDs {
		if !res.Added[i] {
			continue
		}
		if f, ok := out[id]; ok {
			rest -= f
		} else {
			last = i
		}
	}
	if last >= 0 && rest > 0 {
		out[res.TxIDs[last]] = rest
	}
	return out
}

// packageWouldOverflow reports whether adding the members not yet pooled puts
// the pool over its limit.
func (p *Pool) packageWouldOverflow(txs []*wire.Tx, stored [][]byte) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	n, u := len(p.raw), p.usageLocked()
	for i, tx := range txs {
		if p.byTxid[txidDisplayHex(tx.TxHash())] != "" {
			continue
		}
		n++
		u += entryUsage(tx, stored[i], 0)
	}
	return (p.max > 0 && n > p.max) || (p.maxBytes > 0 && u > p.maxBytes)
}
