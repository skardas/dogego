// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package mempool

import (
	"math"
	"slices"
)

// FeeRateKoinuPerKB maps RPC display txid to fee rate in koinu per kilobyte.
type FeeRateKoinuPerKB map[string]int64

// RemoveByTxID drops a pooled transaction by RPC display txid.
func (p *Pool) RemoveByTxID(displayTxid string) bool {
	p.mu.Lock()
	ok := p.removeByDisplayTxidLocked(displayTxid)
	p.mu.Unlock()
	if ok {
		p.notifyRemoved(displayTxid)
	}
	return ok
}

// mempoolLeafTxIDs returns txids that have no in-pool children (safe eviction leaves).
func (p *Pool) mempoolLeafTxIDs() ([]string, error) {
	_, _, children, err := p.spendEdges()
	if err != nil {
		return nil, err
	}
	var leaves []string
	for id, ch := range children {
		if len(ch) == 0 {
			leaves = append(leaves, id)
		}
	}
	return leaves, nil
}

// EvictLowestFeeRateLeaf removes one leaf transaction with the lowest known per-tx fee rate.
func (p *Pool) EvictLowestFeeRateLeaf(feeRates FeeRateKoinuPerKB) (string, error) {
	leaves, err := p.mempoolLeafTxIDs()
	if err != nil {
		return "", err
	}
	if len(leaves) == 0 {
		return "", nil
	}
	worst := leaves[0]
	worstRate := int64(math.MaxInt64)
	for _, id := range leaves {
		r := feeRates[id]
		if r < worstRate {
			worstRate = r
			worst = id
		}
	}
	if p.RemoveByTxID(worst) {
		return worst, nil
	}
	return "", nil
}

// EvictLowestAncestorFeeRateLeaf removes a leaf whose ancestor package has the lowest fee rate (koinu/kB).
func (p *Pool) EvictLowestAncestorFeeRateLeaf(feesKoinu map[string]int64, sizes map[string]int) (string, error) {
	worst, _, _, err := p.lowestAncestorFeeRateLeaf(feesKoinu, sizes, nil)
	if err != nil {
		return "", err
	}
	if worst != "" && p.RemoveByTxID(worst) {
		return worst, nil
	}
	return "", nil
}

// lowestAncestorFeeRateLeaf picks the leaf whose ancestor package has the lowest
// fee rate (koinu/kB), ignoring ids in skip. id is "" when no leaf can be scored.
func (p *Pool) lowestAncestorFeeRateLeaf(feesKoinu map[string]int64, sizes map[string]int, skip []string) (id string, pkg PackageStats, rate int64, err error) {
	leaves, err := p.mempoolLeafTxIDs()
	if err != nil {
		return "", PackageStats{}, 0, err
	}
	rate = math.MaxInt64
	for _, leaf := range leaves {
		if slices.Contains(skip, leaf) {
			continue
		}
		st, err := p.PackageStatsForTxID(leaf, feesKoinu, sizes)
		if err != nil || st.AncestorSize <= 0 {
			continue
		}
		r := p.MiningAncestorFeesKoinu(st, leaf) * 1000 / int64(st.AncestorSize)
		if r < rate {
			id, pkg, rate = leaf, st, r
		}
	}
	return id, pkg, rate, nil
}
