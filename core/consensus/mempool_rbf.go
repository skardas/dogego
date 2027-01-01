// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"fmt"
	"strings"
	"sync/atomic"

	"dogego/mempool"
	"dogego/wire"
)

// MempoolRBFPool extends conflict detection with spender lookup and cluster removal for BIP125.
type MempoolRBFPool interface {
	MempoolConflictPool
	SpenderOfOutpoint(rpcPrevTxid string, vout uint32) string
	RemoveCluster(displayTxid string) ([]string, error)
	GetRawByTxID(rpcTxid string) ([]byte, error)
}

// MempoolRBFGraphPool adds descendant counts for BIP125 package limits.
type MempoolRBFGraphPool interface {
	MempoolRBFPool
	MempoolDescendantCount(displayTxid string) (int, error)
}

// mempoolDescendantLister and mempoolAncestorLister are optional pool features used to
// price the whole eviction set and to spot replacements that spend what they evict.
type mempoolDescendantLister interface {
	MempoolDescendantTxIDs(displayTxid string) ([]string, error)
}

type mempoolAncestorLister interface {
	AdmissionAncestorTxIDs(tx *wire.Tx) ([]string, error)
}

// ErrRBFInsufficientFee is returned when a replacement pays less than a conflicting mempool tx.
var ErrRBFInsufficientFee = fmt.Errorf("consensus: insufficient fee for BIP125 replacement")

// ErrRBFNotReplaceable is returned when a mempool conflict does not signal BIP125 replaceability.
var ErrRBFNotReplaceable = fmt.Errorf("consensus: conflicting transaction is not BIP125-replaceable")

// ErrRBFTxTooManyDescendants is returned when a replacement would exceed the mempool descendant limit.
var ErrRBFTxTooManyDescendants = fmt.Errorf("consensus: BIP125 replacement exceeds descendant limit")

// ErrRBFTooManyConflicts is returned when a replacement would evict more than the BIP125 rule-5 limit.
var ErrRBFTooManyConflicts = fmt.Errorf("consensus: BIP125 replacement conflicts with too many transactions")

// ErrRBFNewUnconfirmedInput is returned when a replacement adds an unconfirmed input not spent by a
// directly conflicting transaction (BIP125 rule 2).
var ErrRBFNewUnconfirmedInput = fmt.Errorf("consensus: BIP125 replacement adds a new unconfirmed input")

// ErrSpendsConflictingTx is returned when a replacement spends an output of a tx it would evict.
var ErrSpendsConflictingTx = fmt.Errorf("consensus: bad-txns-spends-conflicting-tx")

// MaxRBFReplacementCandidates matches Core MAX_REPLACEMENT_CANDIDATES (BIP125 rule 5).
const MaxRBFReplacementCandidates = 100

// TryResolveMempoolRBFConflicts removes the conflicts of tx when it satisfies the replacement
// rules. Admission calls it only after signatures and all other checks have passed.
func TryResolveMempoolRBFConflicts(tx *wire.Tx, pool MempoolRBFPool, view PrevOutView, fullRBF bool) error {
	conflicts, err := planMempoolRBF(tx, pool, view, fullRBF)
	if err != nil {
		return err
	}
	for _, id := range conflicts {
		// A conflict may already be gone as a descendant of another conflict.
		_, _ = pool.RemoveCluster(id)
	}
	return nil
}

// mempoolReplacement is Core fEnableReplacement (-mempoolreplacement).
var mempoolReplacement atomic.Bool

func init() { mempoolReplacement.Store(DefaultMempoolReplacement) }

// DefaultMempoolReplacement is Core DEFAULT_ENABLE_REPLACEMENT.
const DefaultMempoolReplacement = true

// MempoolReplacementEnabled reports -mempoolreplacement.
func MempoolReplacementEnabled() bool { return mempoolReplacement.Load() }

// SetMempoolReplacement sets -mempoolreplacement.
func SetMempoolReplacement(on bool) { mempoolReplacement.Store(on) }

// ParseMempoolReplacement is Core's parsing of -mempoolreplacement: a boolean,
// or a comma-separated mode list that enables replacement when it has "fee".
func ParseMempoolReplacement(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	for _, m := range strings.Split(v, ",") {
		if strings.TrimSpace(m) == "fee" {
			return true
		}
	}
	return false
}

// directConflicts returns the pooled txs that spend an input of tx.
func directConflicts(tx *wire.Tx, pool MempoolRBFPool) []string {
	var out []string
	seen := make(map[string]struct{})
	for i := range tx.Vin {
		in := &tx.Vin[i]
		if IsNullOutpoint(in) {
			continue
		}
		if spender := pool.SpenderOfOutpoint(txidDisplayFromLE(in.PrevHash), in.PrevIdx); spender != "" {
			if _, dup := seen[spender]; !dup {
				seen[spender] = struct{}{}
				out = append(out, spender)
			}
		}
	}
	return out
}

// checkReplaceable is the conflict check at the start of Core
// AcceptToMemoryPoolWorker: a conflict that opts out of replacement (or any
// conflict with -mempoolreplacement=0) gives txn-mempool-conflict.
func (a MempoolAdmission) checkReplaceable(tx *wire.Tx) error {
	if a.RBFPool == nil {
		for i := range tx.Vin {
			in := &tx.Vin[i]
			if !IsNullOutpoint(in) && a.Pool != nil && a.Pool.SpendsOutpoint(txidDisplayFromLE(in.PrevHash), in.PrevIdx) {
				return reject(RejectCodeConflict, 0, "txn-mempool-conflict", "", fmt.Errorf("%w (input %d)", ErrSpendInMempool, i))
			}
		}
		return nil
	}
	for _, id := range directConflicts(tx, a.RBFPool) {
		raw, err := a.RBFPool.GetRawByTxID(id)
		if err != nil {
			continue
		}
		old, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		if !MempoolReplacementEnabled() || (!a.FullRBF && !wire.IsBIP125Replaceable(old)) {
			return reject(RejectCodeConflict, 0, "txn-mempool-conflict", "", fmt.Errorf("%w (%s)", ErrRBFNotReplaceable, id))
		}
	}
	return nil
}

// checkReplacementRules applies the rest of Core's replacement checks.
func (a MempoolAdmission) checkReplacementRules(tx *wire.Tx) error {
	if a.RBFPool == nil {
		return nil
	}
	_, err := planMempoolRBF(tx, a.RBFPool, a.View, a.FullRBF)
	return err
}

// rbfEntry is a pooled tx with Core's modified fee and virtual size.
func rbfEntry(pool MempoolRBFPool, view PrevOutView, id string) (*wire.Tx, int64, int64, error) {
	raw, err := pool.GetRawByTxID(id)
	if err != nil {
		return nil, 0, 0, err
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return nil, 0, 0, err
	}
	fee, err := TxFee(tx, view)
	if err != nil {
		// A pooled tx may spend another pooled tx the caller's view lacks.
		mp, ok := pool.(*mempool.Pool)
		if !ok {
			return nil, 0, 0, err
		}
		if fee, err = TxFee(tx, chainedPrevOutView{view, &MempoolPrevOutView{Pool: mp}}); err != nil {
			return nil, 0, 0, err
		}
	}
	if p, ok := pool.(interface{ FeeDeltaKoinu(string) int64 }); ok {
		fee += p.FeeDeltaKoinu(id)
	}
	size := MempoolTxSize(tx, view)
	if p, ok := pool.(interface{ PolicySize(string) int }); ok {
		if s := p.PolicySize(id); s > 0 {
			size = int64(s)
		}
	}
	return tx, fee, size, nil
}

// planMempoolRBF applies the replacement rules of Core 0.14
// AcceptToMemoryPoolWorker in Core's order and returns the directly
// conflicting txids, or none when nothing conflicts. Fees are modified fees
// (prioritisetransaction deltas included) and sizes are virtual sizes with
// sigops. It never changes the pool, so a replacement that later fails a
// signature check cannot push out a valid tx.
func planMempoolRBF(tx *wire.Tx, pool MempoolRBFPool, view PrevOutView, fullRBF bool) ([]string, error) {
	if tx == nil || pool == nil {
		return nil, fmt.Errorf("consensus: nil tx or pool")
	}
	direct := directConflicts(tx, pool)
	if len(direct) == 0 {
		return nil, nil
	}
	conflicts := make(map[string]struct{}, len(direct))
	for _, id := range direct {
		conflicts[id] = struct{}{}
	}
	for _, id := range direct {
		raw, err := pool.GetRawByTxID(id)
		if err != nil {
			continue
		}
		old, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		if !MempoolReplacementEnabled() || (!fullRBF && !wire.IsBIP125Replaceable(old)) {
			return nil, fmt.Errorf("%w (%s)", ErrRBFNotReplaceable, id)
		}
	}
	// A transaction that spends outputs that it would replace is invalid.
	if lister, ok := pool.(mempoolAncestorLister); ok {
		ancestors, err := lister.AdmissionAncestorTxIDs(tx)
		if err != nil {
			return nil, err
		}
		for _, id := range ancestors {
			if _, bad := conflicts[id]; bad {
				return nil, fmt.Errorf("%w (%s)", ErrSpendsConflictingTx, id)
			}
		}
	}
	newFee, err := txFeeSigned(tx, view)
	if err != nil {
		return nil, err
	}
	txid := txidDisplayFromLE(tx.TxHash())
	if p, ok := pool.(interface{ FeeDeltaKoinu(string) int64 }); ok {
		newFee += p.FeeDeltaKoinu(txid)
	}
	newSize := MempoolTxSize(tx, view)
	if newSize <= 0 {
		return nil, ErrRBFInsufficientFee
	}
	newRate := newFee * 1000 / newSize
	parents := make(map[[32]byte]struct{})
	count := 0
	for _, id := range direct {
		old, oldFee, oldSize, err := rbfEntry(pool, view, id)
		if err != nil {
			continue // left the pool meanwhile
		}
		// Do not lower the feerate of the mempool (Core CFeeRate compare).
		if oldRate := oldFee * 1000 / oldSize; newRate <= oldRate {
			return nil, fmt.Errorf("%w: rejecting replacement %s; new feerate %d <= old feerate %d", ErrRBFInsufficientFee, txid, newRate, oldRate)
		}
		for i := range old.Vin {
			parents[old.Vin[i].PrevHash] = struct{}{}
		}
		count++
		if g, ok := pool.(MempoolRBFGraphPool); ok {
			if n, err := g.MempoolDescendantCount(id); err == nil && n > 0 {
				count += n
			}
		}
	}
	if count > MaxRBFReplacementCandidates {
		return nil, fmt.Errorf("%w (%d > %d)", ErrRBFTooManyConflicts, count, MaxRBFReplacementCandidates)
	}
	replaced := make(map[string]struct{}, len(direct))
	for _, id := range direct {
		replaced[id] = struct{}{}
		if lister, ok := pool.(mempoolDescendantLister); ok {
			desc, err := lister.MempoolDescendantTxIDs(id)
			if err != nil {
				return nil, ErrRBFInsufficientFee
			}
			for _, d := range desc {
				replaced[d] = struct{}{}
			}
		}
	}
	var replacedFees int64
	for id := range replaced {
		_, fee, _, err := rbfEntry(pool, view, id)
		if err != nil {
			continue // left the pool meanwhile
		}
		replacedFees += fee
	}
	// BIP125 rule 2: no new unconfirmed input.
	for i := range tx.Vin {
		in := &tx.Vin[i]
		if IsNullOutpoint(in) {
			continue
		}
		if _, ok := parents[in.PrevHash]; ok {
			continue
		}
		parentID := txidDisplayFromLE(in.PrevHash)
		if raw, err := pool.GetRawByTxID(parentID); err == nil && len(raw) > 0 {
			return nil, fmt.Errorf("%w (replacement %s adds unconfirmed input, idx %d)", ErrRBFNewUnconfirmedInput, txid, i)
		}
	}
	if newFee < replacedFees {
		return nil, fmt.Errorf("%w: rejecting replacement %s, less fees than conflicting txs; %d < %d", ErrRBFInsufficientFee, txid, newFee, replacedFees)
	}
	if delta, need := newFee-replacedFees, FeeForVSize(IncrementalRelayFeePerKB(), newSize); delta < need {
		return nil, fmt.Errorf("%w: rejecting replacement %s, not enough additional fees to relay; %d < %d", ErrRBFInsufficientFee, txid, delta, need)
	}
	return direct, nil
}

// checkRBFConflictCount enforces BIP125 rule 5: the number of original transactions to be
// replaced (each conflict plus its in-mempool descendants) must not exceed 100.
func checkRBFConflictCount(conflicts map[string]struct{}, graphPool MempoolRBFGraphPool) error {
	total := 0
	for spender := range conflicts {
		total++ // the conflict itself
		if n, err := graphPool.MempoolDescendantCount(spender); err == nil && n > 0 {
			total += n
		}
		if total > MaxRBFReplacementCandidates {
			return fmt.Errorf("%w (%d > %d)", ErrRBFTooManyConflicts, total, MaxRBFReplacementCandidates)
		}
	}
	return nil
}

// checkRBFNoNewUnconfirmedInputs enforces BIP125 rule 2 the way Core does: an input from a
// pooled parent is allowed only when a direct conflict spends the same parent transaction
// (any output of it, Core setConflictsParents).
func checkRBFNoNewUnconfirmedInputs(tx *wire.Tx, direct map[string]*wire.Tx, pool MempoolRBFPool) error {
	parents := make(map[[32]byte]struct{})
	for _, old := range direct {
		for i := range old.Vin {
			parents[old.Vin[i].PrevHash] = struct{}{}
		}
	}
	for i := range tx.Vin {
		in := &tx.Vin[i]
		if IsNullOutpoint(in) {
			continue
		}
		if _, ok := parents[in.PrevHash]; ok {
			continue
		}
		parentID := txidDisplayFromLE(in.PrevHash)
		if raw, err := pool.GetRawByTxID(parentID); err == nil && len(raw) > 0 {
			return fmt.Errorf("%w (%s)", ErrRBFNewUnconfirmedInput, rpcOutpointKey(parentID, in.PrevIdx))
		}
	}
	return nil
}

// chainedPrevOutView looks a prevout up in a, then in b.
type chainedPrevOutView struct{ a, b PrevOutView }

func (v chainedPrevOutView) Lookup(h [32]byte, i uint32) (PrevOut, bool) {
	if v.a != nil {
		if p, ok := v.a.Lookup(h, i); ok {
			return p, true
		}
	}
	return v.b.Lookup(h, i)
}
