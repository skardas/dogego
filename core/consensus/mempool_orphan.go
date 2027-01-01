// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"errors"
	"fmt"

	"dogego/mempool"
	"dogego/wire"
)

// ReorgPeerAddr is the peer address the node passes for txs re-added from a
// disconnected block.
const ReorgPeerAddr = "reorg"

// ErrOrphanTx is returned when a transaction is held in the orphan pool pending parents.
var ErrOrphanTx = errors.New("consensus: orphan transaction (missing parent)")

// OrphanStore is the subset of mempool.OrphanPool used for admission.
type OrphanStore interface {
	Add(raw []byte, parentTxIDs []string, fromPeer string) (string, error)
	Remove(displayTxid string)
	ChildrenOf(parentTxid string) [][]byte
}

// MissingParentTxIDs lists RPC display txids for inputs not found in view (non-null prevouts only).
func MissingParentTxIDs(tx *wire.Tx, view PrevOutView) []string {
	if tx == nil || view == nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for i := range tx.Vin {
		in := &tx.Vin[i]
		if IsNullOutpoint(in) {
			continue
		}
		if _, ok := view.Lookup(in.PrevHash, in.PrevIdx); ok {
			continue
		}
		id := txidDisplayFromLE(in.PrevHash)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// AcceptMempoolTxWithOrphans runs admission; on missing prevout stores in orphans and returns ErrOrphanTx.
// After a successful pool add, promotes orphan descendants that become valid.
func AcceptMempoolTxWithOrphans(raw []byte, tx *wire.Tx, pool *mempool.Pool, orphans OrphanStore, adm MempoolAdmission, fromPeer string) error {
	if tx == nil {
		return fmt.Errorf("consensus: nil transaction")
	}
	if fromPeer == ReorgPeerAddr {
		// Core DisconnectTip re-adds a disconnected block's txs with
		// fLimitFree = false, no absurd fee limit and fOverrideMempoolLimit.
		adm.Source = SourceReorg
	}
	err := AcceptMempoolTxAdmission(tx, adm)
	if err != nil {
		if errors.Is(err, ErrMissingPrevout) && orphans != nil {
			parents := MissingParentTxIDs(tx, adm.View)
			if len(parents) == 0 {
				return err
			}
			if _, oerr := orphans.Add(raw, parents, fromPeer); oerr != nil {
				return fmt.Errorf("%w (%v)", err, oerr)
			}
			return ErrOrphanTx
		}
		return err
	}
	if err := addAdmittedTx(raw, tx, pool, adm); err != nil {
		return err
	}
	promoteOrphanChildren(pool, orphans, adm, txidDisplayFromLE(tx.TxHash()))
	return nil
}

// addAdmittedTx stores a tx that passed admission. The per-tx fee map needs a coin lookup for
// every pooled input, so it is built only when something has to be evicted.
func addAdmittedTx(raw []byte, tx *wire.Tx, pool *mempool.Pool, adm MempoolAdmission) error {
	// Record Core's entry size (virtual size with sigops) before the add.
	pool.SetPolicySize(txidDisplayFromLE(tx.TxHash()), int(MempoolTxSize(tx, adm.View)))
	var fees map[string]int64
	var sizes map[string]int
	if pool.NeedsEvictionFor(len(raw)) {
		fees, sizes = MempoolEvictionMaps(pool, adm.View)
		AddCandidateEvictionEntry(tx, raw, adm.View, fees, sizes)
		// Modified fee of the candidate, as for the pooled entries.
		id := txidDisplayFromLE(tx.TxHash())
		if _, ok := fees[id]; ok {
			fees[id] += pool.FeeDeltaKoinu(id)
		}
	}
	err := pool.AddWithEviction(raw, fees, sizes)
	if errors.Is(err, mempool.ErrSpendConflict) {
		return ErrSpendInMempool
	}
	if errors.Is(err, mempool.ErrMempoolFull) {
		return reject(RejectCodeInsufficientFee, 0, "mempool full", "", err)
	}
	return err
}

func promoteOrphanChildren(pool *mempool.Pool, orphans OrphanStore, adm MempoolAdmission, parentTxid string) {
	if orphans == nil || pool == nil {
		return
	}
	queue := orphans.ChildrenOf(parentTxid)
	for len(queue) > 0 {
		raw := queue[0]
		queue = queue[1:]
		child, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		cid := txidDisplayFromLE(child.TxHash())
		if err := AcceptMempoolTxAdmission(child, adm); err != nil {
			if errors.Is(err, ErrMissingPrevout) {
				_, _ = orphans.Add(raw, MissingParentTxIDs(child, adm.View), "")
				continue
			}
			// Core erases an orphan once its parents are known and it is refused.
			orphans.Remove(cid)
			continue
		}
		if err := addAdmittedTx(raw, child, pool, adm); err != nil {
			continue
		}
		orphans.Remove(cid)
		queue = append(queue, orphans.ChildrenOf(cid)...)
	}
}
