// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"errors"
	"fmt"

	"dogego/applog"
	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

// Caps for CollectDisconnectedTxRaws so deep rewinds cannot OOM the process.
const (
	maxDisconnectedResurrectTxs   = 10_000
	maxDisconnectedResurrectBytes = 50 << 20 // ~50 MiB of serialized tx bytes
)

// CollectDisconnectedTxRaws gathers non-coinbase transaction raw bytes from stored
// bodies at heights (fromHeight+1)..tipHeight inclusive (keepThrough+1 .. tip).
//
// Bodies are read tip-down, so the caps keep the txs of the highest blocks.
// The result lists parents before children: lower blocks first, and each
// block in its own order. Core DisconnectTip re-adds a block's txs in block
// order while the blocks below it are still connected (validation.cpp:2292),
// so a child finds its parent either confirmed or already in the mempool;
// DogeGo re-adds all txs after the rewind, so the same parents-first order
// gives the same result without the orphan pool (Core passes no
// pfMissingInputs there). Missing or unreadable bodies are skipped.
// Collection stops at maxDisconnectedResurrectTxs or
// maxDisconnectedResurrectBytes.
func CollectDisconnectedTxRaws(j *store.HeaderJournal, raw *store.RawBlockStore, fromHeight, tipHeight int64) [][]byte {
	if j == nil || raw == nil || tipHeight <= fromHeight {
		return nil
	}
	var blocks [][][]byte // tip-down
	var total, totalBytes int
	full := false
	for h := tipHeight; h > fromHeight && !full; h-- {
		h80, err := j.ReadHeaderAt(h)
		if err != nil || len(h80) < 80 {
			continue
		}
		id := pow.BlockHashLE(h80[:80])
		body, err := raw.Get(id)
		if err != nil || len(body) == 0 {
			continue
		}
		var nonCB [][]byte
		_ = wire.ForEachBlockTx(body, func(txIndex uint32, tx *wire.Tx) error {
			if txIndex == 0 || consensus.IsCoinbaseTx(tx) {
				return nil
			}
			ser, err := tx.Serialize()
			if err != nil || len(ser) == 0 {
				return nil
			}
			nonCB = append(nonCB, ser)
			return nil
		})
		// Under the caps a block keeps its last txs, so that what is kept
		// still has its in-block parents whenever they fit.
		start := len(nonCB)
		for start > 0 {
			ser := nonCB[start-1]
			if total >= maxDisconnectedResurrectTxs || totalBytes+len(ser) > maxDisconnectedResurrectBytes {
				full = true
				break
			}
			total++
			totalBytes += len(ser)
			start--
		}
		blocks = append(blocks, nonCB[start:])
	}
	var out [][]byte
	for i := len(blocks) - 1; i >= 0; i-- {
		out = append(out, blocks[i]...)
	}
	return out
}

// ResurrectDisconnectedMempoolTxs re-admits disconnected transaction raws into the mempool
// (Core-style resurrection after reorg / truncate). Callers should pass raws from
// CollectDisconnectedTxRaws (parents first).
//
// For each raw: skip if already in pool; otherwise call admit. ErrOrphanTx counts as
// accepted (stored pending parents). Other admit errors count as skipped.
// orphans is unused here (admit closes over the orphan pool) but kept for call-site clarity.
func ResurrectDisconnectedMempoolTxs(pool *mempool.Pool, orphans *mempool.OrphanPool, raws [][]byte, admit func(raw []byte) error) (accepted, skipped int) {
	_ = orphans
	if admit == nil {
		return 0, len(raws)
	}
	for _, raw := range raws {
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			skipped++
			continue
		}
		if consensus.IsCoinbaseTx(tx) {
			skipped++
			continue
		}
		id := mempool.TxIDDisplayHex(tx.TxHash())
		if pool != nil && pool.ContainsTxID(id) {
			skipped++
			continue
		}
		err = admit(raw)
		if err != nil {
			if errors.Is(err, consensus.ErrOrphanTx) {
				accepted++
				continue
			}
			skipped++
			continue
		}
		accepted++
	}
	applog.Line("mempool", fmt.Sprintf("reorg resurrect: accepted %d skipped %d", accepted, skipped))
	return accepted, skipped
}

// resurrectDisconnectedAndLimit is Core's reorg mempool step: the txs of the
// disconnected blocks are re-added with fOverrideMempoolLimit (no trim per
// tx, DisconnectTip validation.cpp:2339), then LimitMempoolSize runs once
// (ActivateBestChainStep validation.cpp:2570). view prices the pooled txs
// for the trim.
func resurrectDisconnectedAndLimit(pool *mempool.Pool, orphans *mempool.OrphanPool, raws [][]byte, admit func(raw []byte) error, view func() consensus.PrevOutView) (accepted, skipped int) {
	if pool == nil {
		return ResurrectDisconnectedMempoolTxs(pool, orphans, raws, admit)
	}
	pool.WithLimitOverride(func() {
		accepted, skipped = ResurrectDisconnectedMempoolTxs(pool, orphans, raws, admit)
	})
	var fees map[string]int64
	var sizes map[string]int
	if pool.OverLimit() && view != nil {
		fees, sizes = consensus.MempoolEvictionMaps(pool, view())
	}
	if gone := pool.LimitMempoolSize(fees, sizes); len(gone) > 0 {
		applog.Line("mempool", fmt.Sprintf("reorg resurrect: mempool limit removed %d transaction(s)", len(gone)))
	}
	return accepted, skipped
}

// reorgAdmitTx re-adds one tx of a disconnected block. Core DisconnectTip
// calls AcceptToMemoryPool with pfMissingInputs = NULL (validation.cpp:
// 2292-2301), so the tx never enters the orphan pool and no orphan is
// retried: no orphan pool is passed here.
func reorgAdmitTx(raw []byte, pool *mempool.Pool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, rb *store.RawBlockStore, j consensus.HeaderChain, net chain.Network, peerFeeFilter uint64, fullRBF bool, standard consensus.StandardPolicy, limits consensus.MempoolRelayLimits) error {
	return AdmitInboundTx(raw, consensus.ReorgPeerAddr, nil, nil, pool, nil, utxo, txIx, rb, j, net, peerFeeFilter, fullRBF, standard, limits)
}
