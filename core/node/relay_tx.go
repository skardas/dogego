// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"dogego/applog"
	"dogego/bloom"
	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
	"fmt"
)

// RelayTxToPeer advertises a tx via inv(MSG_TX) when it meets the peer's feefilter (Core inv relay)
// and optional BIP37 bloom / relaytxes constraints.
func RelayTxToPeer(mw *MsgWriter, raw []byte, peerFeeFilter uint64, pool *mempool.Pool, txIx *store.TxIndex, rawBlocks *store.RawBlockStore) error {
	return RelayTxToPeerBloom(mw, raw, peerFeeFilter, nil, true, pool, nil, txIx, rawBlocks)
}

// RelayTxToPeerWithUtxo is RelayTxToPeer using the chain UTXO cache for fee rate.
// Confirmed inputs are not in the mempool. Core stores the fee at accept time and
// still sends inv. Looking only at the mempool left wallet sends accepted locally
// and never announced, so Core and MemeTracker never saw them.
func RelayTxToPeerWithUtxo(mw *MsgWriter, raw []byte, peerFeeFilter uint64, pool *mempool.Pool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, rawBlocks *store.RawBlockStore) error {
	return RelayTxToPeerBloom(mw, raw, peerFeeFilter, nil, true, pool, utxo, txIx, rawBlocks)
}

// RelayTxToPeerBloom is RelayTxToPeer with BIP37 bloom + fRelay gating.
func RelayTxToPeerBloom(mw *MsgWriter, raw []byte, peerFeeFilter uint64, f *bloom.Filter, relayTxes bool, pool *mempool.Pool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, rawBlocks *store.RawBlockStore) error {
	if mw == nil || len(raw) == 0 {
		return nil
	}
	if !relayTxes {
		return nil
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return err
	}
	if f != nil && !f.IsEmpty() && !bloom.MatchRelevantTx(f, tx) {
		return nil
	}
	view := consensus.AdmissionPrevOutViewWithUtxo(pool, utxo, txIx, rawBlocks)
	rate, ok := consensus.TxFeeRateKoinuPerKB(tx, raw, view)
	// PSTB package: apply the peer filter to the package feerate (parent and
	// child together, Core policy sizes), for the child and for the
	// below-floor sweep, so that both are announced when the package pays.
	if peerFeeFilter > 0 && pool != nil {
		if pkgRate, isPkg := pstbPackageRelayRate(tx, pool, view); isPkg {
			if !consensus.MeetsPeerFeeFilter(pkgRate, peerFeeFilter) {
				applog.Line("mempool", fmt.Sprintf("tx relay skipped: package feerate %d < peer feefilter %d koinu/kB", pkgRate, peerFeeFilter))
				return nil
			}
			rate, ok = pkgRate, true
		}
	}
	if !ok {
		inPool := pool != nil && pool.ContainsTxID(mempool.TxIDDisplayHex(tx.TxHash()))
		if !inPool {
			applog.Line("mempool", "tx relay skipped: fee rate unknown (missing prevouts)")
			return nil
		}
		// Already accepted. Announce it. Peers still apply their own policy on getdata.
		applog.Debugf("mempool", "tx relay fee unknown for %s; announcing inv because it is in the local mempool", mempool.TxIDDisplayHex(tx.TxHash()))
		rate = peerFeeFilter
	}
	if !consensus.MeetsPeerFeeFilter(rate, peerFeeFilter) {
		applog.Line("mempool", fmt.Sprintf("tx relay skipped: feerate %d < peer feefilter %d koinu/kB", rate, peerFeeFilter))
		return nil
	}
	body, err := wire.EncodeInvPayload([]wire.InvEntry{{Type: wire.InvTypeTx, Hash: tx.TxHash()}})
	if err != nil {
		return err
	}
	// A tx announced by inv can be fetched from mapRelay for 15 minutes
	// (net_processing.cpp:3352-3364).
	txRelay.relayPut(tx.TxHash(), raw)
	return mw.Write("inv", body)
}

// pstbPackageRelayRate returns the package feerate when tx is a member of a
// pooled PSTB pair: a child whose parent is a pooled sweep, or a pooled sweep
// whose output is spent by a pooled child.
func pstbPackageRelayRate(tx *wire.Tx, pool *mempool.Pool, view consensus.PrevOutView) (uint64, bool) {
	var parent, child *wire.Tx
	if len(tx.Vin) == 1 {
		if raw, err := pool.GetRawByTxID(mempool.TxIDDisplayHex(tx.Vin[0].PrevHash)); err == nil {
			if p, err := wire.DeserializeTx(raw); err == nil && consensus.IsPSTBPairCandidate(p, tx) {
				parent, child = p, tx
			}
		}
	}
	if parent == nil && pstb.CheckFrame(tx) == nil && len(tx.Vout) == 1 {
		if cid := pool.SpenderOfOutpoint(mempool.TxIDDisplayHex(tx.TxHash()), 0); cid != "" {
			if raw, err := pool.GetRawByTxID(cid); err == nil {
				if c, err := wire.DeserializeTx(raw); err == nil && consensus.IsPSTBPairCandidate(tx, c) {
					parent, child = tx, c
				}
			}
		}
	}
	if parent == nil {
		return 0, false
	}
	f, err := consensus.ComputePackageFees([]*wire.Tx{parent, child}, view, consensus.NodePackageFeePolicy(0))
	if err != nil || f.FeeRatePerKB < 0 {
		return 0, false
	}
	return uint64(f.FeeRatePerKB), true
}
