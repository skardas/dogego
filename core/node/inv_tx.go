// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"context"
	"fmt"

	"dogego/applog"
	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

const (
	maxInvTxFetchPerMessage = 500
	maxInvTxScanPerMessage  = 50000 // MAX_INV_SZ
)

// TxInvMempoolCtx groups dependencies for admitting txs fetched via inv/getdata.
type TxInvMempoolCtx struct {
	Network                chain.Network
	AllowUnverifiedMempool bool
	FullRBF                bool
	Standard               consensus.StandardPolicy
	MempoolLimits          consensus.MempoolRelayLimits
}

// HandleInvTxFetch requests unknown transactions advertised by inv (Core inv→getdata→tx).
// Sends an asynchronous getdata request and lets the normal P2P "tx" message handler admit the transactions.
func HandleInvTxFetch(ctx context.Context, w *MsgWriter, p chain.Params, pool *mempool.Pool, orphans *mempool.OrphanPool, txIx *store.TxIndex, raw *store.RawBlockStore, j consensus.HeaderChain, peerFeeFilter uint64, mc TxInvMempoolCtx, peerAddr string, mb *MisbehaviorTracker, pm *PeerMgr, invPayload []byte) {
	if w == nil || pool == nil || mc.AllowUnverifiedMempool {
		return
	}
	// Each unknown inv does a txindex lookup and then a getdata. During deep
	// chainstate replay that random read evicts the UTXO cache the next block
	// needs. A missing-coin repair is not that: it can run for hours at the tip,
	// and gating on it left the mempool empty while peers relayed normally.
	if chainstateConnectOwnsDisk.Load() {
		return
	}
	if pm.txRelayOwns(peerAddr) {
		// Core: announcements go to the request tracker and the relay loop
		// sends the getdata (net_processing.cpp:1754-1763, 3465-3487).
		pm.handleTxInv(peerAddr, invPayload, pm.coreTxEnv())
		return
	}
	entries, err := wire.DecodeInvPayload(invPayload)
	if err != nil || len(entries) == 0 {
		return
	}
	var toFetch []wire.InvEntry
	unknown := 0
	for _, e := range entries {
		// Known entries are cheap to skip. Only unknown txs count toward the scan cap,
		// so a BIP35 reply whose first ids we already have still yields the rest.
		if unknown >= maxInvTxScanPerMessage {
			break
		}
		// Core treats MSG_WITNESS_TX like MSG_TX and never scores it
		// (net_processing.cpp:1733-1764).
		if e.Type != wire.InvTypeTx && e.Type != wire.InvTypeWitnessTx {
			continue
		}
		e.Type = wire.InvTypeTx
		id := pow.LEUint256DisplayHex(e.Hash[:])
		if txRelay.RecentlyRejected(e.Hash, relayTipKey(j, nil)) {
			continue
		}
		if pool.ContainsTxID(id) {
			continue
		}
		if txIx != nil {
			if _, _, err := txIx.Lookup(id); err == nil {
				continue
			}
		}
		if orphans != nil && orphans.Contains(id) {
			continue
		}
		if pstbParents.Contains(id) {
			continue // a below-floor sweep already waiting for its child
		}
		unknown++
		toFetch = append(toFetch, e)
	}
	if len(toFetch) == 0 {
		return
	}
	// After activation ask witness-capable peers for the full serialization
	// (Core: MSG_WITNESS_TX on getdata, MSG_TX on inv).
	if witnessFetchEnabled.Load() && pm != nil {
		if svc, ok := pm.PeerServices(peerAddr); ok && chain.HasWitness(svc) {
			for i := range toFetch {
				toFetch[i].Type = wire.InvTypeWitnessTx
			}
		}
	}
	totalRequested := 0
	for i := 0; i < len(toFetch); i += maxInvTxFetchPerMessage {
		end := i + maxInvTxFetchPerMessage
		if end > len(toFetch) {
			end = len(toFetch)
		}
		chunk := toFetch[i:end]
		pl, err := wire.EncodeGetData(chunk)
		if err != nil {
			break
		}
		if err := w.Write("getdata", pl); err != nil {
			applog.Line("mempool", fmt.Sprintf("getdata tx request failed to %s: %v", peerAddr, err))
			if pm != nil && isPermanentFetchErr(err) {
				pm.FailPeerLink(peerAddr)
			}
			break
		}
		totalRequested += len(chunk)
	}
	if totalRequested > 0 {
		applog.Debug("mempool", fmt.Sprintf("requested %d tx(s) from %s via getdata", totalRequested, peerAddr))
	}
}
