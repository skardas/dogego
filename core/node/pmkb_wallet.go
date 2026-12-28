// SPDX-License-Identifier: MIT

package node

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"dogego/applog"
	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/wire"
)

// pmkbWalletScanCooldown is how long new connections are skipped after each
// wallet scan (DIP-PMKB "Wallet rebroadcast"; experimental interval).
var pmkbWalletScanCooldown = 5 * time.Second

var walletBroadcast atomic.Bool

func init() { walletBroadcast.Store(true) }

// SetWalletBroadcast sets -walletbroadcast. When false the wallet never
// announces its pending sweeps to new peers.
func SetWalletBroadcast(on bool) { walletBroadcast.Store(on) }

// pmkbWallet tracks sweeps submitted by this node's wallet and RPC so they
// can be announced again to a new outbound PMKB relay peer.
type pmkbWallet struct {
	mu       sync.Mutex
	pending  map[string]struct{} // display txid
	nextScan time.Time
}

var localSweeps = &pmkbWallet{pending: map[string]struct{}{}}

// isSweepShape reports a PMKB witness on input zero and no other witness.
func isSweepShape(tx *wire.Tx) bool {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return false
	}
	item := tx.Vin[0].Witness[0]
	if len(item) < 4 || string(item[:4]) != consensus.PMKBPrefix {
		return false
	}
	for i := 1; i < len(tx.Vin); i++ {
		if len(tx.Vin[i].Witness) != 0 {
			return false
		}
	}
	return true
}

// NoteLocalTx records a locally submitted transaction when it is a sweep.
func (w *pmkbWallet) NoteLocalTx(raw []byte) {
	tx, err := wire.DeserializeTx(raw)
	if err != nil || !isSweepShape(tx) {
		return
	}
	w.mu.Lock()
	w.pending[mempool.TxIDDisplayHex(tx.TxHash())] = struct{}{}
	w.mu.Unlock()
}

// PeerReady is called for each new outbound peer. When the peer advertises
// NODE_PMKB, NODE_WITNESS and transaction relay, the wallet announces its
// pending sweeps still in the mempool, resending the original signed bytes
// (no new SHRINCS position). Connections within the scan cooldown are
// skipped and not retried later. It returns the txids sent.
func (w *pmkbWallet) PeerReady(net chain.Network, services uint64, relayTxes bool, pool *mempool.Pool, send func(raw []byte) error, now time.Time) []string {
	if pool == nil || send == nil || !walletBroadcast.Load() || !chain.PMKBRelayEnabled(net) {
		return nil
	}
	if !relayTxes || !chain.IsPMKBRelayPeer(services) {
		return nil
	}
	w.mu.Lock()
	if now.Before(w.nextScan) || len(w.pending) == 0 {
		w.mu.Unlock()
		return nil
	}
	w.nextScan = now.Add(pmkbWalletScanCooldown)
	ids := make([]string, 0, len(w.pending))
	for id := range w.pending {
		ids = append(ids, id)
	}
	w.mu.Unlock()
	var sent []string
	for _, id := range ids {
		raw, err := pool.GetRawByTxID(id)
		if err != nil {
			// Confirmed, replaced or evicted: stop tracking it.
			w.mu.Lock()
			delete(w.pending, id)
			w.mu.Unlock()
			continue
		}
		if send(raw) == nil {
			sent = append(sent, id)
		}
	}
	return sent
}

// pmkbWalletPeerReady runs the wallet trigger for a new outbound session.
func (pm *PeerMgr) pmkbWalletPeerReady(link *peerLink, env RelayEnv) {
	if link == nil || link.inbound || link.peer == nil || link.mw == nil || env.Pool == nil {
		return
	}
	mw := link.mw
	var utxo consensus.UtxoOutpointSource
	if env.BlockStore != nil && env.BlockStore.Utxo != nil {
		utxo = env.BlockStore.Utxo
	}
	sent := localSweeps.PeerReady(pm.params.Net, link.peer.Services, link.peer.RelayTxes, env.Pool, func(raw []byte) error {
		return RelayTxToPeerBloom(mw, raw, 0, nil, true, env.Pool, utxo, env.TxIndex, env.RawBlocks)
	}, time.Now())
	if len(sent) > 0 {
		applog.Line("mempool", fmt.Sprintf("PMKB wallet announced %d sweep(s) to new PMKB peer %s", len(sent), link.addr))
	}
}
