// SPDX-License-Identifier: MIT

package node

import (
	"errors"

	"dogego/consensus"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

// peerTxResult is what the "tx" message handler did.
type peerTxResult struct {
	accepted [][]byte
	err      error
}

// onPeerTxMessage handles a "tx" message like Core's TX handler. When the
// PeerMgr relay loop does not own the connection (solo mode), missing
// parents are asked for at once with getdata.
func (pm *PeerMgr) onPeerTxMessage(addr string, mw *MsgWriter, pl []byte, e txMsgEnv, peerWitness bool) peerTxResult {
	accepted, err := pm.processTxMessage(addr, mw, pl, e)
	if (errors.Is(err, consensus.ErrOrphanTx) || errors.Is(err, consensus.ErrMissingPrevout)) && !pm.txRelayOwns(addr) && mw != nil {
		view := consensus.AdmissionPrevOutViewWithUtxo(e.Deps.Pool, e.Deps.Utxo, e.Deps.TxIndex, e.Deps.Raw)
		requestOrphanParentsTip(mw, pl, e.Deps.Pool, e.Deps.Orphans, e.Deps.TxIndex, view, witnessFetchEnabled.Load() && peerWitness, e.tip())
	}
	return peerTxResult{accepted: accepted, err: err}
}

// soloTxEnv builds the tx handler environment from the primary loop's
// values (solo mode, no PeerMgr).
func soloTxEnv(pool *mempool.Pool, orphans *mempool.OrphanPool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, raw *store.RawBlockStore, j consensus.HeaderChain, cfg Config, mb *MisbehaviorTracker) txMsgEnv {
	return txMsgEnv{Deps: txAdmitDeps{
		Pool: pool, Orphans: orphans, Utxo: utxo, TxIndex: txIx, Raw: raw, Journal: j,
		Net: cfg.Network, FullRBF: cfg.FullRBF, Standard: cfg.Standard, Limits: cfg.MempoolLimits,
		Source: consensus.SourcePeer,
	}, Misbehavior: mb}
}

// onPeerGetData serves a getdata message. More than MAX_INV_SZ entries
// scores 20 and the message is dropped (net_processing.cpp:1787-1791).
func (pm *PeerMgr) onPeerGetData(addr string, mb *MisbehaviorTracker, serve *GetDataServeEnv, pl []byte) bool {
	if checkOversizedInv(addr, mb, "getdata", pl) {
		return false
	}
	if l := pm.linkFor(addr); l != nil {
		st := l.txRelayState()
		serve.Known = st.IsKnown
	}
	return true
}

// onPeerInv applies the MAX_INV_SZ rule to an inv message
// (net_processing.cpp:1714-1718). It reports false when the message must be
// dropped.
func onPeerInv(addr string, mb *MisbehaviorTracker, pl []byte) bool {
	return !checkOversizedInv(addr, mb, "inv", pl)
}

// onPeerNotFound processes tx entries of a notfound message.
func (pm *PeerMgr) onPeerNotFound(addr string, pl []byte) {
	pm.handleTxNotFound(addr, pl)
}

// decodeTxHash returns the txid of a serialized tx.
func decodeTxHash(raw []byte) ([32]byte, bool) {
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return [32]byte{}, false
	}
	return tx.TxHash(), true
}
