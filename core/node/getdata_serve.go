// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"context"
	"fmt"

	"dogego/applog"
	"dogego/bloom"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

const (
	maxServeBlocksPerGetData = 128
	maxServeTxsPerGetData    = 1000
	maxLookupsPerGetData     = 2048
)

// GetDataServeEnv holds data sources for answering inbound getdata (Core ProcessGetData subset).
type GetDataServeEnv struct {
	Raw   *store.RawBlockStore
	Pool  *mempool.Pool
	TxIx  *store.TxIndex
	Bloom *bloom.Filter // optional BIP37 filter for MSG_FILTERED_BLOCK
	// OnTxServed fires after a tx payload is written to the peer. Wallet
	// broadcast uses that as proof the announcement left this node.
	OnTxServed func(txid string)
	// PeerWitness is set when the peer advertised NODE_WITNESS.
	PeerWitness bool
	// Known reports whether this peer knows a tx (filterInventoryKnown). It
	// is used for the PSTB package exception; nil means unknown.
	Known func([32]byte) bool
}

// HandleInboundGetData serves block/tx inventory from local store and mempool; sends notfound for the rest.
func HandleInboundGetData(ctx context.Context, mw *MsgWriter, env GetDataServeEnv, payload []byte) error {
	if mw == nil {
		return nil
	}
	entries, err := wire.DecodeInvPayload(payload)
	if err != nil {
		return err
	}
	var notfound []wire.InvEntry
	servedBlk, servedTx, servedFilt := 0, 0, 0
	// Lookups that miss still cost disk/mempool work; bound them per message so a
	// 50k-entry getdata of random hashes is answered with notfound cheaply.
	lookups := 0
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if lookups >= maxLookupsPerGetData {
			notfound = append(notfound, e)
			continue
		}
		lookups++
		switch e.Type {
		case wire.InvTypeBlock, wire.InvTypeWitnessBlock:
			if servedBlk >= maxServeBlocksPerGetData {
				notfound = append(notfound, e)
				continue
			}
			raw, ok := serveBlock(env.Raw, e.Hash)
			if !ok {
				notfound = append(notfound, e)
				continue
			}
			// Witness data exists only where SegWit is scheduled; elsewhere a
			// stored block is already legacy and need not be re-parsed.
			if e.Type == wire.InvTypeBlock && witnessFetchEnabled.Load() {
				// MSG_BLOCK gets the legacy serialization: a peer that did not
				// ask for witness data validates the stripped block.
				if sb, err := wire.StripBlockWitness(raw); err == nil {
					raw = sb
				}
			}
			if err := mw.Write("block", raw); err != nil {
				return err
			}
			servedBlk++
		case wire.InvTypeCmpctBlock:
			if servedBlk >= maxServeBlocksPerGetData {
				notfound = append(notfound, e)
				continue
			}
			blockRaw, ok := serveBlock(env.Raw, e.Hash)
			if !ok {
				notfound = append(notfound, e)
				continue
			}
			hasWitness := false
			if witnessFetchEnabled.Load() {
				hasWitness, _ = wire.BlockHasWitness(blockRaw)
			}
			cmpct, cmpctOK := ServeCmpctBlockFromRaw(blockRaw)
			if hasWitness {
				// BIP152 version 1 has no witness; serve the full block in the
				// form the peer can validate.
				cmpctOK = false
				if !env.PeerWitness {
					if sb, err := wire.StripBlockWitness(blockRaw); err == nil {
						blockRaw = sb
					}
				}
			}
			if !cmpctOK {
				// AuxPoW and other non-cmpct blocks: serve full block (Core-shaped fallback).
				cmpctMetrics.FallbackFullBlock.Add(1)
				if err := mw.Write("block", blockRaw); err != nil {
					return err
				}
				servedBlk++
				continue
			}
			if err := mw.Write("cmpctblock", cmpct); err != nil {
				return err
			}
			cmpctMetrics.ServedGetData.Add(1)
			servedBlk++
		case wire.InvTypeFilteredBlock:
			if env.Bloom == nil || env.Bloom.IsEmpty() {
				notfound = append(notfound, e)
				continue
			}
			if servedFilt >= maxServeBlocksPerGetData {
				notfound = append(notfound, e)
				continue
			}
			n, err := serveFilteredBlock(mw, env, e.Hash)
			if err != nil || n == 0 {
				notfound = append(notfound, e)
				continue
			}
			servedFilt++
			servedTx += n - 1 // merkleblock + matched txs; count txs toward batch
		case wire.InvTypeTx, wire.InvTypeWitnessTx:
			if servedTx >= maxServeTxsPerGetData {
				notfound = append(notfound, e)
				continue
			}
			raw, ok := serveTx(env, e.Hash, mw.mempoolReqTime.Load())
			if !ok {
				notfound = append(notfound, e)
				continue
			}
			if e.Type == wire.InvTypeTx {
				if st, err := wire.StripTxWitness(raw); err == nil {
					raw = st
				}
			}
			if err := mw.Write("tx", raw); err != nil {
				return err
			}
			if env.OnTxServed != nil {
				env.OnTxServed(mempool.TxIDDisplayHex(e.Hash))
			}
			servedTx++
		default:
			notfound = append(notfound, e)
		}
	}
	if len(notfound) == 0 {
		logGetDataServed(servedBlk, servedFilt, servedTx, 0)
		return nil
	}
	pl, err := wire.EncodeNotFound(notfound)
	if err != nil {
		return err
	}
	if err := mw.Write("notfound", pl); err != nil {
		return err
	}
	logGetDataServed(servedBlk, servedFilt, servedTx, len(notfound))
	return nil
}

// logGetDataServed keeps block serves on the operator log. Tx-only replies are
// debug: a busy mempool otherwise prints the same line once per peer getdata.
func logGetDataServed(servedBlk, servedFilt, servedTx, notfound int) {
	if servedBlk == 0 && servedFilt == 0 && servedTx == 0 {
		return
	}
	msg := fmt.Sprintf("getdata served %d block(s), %d filtered, %d tx(s)", servedBlk, servedFilt, servedTx)
	if notfound > 0 {
		msg += fmt.Sprintf("; notfound %d", notfound)
	}
	if servedBlk == 0 && servedFilt == 0 {
		applog.Debug("net", msg)
		return
	}
	applog.Line("net", msg)
}

// serveFilteredBlock sends merkleblock + matched txs. Returns number of messages written (0 = fail).
func serveFilteredBlock(mw *MsgWriter, env GetDataServeEnv, hashLE [32]byte) (int, error) {
	raw, ok := serveBlock(env.Raw, hashLE)
	if !ok || len(raw) < 80 {
		return 0, nil
	}
	pb, err := wire.ParseBlock(raw)
	if err != nil {
		return 0, err
	}
	txids := make([][32]byte, len(pb.Txs))
	match := make([]bool, len(pb.Txs))
	var matched []*wire.Tx
	for i, tx := range pb.Txs {
		txids[i] = tx.TxHash()
		if bloom.MatchRelevantTx(env.Bloom, tx) {
			match[i] = true
			matched = append(matched, tx)
		}
	}
	pmt, err := wire.NewPartialMerkleTree(txids, match)
	if err != nil {
		return 0, err
	}
	mb, err := wire.SerializeMerkleBlock(raw[:80], pmt)
	if err != nil {
		return 0, err
	}
	if err := mw.Write("merkleblock", mb); err != nil {
		return 0, err
	}
	n := 1
	for _, tx := range matched {
		// BIP37 matched transactions go out as MSG_TX: legacy serialization.
		rawTx := tx.SerializeForHash()
		if err := mw.Write("tx", rawTx); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func serveBlock(raw *store.RawBlockStore, hashLE [32]byte) ([]byte, bool) {
	if raw == nil {
		return nil, false
	}
	b, err := raw.Get(hashLE)
	if err != nil {
		return nil, false
	}
	return b, true
}

// serveTx is Core ProcessGetData for MSG_TX (net_processing.cpp:1183-1203):
// a tx is served from mapRelay, or from the mempool when it entered the
// mempool no later than the peer's last BIP35 mempool request
// (timeLastMempoolReq). Confirmed txs are never served. DIP-PSTB adds one
// case: the pooled parent of a PSTB child that was announced is served too.
func serveTx(env GetDataServeEnv, hashLE [32]byte, lastMempoolReq int64) ([]byte, bool) {
	if raw, ok := txRelay.relayGet(hashLE); ok {
		return raw, true
	}
	if env.Pool == nil {
		return nil, false
	}
	txid := mempool.TxIDDisplayHex(hashLE)
	raw, err := env.Pool.GetRawByTxID(txid)
	if err != nil {
		return nil, false
	}
	if lastMempoolReq > 0 {
		if t := env.Pool.EntryTime(txid); t > 0 && t <= lastMempoolReq {
			return raw, true
		}
	}
	if pstbAnnouncedChildOf(env, txid, raw) {
		return raw, true
	}
	return nil, false
}

// pstbAnnouncedChildOf reports whether the pooled tx parentRaw is the parent
// of a pooled PSTB pair whose child this peer already knows (it sent us the
// child, or we announced it): the peer needs the parent to take the package,
// and serving it tells the peer nothing it cannot read from the child.
// Without a known-filter (legacy path) the child must be in mapRelay.
func pstbAnnouncedChildOf(env GetDataServeEnv, parentTxid string, parentRaw []byte) bool {
	parent, err := wire.DeserializeTx(parentRaw)
	if err != nil || len(parent.Vout) != 1 {
		return false
	}
	cid := env.Pool.SpenderOfOutpoint(parentTxid, 0)
	if cid == "" {
		return false
	}
	ch, ok := displayTxidLE(cid)
	if !ok {
		return false
	}
	if env.Known != nil {
		if !env.Known(ch) {
			return false
		}
	} else if _, ok := txRelay.relayGet(ch); !ok {
		return false
	}
	childRaw, err := env.Pool.GetRawByTxID(cid)
	if err != nil {
		return false
	}
	child, err := wire.DeserializeTx(childRaw)
	if err != nil {
		return false
	}
	return consensus.IsPSTBPairCandidate(parent, child)
}
