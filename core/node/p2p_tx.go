// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"errors"
	"fmt"
	"strings"

	"dogego/applog"
	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

// ErrWitnessTxRejected is returned when an inbound tx carries witness data
// before the next block enforces DIP-P2MR (Core "no-witness-yet").
var ErrWitnessTxRejected = errors.New("witness transaction rejected")

// RejectWitnessTxIfPresent answers a witness tx that arrives before witness
// activation like Core: reject REJECT_NONSTANDARD "no-witness-yet" with
// DoS 0 (validation.cpp:635). The peer is never scored; mb is kept for
// callers and ignored.
func RejectWitnessTxIfPresent(mw *MsgWriter, peerAddr string, mb *MisbehaviorTracker, tx *wire.Tx) bool {
	if tx == nil || !tx.HasWitness() {
		return false
	}
	_ = mb
	h := tx.TxHash()
	r := coreTxRejectTable["no-witness-yet"]
	_ = RejectTx(mw, h, byte(r.code), "no-witness-yet")
	applog.Line("mempool", fmt.Sprintf("P2P witness tx rejected from %s: no-witness-yet", peerAddr))
	return true
}

// witnessAcceptedForNextBlock reports whether the next block enforces
// DIP-P2MR, so witness transactions are relayed instead of punished.
func witnessAcceptedForNextBlock(j consensus.HeaderChain, net chain.Network) bool {
	if !chain.IsWitnessScheduled(net) {
		return false
	}
	next := int64(0)
	if j != nil {
		if tip, err := j.TipHeight(); err == nil {
			next = tip + 1
		}
	}
	return consensus.P2MRActive(next, net)
}

// txAdmitDeps are the chain and policy inputs of one P2P tx admission.
type txAdmitDeps struct {
	Pool     *mempool.Pool
	Orphans  *mempool.OrphanPool
	Utxo     consensus.UtxoOutpointSource
	TxIndex  *store.TxIndex
	Raw      *store.RawBlockStore
	Journal  consensus.HeaderChain
	Net      chain.Network
	FullRBF  bool
	Standard consensus.StandardPolicy
	Limits   consensus.MempoolRelayLimits
	// Source is Core's caller of AcceptToMemoryPool: SourcePeer for a
	// relayed tx (fLimitFree = true, no absurd fee limit), SourceReorg for
	// a tx of a disconnected block (fLimitFree = false, no package rescue).
	Source consensus.AdmissionSource
}

func (d txAdmitDeps) admission() consensus.MempoolAdmission {
	adm := consensus.NewMempoolAdmissionWithUtxo(d.Pool, d.Pool, d.Utxo, d.TxIndex, d.Raw, d.Journal, d.Net)
	adm.Source = d.Source
	adm.MinRelayFeePerKB = consensus.EffectiveMinRelayFeePerKB(0, d.Pool.MinRelayFeePerKB())
	adm.FullRBF = d.FullRBF
	adm.Standard = d.Standard
	d.Limits.Apply(&adm)
	return adm
}

// peerTxAdmit is what one admission did besides its error.
type peerTxAdmit struct {
	// accepted are the raws that entered the pool, parent before child.
	accepted [][]byte
	// pstbFeeOnly is set when tx is a PSTB-eligible parent refused only for
	// the fee floor: it goes to the low-fee parent cache, never to
	// recentRejects (DIP-PSTB package relay, cpfp-spec section 6).
	pstbFeeOnly bool
	// pkg is set when the result comes from the PSTB package path. The
	// package error itself scores nobody; penalties carries the DoS of a
	// failing member, as Core pstbrelay.cpp ProcessChild/ProcessParent.
	pkg bool
	// penalties are Core's Misbehaving(peer, parentDoS/childDoS) calls of
	// the PSTB package paths (only DoS > 0).
	penalties []txPenalty
	// missingParents lists the parents of an orphan (display txids).
	missingParents []string
}

// txPenalty is one Misbehaving call: the peer that sent a failing package
// member, and that member's DoS.
type txPenalty struct {
	peer   string
	dos    int
	reason string
}

// isFeeFloorReject is Core IsFeeFloorReject (pstbpackage.cpp): the
// standalone check refused the tx only for its fee (REJECT_INSUFFICIENTFEE
// with "mempool min fee not met", "insufficient priority" or "rate limited
// free transaction"). Only such a sweep is tried as a package parent.
func isFeeFloorReject(err error) bool {
	if !errors.Is(err, consensus.ErrMinRelayFee) || consensus.MempoolRejectCode(err) != wire.RejectInsufficientFee {
		return false
	}
	switch consensus.MempoolRejectReason(err) {
	case "mempool min fee not met", "insufficient priority", "rate limited free transaction":
		return true
	}
	return false
}

// PSTB package paths of admitTxCore.
const (
	pkgNone      = iota // plain admission (orphan retries)
	pkgChildOnly        // child first only: a fee-only sweep takes its orphan child
	pkgFull             // also parent first (low-fee cache) and a child of a cached parent
)

// admitTxCore runs mempool admission for one P2P tx, with the PSTB package
// paths of pkg. orphanStore receives orphans; a nil store keeps them out
// of the orphan pool.
func admitTxCore(pl []byte, tx *wire.Tx, peerAddr string, d txAdmitDeps, pkg int, orphanStore consensus.OrphanStore) (peerTxAdmit, error) {
	var res peerTxAdmit
	adm := d.admission()
	err := consensus.AcceptMempoolTxWithOrphans(pl, tx, d.Pool, orphanStore, adm, peerAddr)
	if err == nil {
		res.accepted = [][]byte{pl}
		return res, nil
	}
	// The package rescue runs only for a relayed tx (Core pstbrelay runs in
	// the TX message handler; DisconnectTip and the RPCs have none).
	peerSourced := d.Source == consensus.SourcePeer && peerAddr != consensus.ReorgPeerAddr
	switch {
	case pkg >= pkgChildOnly && peerSourced && isFeeFloorReject(err) && pstb.CheckFrame(tx) == nil:
		// Child first: the sweep failed on the fee floor; try its orphan children.
		child, pens := acceptPSTBPair(pl, tx, peerAddr, d.Pool, d.Orphans, adm)
		res.penalties = pens
		if child != nil {
			res.accepted = [][]byte{pl, child}
			res.pkg = true
			return res, nil
		}
		// Parent first: keep a fee-only rejected sweep for a later child.
		if pkg == pkgFull && pstbPackageEnabled(adm) && consensus.PSTBParentFeeOnly(tx, adm) {
			res.pstbFeeOnly = true
			if pstbParents.Add(pl, tx, peerAddr) {
				applog.Line("mempool", fmt.Sprintf("PSTB sweep %s below the fee floor kept for a package", mempool.TxIDDisplayHex(tx.TxHash())))
			}
		}
	case errors.Is(err, consensus.ErrOrphanTx) || errors.Is(err, consensus.ErrMissingPrevout):
		res.missingParents = consensus.MissingParentTxIDs(tx, adm.View)
		if pkg == pkgFull && peerSourced && errors.Is(err, consensus.ErrOrphanTx) {
			// A child whose parent waits in the low-fee cache.
			parentRaw, pens, perr := acceptPSTBChildOfCachedParent(pl, tx, peerAddr, d.Pool, d.Orphans, adm)
			res.penalties = append(res.penalties, pens...)
			if parentRaw != nil {
				res.accepted = [][]byte{parentRaw, pl}
				res.pkg = true
				res.missingParents = nil
				return res, nil
			}
			if perr != nil {
				res.pkg = true
				res.missingParents = nil
				return res, perr
			}
		}
	}
	return res, err
}

// AdmitInboundTx decodes and admits a legacy tx from P2P (witness rejected before mempool policy).
func AdmitInboundTx(pl []byte, peerAddr string, mw *MsgWriter, mb *MisbehaviorTracker, pool *mempool.Pool, orphans *mempool.OrphanPool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, raw *store.RawBlockStore, j consensus.HeaderChain, net chain.Network, peerFeeFilter uint64, fullRBF bool, standard consensus.StandardPolicy, limits consensus.MempoolRelayLimits) error {
	return admitPeerTx(pl, peerAddr, mw, mb, pool, orphans, utxo, txIx, raw, j, net, nil, fullRBF, standard, limits)
}

// admitPeerTxMode is the admission source and PSTB package mode of
// admitPeerTx. A tx of a disconnected block (peerAddr ReorgPeerAddr) is Core
// DisconnectTip's AcceptToMemoryPool(fLimitFree = false, no absurd fee
// limit, fOverrideMempoolLimit) with no package rescue; anything else is a
// relayed tx (fLimitFree = true).
func admitPeerTxMode(peerAddr string, relay bool) (consensus.AdmissionSource, int) {
	if peerAddr == consensus.ReorgPeerAddr {
		return consensus.SourceReorg, pkgNone
	}
	if relay {
		return consensus.SourcePeer, pkgFull
	}
	return consensus.SourcePeer, pkgChildOnly
}

// admitPeerTx is plain admission for callers outside the P2P tx handler
// (reorg re-admission, DGR, tests). With pm set, the PSTB package paths run
// and accepted txs are queued for relay to every peer.
func admitPeerTx(pl []byte, peerAddr string, mw *MsgWriter, mb *MisbehaviorTracker, pool *mempool.Pool, orphans *mempool.OrphanPool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, raw *store.RawBlockStore, j consensus.HeaderChain, net chain.Network, pm *PeerMgr, fullRBF bool, standard consensus.StandardPolicy, limits consensus.MempoolRelayLimits) error {
	tx, err := wire.DeserializeTx(pl)
	if err != nil {
		return err
	}
	if !witnessAcceptedForNextBlock(j, net) && tx.HasWitness() {
		RejectWitnessTxIfPresent(mw, peerAddr, mb, tx)
		return ErrWitnessTxRejected
	}
	source, mode := admitPeerTxMode(peerAddr, pm != nil)
	d := txAdmitDeps{Pool: pool, Orphans: orphans, Utxo: utxo, TxIndex: txIx, Raw: raw, Journal: j, Net: net, FullRBF: fullRBF, Standard: standard, Limits: limits, Source: source}
	var ostore consensus.OrphanStore
	if orphans != nil {
		ostore = orphans
	}
	res, err := admitTxCore(pl, tx, peerAddr, d, mode, ostore)
	applyTxPenalties(mb, res.penalties)
	if err == nil && pm != nil {
		for _, r := range res.accepted {
			pm.RelayTransactionRaw(r)
		}
	}
	return err
}

// mempoolRejectIsPolicy reports admission failures Core does not punish (nDoS = 0).
// A conflicting tx that is not BIP125-replaceable is normal relay: the first-seen
// tx stays in the pool and the peer must not be banned or the mempool never fills.
func mempoolRejectIsPolicy(err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, consensus.ErrMinRelayFee),
		errors.Is(err, consensus.ErrAbsurdlyHighFee),
		errors.Is(err, consensus.ErrNonStandardTx),
		errors.Is(err, consensus.ErrMissingPrevout),
		errors.Is(err, consensus.ErrNonFinalTx),
		errors.Is(err, consensus.ErrSequenceLock),
		errors.Is(err, consensus.ErrCoinbaseImmature),
		errors.Is(err, consensus.ErrRBFInsufficientFee),
		errors.Is(err, consensus.ErrRBFNotReplaceable),
		errors.Is(err, consensus.ErrRBFTxTooManyDescendants),
		errors.Is(err, consensus.ErrRBFTooManyConflicts),
		errors.Is(err, consensus.ErrRBFNewUnconfirmedInput):
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "mempool full") ||
		strings.Contains(msg, "too-long-mempool-chain") ||
		strings.Contains(msg, "too-many-descendants") ||
		strings.Contains(msg, "non-standard") ||
		strings.Contains(msg, "nonstandard")
}

// policyBanReasonSubstrings are reject texts that were stored on bans Core would not have made.
func policyBanReasonSubstrings() []string {
	return []string{
		"txn-mempool-conflict",
		"insufficient fee",
		"mempool min fee not met",
		"too many potential replacements",
		"replacement-adds-unconfirmed",
		"too-long-mempool-chain",
		"too-many-descendants",
		"absurdly-high-fee",
		"missing inputs",
		"mempool full",
		"node still syncing",
		"non-standard",
		"nonstandard",
		"dust",
		"non-final",
		"non-bip68-final",
		"reject:",
		"rate limited free transaction",
		"bad-txns-inputs-spent",
		"no-witness-yet",
		"witness transaction",
		"witness tx inv",
	}
}

// HandleInboundTxAdmissionFailure answers a failed P2P tx admission like
// Core's TX handler (net_processing.cpp:2114-2126): a reject message with
// Core's code and reason (never an internal code, at most 111 chars) and the
// nDoS of coreTxRejectTable. Missing inputs (orphans) are not invalid and get
// neither.
func HandleInboundTxAdmissionFailure(pl []byte, peerAddr string, mw *MsgWriter, mb *MisbehaviorTracker, err error) {
	if err == nil || errors.Is(err, consensus.ErrOrphanTx) || errors.Is(err, consensus.ErrMissingPrevout) {
		return
	}
	tx, derr := wire.DeserializeTx(pl)
	if derr != nil {
		if len(pl) > 0 {
			rejectMalformed(mw, "tx")
		}
		return
	}
	answerTxReject(tx, peerAddr, mw, mb, classifyTxReject(err, tx))
}

func answerTxReject(tx *wire.Tx, peerAddr string, mw *MsgWriter, mb *MisbehaviorTracker, st txRejectState) {
	if !st.invalid {
		return
	}
	if st.sendable() {
		if err := RejectTx(mw, tx.TxHash(), byte(st.code), st.p2pReason()); err != nil {
			applog.Line("mempool", "P2P tx reject send: "+err.Error())
		}
	}
	if st.dos > 0 && mb != nil && peerAddr != "" {
		mb.Note(peerAddr, st.dos, st.reason)
	}
}

// applyTxPenalties runs the Misbehaving calls of the PSTB package paths.
func applyTxPenalties(mb *MisbehaviorTracker, pens []txPenalty) {
	if mb == nil {
		return
	}
	for _, p := range pens {
		if p.dos > 0 && p.peer != "" {
			mb.Note(p.peer, p.dos, p.reason)
		}
	}
}

// rejectMalformed answers a message that does not parse (Core
// ProcessMessages: REJECT_MALFORMED "error parsing message",
// net_processing.cpp:2926). No DoS.
func rejectMalformed(mw *MsgWriter, cmd string) {
	if mw == nil {
		return
	}
	if pl, err := wire.EncodeReject(cmd, wire.RejectMalformed, "error parsing message", nil); err == nil {
		_ = mw.Write("reject", pl)
	}
}
