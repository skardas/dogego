// SPDX-License-Identifier: MIT

package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"dogego/applog"
	"dogego/bloom"
	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

// Transaction relay as in Dogecoin Core 1.14 net_processing.cpp (e979efe06):
// inventory trickle, transaction requests, recentRejects, mapRelay, orphan
// processing and feefilter. Constants cite Core file:line.
const (
	inventoryBroadcastInterval    = 5 * time.Second  // INVENTORY_BROADCAST_INTERVAL, validation.h:123
	inventoryBroadcastMax         = 35               // INVENTORY_BROADCAST_MAX, validation.h:126
	avgFeeFilterBroadcastInterval = 10 * time.Minute // AVG_FEEFILTER_BROADCAST_INTERVAL, validation.h:128
	maxFeeFilterChangeDelay       = 5 * time.Minute  // MAX_FEEFILTER_CHANGE_DELAY, validation.h:130
	feeFilterVersion              = 70013            // FEEFILTER_VERSION, version.h:42
	relayTxExpiry                 = 15 * time.Minute // mapRelay entry lifetime, net_processing.cpp:3362
	maxInvSz                      = 50000            // MAX_INV_SZ, net.h
	maxBlocksInTransitPerPeer     = 16               // MAX_BLOCKS_IN_TRANSIT_PER_PEER, validation.h:95
	recentRejectsElements         = 120000           // net_processing.cpp:824
	recentRejectsFpRate           = 0.000001         // net_processing.cpp:824
	inventoryKnownElements        = 50000            // filterInventoryKnown, net.cpp:2745
	inventoryKnownFpRate          = 0.000001         // net.cpp:2745
	oversizedInvScore             = 20               // Misbehaving(20) for inv/getdata > MAX_INV_SZ, net_processing.cpp:1717, 1790
	defaultMinRelayTxFeePerKB     = 100_000          // DEFAULT_MIN_RELAY_TX_FEE, validation.h:59 (COIN/100/10)
	maxFeeRatePerKB               = 1e9              // MAX_FEERATE, policy/fees.h:218
	feeSpacing                    = 1.05             // FEE_SPACING, policy/fees.h:236

	// txRelayTick is how often the send loop looks at each peer. Core's
	// message handler wakes at least every 100 ms.
	txRelayTick = 100 * time.Millisecond
)

// errTxAlreadyHave is returned for a tx Core's AlreadyHave() skips before
// AcceptToMemoryPool (in the mempool, an orphan, recently rejected, ...).
var errTxAlreadyHave = errors.New("transaction already known")

// errOrphanRejectedParents stops an orphan whose parent is in recentRejects
// from entering the orphan pool (net_processing.cpp:2041-2047, 2077-2082).
var errOrphanRejectedParents = errors.New("orphan with rejected parents")

type relayEntry struct {
	raw    []byte
	expiry time.Time
}

type relayExpiry struct {
	at   time.Time
	hash [32]byte
}

// txRelayGlobals is Core's process-wide relay state.
type txRelayGlobals struct {
	rejectsMu  sync.Mutex
	rejects    *rollingBloom // recentRejects
	rejectsTip string        // hashRecentRejectsChainTip

	requests *txRequestTracker // g_txrequest

	relayMu  sync.Mutex
	mapRelay map[[32]byte]relayEntry
	relayExp []relayExpiry // vRelayExpiration

	orphanMu   sync.Mutex
	orphanFrom map[string]string // orphan display txid -> peer it came from (COrphanTx.fromPeer)

	keyMu   sync.Mutex
	keys    map[string]invSortKey
	keysAge time.Time

	tipSource atomic.Pointer[relayTipSource]

	now func() time.Time
}

func newTxRelayGlobals() *txRelayGlobals {
	return &txRelayGlobals{
		rejects:    newRollingBloom(recentRejectsElements, recentRejectsFpRate),
		requests:   newTxRequestTracker(),
		mapRelay:   map[[32]byte]relayEntry{},
		orphanFrom: map[string]string{},
		keys:       map[string]invSortKey{},
		now:        time.Now,
	}
}

// txRelay is this process's relay state (Core keeps these as globals).
var txRelay = newTxRelayGlobals()

type relayTipSource struct {
	j    consensus.HeaderChain
	utxo consensus.UtxoOutpointSource
}

// setRelayTipSource records the chain used for the recentRejects tip key.
func setRelayTipSource(env RelayEnv) {
	src := &relayTipSource{}
	if env.Journal != nil {
		src.j = env.Journal
	}
	if env.BlockStore != nil && env.BlockStore.Utxo != nil {
		src.utxo = env.BlockStore.Utxo
	}
	if src.j == nil && src.utxo == nil {
		return
	}
	txRelay.tipSource.Store(src)
}

// txRelayOwns reports whether the PeerMgr relay loop handles tx relay for
// the connection addr (Core behaviour). Otherwise the legacy direct paths
// run (solo mode, tests without a started PeerMgr).
func (pm *PeerMgr) txRelayOwns(addr string) bool {
	return pm != nil && pm.txRelayOn.Load() && pm.linkFor(addr) != nil
}

// coreTxEnv builds the tx handler environment from the relay environment.
func (pm *PeerMgr) coreTxEnv() txMsgEnv {
	env := pm.relayEnv
	d := txAdmitDeps{
		Pool: env.Pool, Orphans: env.Orphans, TxIndex: env.TxIndex, Raw: env.RawBlocks,
		Net: env.Network, FullRBF: env.FullRBF, Standard: env.Standard, Limits: env.MempoolLimits,
		Source: consensus.SourcePeer,
	}
	if env.BlockStore != nil && env.BlockStore.Utxo != nil {
		d.Utxo = env.BlockStore.Utxo
	}
	if env.Journal != nil {
		d.Journal = env.Journal
	}
	return txMsgEnv{Deps: d, Misbehavior: env.Misbehavior}
}

func (g *txRelayGlobals) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// relayTipKey identifies the chain tip for recentRejects. Core resets the
// filter whenever chainActive.Tip() changes (net_processing.cpp:981-989);
// DogeGo checks mempool txs against its header tip height and UTXO set, so a
// change of either resets it.
func relayTipKey(j consensus.HeaderChain, utxo consensus.UtxoOutpointSource) string {
	// One node has one chain: once the PeerMgr environment is known, every
	// caller uses its journal and UTXO set so the key never flips between
	// callers that pass different views.
	if src := txRelay.tipSource.Load(); src != nil {
		if src.j != nil {
			j = src.j
		}
		if src.utxo != nil {
			utxo = src.utxo
		}
	}
	key := ""
	if hj, ok := j.(*store.HeaderJournal); ok && hj != nil {
		if tip, hash, ok := hj.TipSnapshotNoWait(); ok {
			key = fmt.Sprintf("%d:%s", tip, hash)
		}
	}
	if key == "" && j != nil {
		if tip, err := j.TipHeight(); err == nil {
			key = fmt.Sprintf("%d", tip)
			if h80, err := j.ReadHeaderAt(tip); err == nil && len(h80) >= 80 {
				key += ":" + pow.BlockHashHex(h80)
			}
		}
	}
	if u, ok := utxo.(*store.UtxoCache); ok && u != nil {
		key += fmt.Sprintf("/%d", u.TipHeight())
	}
	return key
}

func (g *txRelayGlobals) checkTipLocked(tip string) {
	if tip != g.rejectsTip {
		g.rejectsTip = tip
		g.rejects.Reset()
	}
}

// RecentlyRejected reports whether h is in recentRejects at this tip.
func (g *txRelayGlobals) RecentlyRejected(h [32]byte, tip string) bool {
	g.rejectsMu.Lock()
	defer g.rejectsMu.Unlock()
	g.checkTipLocked(tip)
	return g.rejects.ContainsHash(h)
}

// AddRecentReject inserts h into recentRejects at this tip.
func (g *txRelayGlobals) AddRecentReject(h [32]byte, tip string) {
	g.rejectsMu.Lock()
	defer g.rejectsMu.Unlock()
	g.checkTipLocked(tip)
	g.rejects.InsertHash(h)
}

// relayPut stores a tx announced by the trickle in mapRelay for 15 minutes
// (net_processing.cpp:3352-3364).
func (g *txRelayGlobals) relayPut(h [32]byte, raw []byte) {
	now := g.clock()
	g.relayMu.Lock()
	defer g.relayMu.Unlock()
	for len(g.relayExp) > 0 && g.relayExp[0].at.Before(now) {
		e := g.relayExp[0]
		g.relayExp = g.relayExp[1:]
		if cur, ok := g.mapRelay[e.hash]; ok && !cur.expiry.After(e.at) {
			delete(g.mapRelay, e.hash)
		}
	}
	if _, ok := g.mapRelay[h]; ok {
		return
	}
	exp := now.Add(relayTxExpiry)
	g.mapRelay[h] = relayEntry{raw: raw, expiry: exp}
	g.relayExp = append(g.relayExp, relayExpiry{at: exp, hash: h})
}

// relayGet returns a tx from mapRelay.
func (g *txRelayGlobals) relayGet(h [32]byte) ([]byte, bool) {
	g.relayMu.Lock()
	defer g.relayMu.Unlock()
	e, ok := g.mapRelay[h]
	if !ok || e.expiry.Before(g.clock()) {
		return nil, false
	}
	return e.raw, true
}

func (g *txRelayGlobals) noteOrphanFrom(id, peer string, orphans *mempool.OrphanPool) {
	g.orphanMu.Lock()
	defer g.orphanMu.Unlock()
	g.orphanFrom[id] = peer
	if orphans != nil && len(g.orphanFrom) > 4*mempool.MaxOrphansCap {
		for k := range g.orphanFrom {
			if !orphans.Contains(k) {
				delete(g.orphanFrom, k)
			}
		}
	}
}

func (g *txRelayGlobals) orphanPeer(id string) string {
	g.orphanMu.Lock()
	defer g.orphanMu.Unlock()
	return g.orphanFrom[id]
}

func (g *txRelayGlobals) forgetOrphan(id string) {
	g.orphanMu.Lock()
	delete(g.orphanFrom, id)
	g.orphanMu.Unlock()
}

// peerTxRelay is the per-connection part of Core's CNode relay state.
type peerTxRelay struct {
	mu sync.Mutex
	// known is filterInventoryKnown (allocated on first use).
	known *rollingBloom
	// toSend is setInventoryTxToSend.
	toSend map[[32]byte]struct{}
	// nextInvSend is nNextInvSend; trickleDue is set when it passed.
	nextInvSend time.Time
	trickleDue  bool
	// sendMempool is fSendMempool; lastMempoolReq is timeLastMempoolReq (unix s).
	sendMempool    bool
	lastMempoolReq int64
	// feefilter send state (lastSentFeeFilter, nextSendTimeFeeFilter).
	lastSentFeeFilter uint64
	nextFeeFilterSend time.Time

	busy atomic.Bool
}

func (s *peerTxRelay) addKnownLocked(h [32]byte) {
	if s.known == nil {
		s.known = newRollingBloom(inventoryKnownElements, inventoryKnownFpRate)
	}
	s.known.InsertHash(h)
}

func (s *peerTxRelay) isKnownLocked(h [32]byte) bool {
	return s.known != nil && s.known.ContainsHash(h)
}

// AddKnown is Core CNode::AddInventoryKnown.
func (s *peerTxRelay) AddKnown(h [32]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.addKnownLocked(h)
	s.mu.Unlock()
}

// IsKnown reports whether the peer knows h (filterInventoryKnown).
func (s *peerTxRelay) IsKnown(h [32]byte) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isKnownLocked(h)
}

// MempoolReqTime is timeLastMempoolReq (0 = never answered a BIP35 request).
func (s *peerTxRelay) MempoolReqTime() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastMempoolReq
}

// txRelayState returns the link's relay state, creating it once.
func (l *peerLink) txRelayState() *peerTxRelay {
	if l == nil {
		return nil
	}
	l.txrOnce.Do(func() {
		l.txr = &peerTxRelay{toSend: map[[32]byte]struct{}{}}
	})
	return l.txr
}

// relaysTxs is Core's pfrom->fRelayTxes: the version relay flag, set to true
// by filterload and filterclear (net_processing.cpp:2725, 2762).
func (l *peerLink) relaysTxs() bool {
	return l.peer == nil || l.peer.RelayTxes || l.filterRelay
}

// linkFor returns the session for addr.
func (pm *PeerMgr) linkFor(addr string) *peerLink {
	if pm == nil || addr == "" {
		return nil
	}
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.sessions[addr]
}

// setFilterRelay records filterload/filterclear: the peer now wants tx invs.
func (pm *PeerMgr) setFilterRelay(addr string) {
	if pm == nil || addr == "" {
		return
	}
	pm.mu.Lock()
	if l := pm.sessions[addr]; l != nil {
		l.filterRelay = true
	}
	pm.mu.Unlock()
}

// RelayTransaction queues h for every connected peer that does not know it
// yet (Core RelayTransaction + CNode::PushInventory, net_processing.cpp:1006
// and net.h:820). The primary sync peer is included. The trickle sends it.
func (pm *PeerMgr) RelayTransaction(h [32]byte) {
	if pm == nil {
		return
	}
	pm.mu.RLock()
	links := make([]*peerLink, 0, len(pm.sessions))
	for _, l := range pm.sessions {
		if l != nil && l.mw != nil {
			links = append(links, l)
		}
	}
	pm.mu.RUnlock()
	for _, l := range links {
		st := l.txRelayState()
		st.mu.Lock()
		if !st.isKnownLocked(h) {
			st.toSend[h] = struct{}{}
		}
		st.mu.Unlock()
	}
}

// RelayTransactionRaw is RelayTransaction for a serialized tx. Before the
// relay loop runs (PeerMgr not started) the tx is announced at once to every
// session, as DogeGo did before.
func (pm *PeerMgr) RelayTransactionRaw(raw []byte) {
	if pm == nil {
		return
	}
	if !pm.txRelayOn.Load() {
		env := pm.relayEnv
		var utxo consensus.UtxoOutpointSource
		if env.BlockStore != nil && env.BlockStore.Utxo != nil {
			utxo = env.BlockStore.Utxo
		}
		pm.broadcastTxNow(raw, "", env.Pool, utxo, env.TxIndex, env.RawBlocks, true)
		return
	}
	if tx, err := wire.DeserializeTx(raw); err == nil {
		pm.RelayTransaction(tx.TxHash())
	}
}

// pushTxInventory queues h for one peer (PushInventory).
func (pm *PeerMgr) pushTxInventory(addr string, h [32]byte) {
	l := pm.linkFor(addr)
	if l == nil {
		return
	}
	st := l.txRelayState()
	st.mu.Lock()
	if !st.isKnownLocked(h) {
		st.toSend[h] = struct{}{}
	}
	st.mu.Unlock()
}

// txPreferredDownload is Core fPreferredDownload: outbound, not a one-shot,
// and a full node (NODE_NETWORK; net_processing.cpp:270).
func txPreferredDownload(l *peerLink) bool {
	if l == nil || l.inbound {
		return false
	}
	return l.peer == nil || l.peer.Services&chain.ServiceNetwork != 0
}

// addTxAnnouncement is Core AddTxAnnouncement (net_processing.cpp:592-617).
func (pm *PeerMgr) addTxAnnouncement(l *peerLink, h [32]byte, now time.Time) {
	if l == nil {
		return
	}
	t := txRelay.requests
	if t.Count(l.addr) >= maxPeerTxAnnouncements {
		return
	}
	preferred := txPreferredDownload(l)
	var delay time.Duration
	if !preferred {
		delay += nonPrefPeerTxDelay
	}
	if t.CountInFlight(l.addr) >= maxPeerTxInFlight {
		delay += overloadedPeerTxDelay
	}
	t.ReceivedInv(l.addr, h, preferred, now.Add(delay))
}

// txHaveEnv is what AlreadyHave looks at.
type txHaveEnv struct {
	Pool    *mempool.Pool
	Orphans *mempool.OrphanPool
	TxIndex *store.TxIndex
	Tip     string
}

// alreadyHaveTx is Core AlreadyHave for MSG_TX (net_processing.cpp:975-996):
// recentRejects, the mempool, the orphan pool and confirmed txs (Core asks
// the coins cache; DogeGo asks the tx index). A PSTB sweep in the low-fee
// parent cache also counts as known.
func alreadyHaveTx(h [32]byte, e txHaveEnv) bool {
	if txRelay.RecentlyRejected(h, e.Tip) {
		return true
	}
	id := mempool.TxIDDisplayHex(h)
	if e.Pool != nil && e.Pool.ContainsTxID(id) {
		return true
	}
	if e.Orphans != nil && e.Orphans.Contains(id) {
		return true
	}
	if pstbParents.Contains(id) {
		return true
	}
	if e.TxIndex != nil {
		if _, _, err := e.TxIndex.Lookup(id); err == nil {
			return true
		}
	}
	return false
}

// relayOrphanStore is the orphan store of the P2P tx handler. It records
// the peer of each orphan (Core COrphanTx.fromPeer), refuses orphans with a
// parent in recentRejects, and never promotes orphans itself: the handler
// runs Core's ProcessOrphanTx so that accepted orphans are relayed and
// invalid ones punish their sender.
type relayOrphanStore struct {
	pool            *mempool.OrphanPool
	tip             string
	checkRejected   bool
	rejectedParents bool
}

func (s *relayOrphanStore) Add(raw []byte, parents []string, fromPeer string) (string, error) {
	if s.checkRejected {
		for _, p := range parents {
			le, ok := displayTxidLE(p)
			if ok && txRelay.RecentlyRejected(le, s.tip) {
				s.rejectedParents = true
				return "", errOrphanRejectedParents
			}
		}
	}
	existed := false
	if h, ok := decodeTxHash(raw); ok {
		existed = s.pool.Contains(mempool.TxIDDisplayHex(h))
	}
	id, err := s.pool.Add(raw, parents, fromPeer)
	if err == nil && id != "" && !existed {
		// AddOrphanTx keeps the first sender (net_processing.cpp:646-648).
		txRelay.noteOrphanFrom(id, fromPeer, s.pool)
	}
	return id, err
}

func (s *relayOrphanStore) Remove(id string) {
	s.pool.Remove(id)
	txRelay.forgetOrphan(id)
}

func (s *relayOrphanStore) ChildrenOf(string) [][]byte { return nil }

// txMsgEnv carries the inputs of the P2P tx handler.
type txMsgEnv struct {
	Deps        txAdmitDeps
	Misbehavior *MisbehaviorTracker
}

func (e txMsgEnv) have(tip string) txHaveEnv {
	return txHaveEnv{Pool: e.Deps.Pool, Orphans: e.Deps.Orphans, TxIndex: e.Deps.TxIndex, Tip: tip}
}

func (e txMsgEnv) tip() string { return relayTipKey(e.Deps.Journal, e.Deps.Utxo) }

// processTxMessage is Core's TX message handler (net_processing.cpp:1985-2127).
// It returns the raws that entered the mempool (parent first); err is the
// admission result (errTxAlreadyHave for AlreadyHave, ErrOrphanTx for an
// orphan).
func (pm *PeerMgr) processTxMessage(addr string, mw *MsgWriter, pl []byte, e txMsgEnv) ([][]byte, error) {
	tx, err := wire.DeserializeTx(pl)
	if err != nil {
		rejectMalformed(mw, "tx")
		return nil, err
	}
	h := tx.TxHash()
	id := mempool.TxIDDisplayHex(h)
	link := pm.linkFor(addr)
	st := link.txRelayState()
	st.AddKnown(h)
	txRelay.requests.ReceivedResponse(addr, h)
	tip := e.tip()
	d := e.Deps
	if d.Pool == nil {
		return nil, fmt.Errorf("no mempool")
	}

	if !witnessAcceptedForNextBlock(d.Journal, d.Net) && tx.HasWitness() {
		// Core ATMP: "no-witness-yet", DoS 0, corruption possible, so the
		// txid stays out of recentRejects (validation.cpp:635,
		// net_processing.cpp:2078).
		RejectWitnessTxIfPresent(mw, addr, nil, tx)
		return nil, ErrWitnessTxRejected
	}

	// DIP-PSTB parent first: a child of a kept low-fee sweep is handled here,
	// before AlreadyHave (Core pstbrelay::ProcessChild,
	// net_processing.cpp:2039-2048). Core then relays both on success and
	// stops: no reject, no recentRejects, no orphan work.
	if len(tx.Vin) == 1 && pstbParents.Contains(mempool.TxIDDisplayHex(tx.Vin[0].PrevHash)) {
		parentRaw, pens, handled, perr := pstbProcessChild(pl, tx, addr, d.Pool, d.admission())
		if handled {
			applyTxPenalties(e.Misbehavior, pens)
			if perr != nil {
				return nil, perr
			}
			pm.RelayTransactionRaw(parentRaw)
			pm.RelayTransactionRaw(pl)
			return [][]byte{parentRaw, pl}, nil
		}
	}

	if alreadyHaveTx(h, e.have(tip)) {
		// Core skips AcceptToMemoryPool and lands in the reject branch with a
		// valid state: the txid goes to recentRejects (net_processing.cpp:2078).
		// A PSTB sweep waiting in the low-fee cache must stay requestable
		// through its child, so it is not added.
		if !tx.HasWitness() && !pstbParents.Contains(id) {
			txRelay.AddRecentReject(h, tip)
		}
		txRelay.requests.ForgetTxHash(h)
		return nil, errTxAlreadyHave
	}

	var ostore consensus.OrphanStore
	var rs *relayOrphanStore
	if d.Orphans != nil {
		rs = &relayOrphanStore{pool: d.Orphans, tip: tip, checkRejected: true}
		ostore = rs
	}
	res, err := admitTxCore(pl, tx, addr, d, pkgFull, ostore)
	applyTxPenalties(e.Misbehavior, res.penalties)
	if err == nil {
		if res.pkg {
			// Child first: Core erases the orphan child, relays both and
			// stops, with no orphan work (net_processing.cpp:2126-2133).
			for _, r := range res.accepted {
				pm.RelayTransactionRaw(r)
			}
			return res.accepted, nil
		}
		pm.relayAccepted(res.accepted, e, tip)
		return res.accepted, nil
	}
	if res.pkg {
		// A package with a kept sweep failed: Core ProcessChild has handled
		// the tx, so there is no reject and no recentRejects entry.
		return nil, err
	}

	if errors.Is(err, consensus.ErrOrphanTx) || errors.Is(err, consensus.ErrMissingPrevout) {
		if rs != nil && rs.rejectedParents {
			// "not keeping orphan with rejected parents" (net_processing.cpp:2076-2082).
			applog.Debug("mempool", "not keeping orphan with rejected parents "+id)
			txRelay.AddRecentReject(h, tip)
			txRelay.requests.ForgetTxHash(h)
			return nil, errOrphanRejectedParents
		}
		// Ask this peer for the missing parents through the request
		// tracker (net_processing.cpp:2048-2057).
		now := txRelay.clock()
		for _, p := range res.missingParents {
			ph, ok := displayTxidLE(p)
			if !ok {
				continue
			}
			st.AddKnown(ph)
			if !alreadyHaveTx(ph, e.have(tip)) {
				pm.addTxAnnouncement(link, ph, now)
			}
		}
		// Once in the orphan pool a tx is AlreadyHave (net_processing.cpp:2061-2063).
		txRelay.requests.ForgetTxHash(h)
		return nil, err
	}

	rst := classifyTxReject(err, tx)
	switch {
	case errors.Is(err, consensus.ErrNodeSyncing):
		// Local state, not a verdict on the tx (Core state.Error).
	case !tx.HasWitness() && !rst.corruption:
		// A PSTB sweep always has a witness (its commitment spend), so a
		// sweep refused for its fee, kept or not, never lands here: Core
		// does not add it to recentRejects and does not forget its
		// requests (net_processing.cpp:2137-2143).
		txRelay.AddRecentReject(h, tip)
		txRelay.requests.ForgetTxHash(h)
	}
	answerTxReject(tx, addr, mw, e.Misbehavior, rst)
	return nil, err
}

// relayAccepted relays txs that entered the mempool and runs the orphans
// that wait for them (RelayTransaction + ProcessOrphanTx).
func (pm *PeerMgr) relayAccepted(accepted [][]byte, e txMsgEnv, tip string) {
	var ids []string
	for _, r := range accepted {
		t, err := wire.DeserializeTx(r)
		if err != nil {
			continue
		}
		h := t.TxHash()
		txRelay.requests.ForgetTxHash(h)
		pm.RelayTransactionRaw(r)
		ids = append(ids, mempool.TxIDDisplayHex(h))
	}
	pm.processOrphanWork(ids, e, tip)
}

// processOrphanWork is Core ProcessOrphanTx (net_processing.cpp:1261-1327):
// orphans that spend an accepted tx are tried again. An accepted orphan is
// relayed; an invalid one punishes the peer it came from with Core's nDoS
// and enters recentRejects. DogeGo runs the whole work set at once.
func (pm *PeerMgr) processOrphanWork(parents []string, e txMsgEnv, tip string) {
	orphans := e.Deps.Orphans
	if orphans == nil || len(parents) == 0 {
		return
	}
	var queue [][]byte
	for _, p := range parents {
		queue = append(queue, orphans.ChildrenOf(p)...)
	}
	misbehaving := map[string]bool{}
	seen := map[string]bool{}
	for len(queue) > 0 {
		raw := queue[0]
		queue = queue[1:]
		otx, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		oh := otx.TxHash()
		oid := mempool.TxIDDisplayHex(oh)
		if seen[oid] || !orphans.Contains(oid) {
			continue
		}
		seen[oid] = true
		from := txRelay.orphanPeer(oid)
		if misbehaving[from] {
			continue
		}
		// No orphan store: an orphan that still misses inputs stays as it is.
		res, err := admitTxCore(raw, otx, from, e.Deps, pkgNone, nil)
		switch {
		case err == nil:
			applog.Debug("mempool", "accepted orphan tx "+oid)
			orphans.Remove(oid)
			txRelay.forgetOrphan(oid)
			for _, r := range res.accepted {
				pm.RelayTransactionRaw(r)
			}
			queue = append(queue, orphans.ChildrenOf(oid)...)
		case errors.Is(err, consensus.ErrOrphanTx) || errors.Is(err, consensus.ErrMissingPrevout),
			errors.Is(err, consensus.ErrNodeSyncing):
			// Still missing inputs (or no verdict yet): keep it.
		default:
			rst := classifyTxReject(err, otx)
			if rst.invalid && rst.dos > 0 && from != "" && e.Misbehavior != nil {
				e.Misbehavior.Note(from, rst.dos, "invalid orphan tx: "+rst.reason)
				misbehaving[from] = true
			}
			if !otx.HasWitness() && !rst.corruption {
				txRelay.AddRecentReject(oh, tip)
			}
			orphans.Remove(oid)
			txRelay.forgetOrphan(oid)
			applog.Debug("mempool", "removed orphan tx "+oid+": "+rst.reason)
		}
	}
}

// afterBlockTxRelay runs after a block is stored. It is Core
// PeerLogicValidation::SyncTransaction for each tx of a connected block
// (net_processing.cpp:833-859): orphans included in the block or in
// conflict with it are erased, and tracked announcements of its txs are
// forgotten. Core does not retry the orphans whose parents the block
// confirmed; they wait in the orphan pool like any other orphan.
func (pm *PeerMgr) afterBlockTxRelay(blockRaw []byte, e txMsgEnv) {
	if len(blockRaw) < 80 {
		return
	}
	var txs []*wire.Tx
	_ = wire.ForEachBlockTx(blockRaw, func(i uint32, tx *wire.Tx) error {
		txRelay.requests.ForgetTxHash(tx.TxHash())
		txs = append(txs, tx)
		return nil
	})
	if e.Deps.Orphans == nil {
		return
	}
	if gone := e.Deps.Orphans.EraseForBlock(txs); len(gone) > 0 {
		for _, id := range gone {
			txRelay.forgetOrphan(id)
		}
		applog.Debug("mempool", fmt.Sprintf("Erased %d orphan tx included or conflicted by block", len(gone)))
	}
}

// invCount reads the entry count of an inv/getdata/notfound payload.
func invCount(pl []byte) (uint64, error) {
	return wire.ReadCompactSize(bytes.NewReader(pl))
}

// checkOversizedInv applies Core's Misbehaving(20) for an inv or getdata
// with more than MAX_INV_SZ entries (net_processing.cpp:1714-1718,
// 1787-1791). It reports whether the message must be dropped.
func checkOversizedInv(addr string, mb *MisbehaviorTracker, cmd string, pl []byte) bool {
	n, err := invCount(pl)
	if err != nil || n <= maxInvSz {
		return false
	}
	if mb != nil {
		mb.Note(addr, oversizedInvScore, fmt.Sprintf("message %s size() = %d", cmd, n))
	}
	return true
}

// handleTxInv is the MSG_TX part of Core's INV handler
// (net_processing.cpp:1711-1770): mark each announced tx known and, unless
// we already have it, register the announcement with the request tracker.
// MSG_WITNESS_TX is handled like MSG_TX and never scored.
func (pm *PeerMgr) handleTxInv(addr string, pl []byte, e txMsgEnv) {
	link := pm.linkFor(addr)
	if link == nil {
		return
	}
	entries, err := wire.DecodeInvPayload(pl)
	if err != nil {
		return
	}
	st := link.txRelayState()
	tip := e.tip()
	now := txRelay.clock()
	for _, inv := range entries {
		if inv.Type != wire.InvTypeTx && inv.Type != wire.InvTypeWitnessTx {
			continue
		}
		st.AddKnown(inv.Hash)
		if !alreadyHaveTx(inv.Hash, e.have(tip)) {
			pm.addTxAnnouncement(link, inv.Hash, now)
		}
	}
}

// handleTxNotFound is Core's NOTFOUND handler (net_processing.cpp:2777-2791).
func (pm *PeerMgr) handleTxNotFound(addr string, pl []byte) {
	n, err := invCount(pl)
	if err != nil || n > maxPeerTxInFlight+maxBlocksInTransitPerPeer {
		return
	}
	entries, err := wire.DecodeInvPayload(pl)
	if err != nil {
		return
	}
	for _, inv := range entries {
		if inv.Type == wire.InvTypeTx || inv.Type == wire.InvTypeWitnessTx {
			txRelay.requests.ReceivedResponse(addr, inv.Hash)
		}
	}
}

// handleMempoolRequest is Core's MEMPOOL handler (net_processing.cpp:2608-2626):
// without NODE_BLOOM the peer is disconnected; otherwise the reply goes out
// on the next trickle. It reports false when the peer must be dropped.
func (pm *PeerMgr) handleMempoolRequest(addr string) bool {
	if pm.advertisedServices()&chain.ServiceBloom == 0 {
		applog.Line("net", "mempool request with bloom filters disabled, disconnect peer "+addr)
		return false
	}
	if l := pm.linkFor(addr); l != nil {
		st := l.txRelayState()
		st.mu.Lock()
		st.sendMempool = true
		st.mu.Unlock()
	}
	return true
}

// handleFeeFilter is Core's FEEFILTER handler (net_processing.cpp:2765-2775):
// values outside MoneyRange are ignored.
func (pm *PeerMgr) handleFeeFilter(addr string, pl []byte) {
	fee, err := wire.DecodeFeeFilterPayload(pl)
	if err != nil {
		return
	}
	if fee > uint64(consensus.MaxMoney) {
		applog.Debug("net", fmt.Sprintf("feefilter %d from %s outside MoneyRange, ignored", fee, addr))
		return
	}
	pm.NotePeerFeeFilter(addr, fee)
}

// poissonNextSend is Core PoissonNextSend (net.cpp:2877).
func poissonNextSend(now time.Time, avg time.Duration) time.Time {
	u := rand.Float64()
	return now.Add(time.Duration(-math.Log1p(-u)*float64(avg) + 0.5))
}

// feeFilterRounder is Core FeeFilterRounder (policy/fees.cpp:491-507) built
// with DEFAULT_MIN_RELAY_TX_FEE.
type feeFilterRounder struct {
	set []float64
	mu  sync.Mutex
	rnd *rand.Rand
}

func newFeeFilterRounder(minIncrementalFee float64) *feeFilterRounder {
	minLimit := math.Max(1, math.Floor(minIncrementalFee/2))
	r := &feeFilterRounder{set: []float64{0}, rnd: rand.New(rand.NewSource(time.Now().UnixNano()))}
	for b := minLimit; b <= maxFeeRatePerKB; b *= feeSpacing {
		r.set = append(r.set, b)
	}
	return r
}

var defaultFeeFilterRounder = newFeeFilterRounder(defaultMinRelayTxFeePerKB)

func (r *feeFilterRounder) round(currentMinFee uint64) uint64 {
	x := float64(currentMinFee)
	i := sort.SearchFloat64s(r.set, x) // lower_bound
	r.mu.Lock()
	down := r.rnd.Uint32()%3 != 0
	r.mu.Unlock()
	if (i != 0 && down) || i == len(r.set) {
		i--
	}
	return uint64(r.set[i])
}

// invSortKey is Core CompareInvMempoolOrder: fewer ancestors first, then
// higher feerate (net_processing.cpp:2963-2978, txmempool.cpp:773-786).
type invSortKey struct {
	ancestors int
	feeRate   uint64
}

func (g *txRelayGlobals) sortKey(pool *mempool.Pool, view consensus.PrevOutView, id string, tx *wire.Tx, raw []byte, now time.Time) invSortKey {
	g.keyMu.Lock()
	if now.Sub(g.keysAge) > time.Second {
		g.keys = map[string]invSortKey{}
		g.keysAge = now
	}
	k, ok := g.keys[id]
	g.keyMu.Unlock()
	if ok {
		return k
	}
	n, err := pool.MempoolAncestorCount(id)
	if err != nil {
		n = 0
	}
	k.ancestors = n + 1
	if r, ok := consensus.TxFeeRateKoinuPerKB(tx, raw, view); ok {
		k.feeRate = r
	}
	g.keyMu.Lock()
	g.keys[id] = k
	g.keyMu.Unlock()
	return k
}

// txRelayFeeFilterRate is the feerate compared with a peer's feefilter: the
// tx's own feerate, or the package feerate for a pooled PSTB pair member
// (DIP-PSTB package relay).
func txRelayFeeFilterRate(tx *wire.Tx, raw []byte, pool *mempool.Pool, view consensus.PrevOutView) (uint64, bool) {
	if rate, ok := pstbPackageRelayRate(tx, pool, view); ok {
		return rate, true
	}
	return consensus.TxFeeRateKoinuPerKB(tx, raw, view)
}

// passesFeeFilter: Core skips a tx whose feerate is below the filter
// (net_processing.cpp:3288-3291, 3344-3346). A tx whose fee cannot be
// computed is in the mempool already and is announced.
func passesFeeFilter(tx *wire.Tx, raw []byte, pool *mempool.Pool, view consensus.PrevOutView, filter uint64) bool {
	if filter == 0 {
		return true
	}
	rate, ok := txRelayFeeFilterRate(tx, raw, pool, view)
	if !ok {
		return true
	}
	return rate >= filter
}

// txRelayLinkSnap is what the send loop reads of a session under pm.mu.
type txRelayLinkSnap struct {
	link      *peerLink
	addr      string
	mw        *MsgWriter
	inbound   bool
	relayTxes bool
	feeFilter uint64
	bloom     *bloom.Filter
	version   int32
	witness   bool
}

// runTxRelayLoop is the tx part of Core's SendMessages for every session.
func (pm *PeerMgr) runTxRelayLoop(ctx context.Context) {
	t := time.NewTicker(txRelayTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pm.txRelayTickOnce()
		}
	}
}

func (pm *PeerMgr) txRelaySnapshot() []txRelayLinkSnap {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	out := make([]txRelayLinkSnap, 0, len(pm.sessions))
	for addr, l := range pm.sessions {
		if l == nil || l.mw == nil {
			continue
		}
		s := txRelayLinkSnap{link: l, addr: addr, mw: l.mw, inbound: l.inbound, relayTxes: l.relaysTxs(), feeFilter: l.peerFeeFilter, bloom: l.bloom}
		if l.peer != nil {
			s.version = l.peer.ProtocolVersion
			s.witness = chain.HasWitness(l.peer.Services)
		}
		out = append(out, s)
	}
	return out
}

// txRelayTickOnce starts a send for every session that has tx work now.
func (pm *PeerMgr) txRelayTickOnce() {
	env := pm.relayEnv
	now := txRelay.clock()
	for _, s := range pm.txRelaySnapshot() {
		s.mw.txRelayManaged.Store(true)
		st := s.link.txRelayState()
		if !pm.txRelayHasWork(s, st, env, now) {
			continue
		}
		if !st.busy.CompareAndSwap(false, true) {
			continue
		}
		go func(s txRelayLinkSnap, st *peerTxRelay) {
			defer st.busy.Store(false)
			pm.sendTxMessages(s, st, env, txRelay.clock())
		}(s, st)
	}
}

func (pm *PeerMgr) txRelayHasWork(s txRelayLinkSnap, st *peerTxRelay, env RelayEnv, now time.Time) bool {
	work := false
	st.mu.Lock()
	if st.nextInvSend.Before(now) {
		// fSendTrickle for this round only: what is queued now goes out,
		// what comes later waits for the next Poisson time.
		// Half the delay for outbound peers (net_processing.cpp:3261-3267;
		// 5 >> 1 is 2 seconds in Core's integer arithmetic).
		avg := inventoryBroadcastInterval
		if !s.inbound {
			avg = 2 * time.Second
		}
		st.nextInvSend = poissonNextSend(now, avg)
		if len(st.toSend) > 0 || st.sendMempool {
			st.trickleDue = true
		} else if !s.relayTxes {
			st.toSend = map[[32]byte]struct{}{}
		}
	}
	if st.trickleDue {
		work = true
	}
	if s.version >= feeFilterVersion && env.Pool != nil {
		if now.After(st.nextFeeFilterSend) {
			work = true
		} else if now.Add(maxFeeFilterChangeDelay).Before(st.nextFeeFilterSend) {
			cur := env.Pool.MinRelayFeePerKB()
			last := st.lastSentFeeFilter
			if cur < 3*last/4 || cur > 4*last/3 {
				work = true
			}
		}
	}
	st.mu.Unlock()
	if !work && txRelay.requests.HasCandidates(s.addr) {
		work = true
	}
	return work
}

// sendTxMessages sends the trickled tx invs, the tx getdata requests and the
// feefilter for one peer.
func (pm *PeerMgr) sendTxMessages(s txRelayLinkSnap, st *peerTxRelay, env RelayEnv, now time.Time) {
	pool := env.Pool
	var utxo consensus.UtxoOutpointSource
	if env.BlockStore != nil && env.BlockStore.Utxo != nil {
		utxo = env.BlockStore.Utxo
	}
	if pool != nil {
		view := consensus.AdmissionPrevOutViewWithUtxo(pool, utxo, env.TxIndex, env.RawBlocks)
		if inv := pm.buildTrickle(s, st, pool, view, now); len(inv) > 0 {
			for i := 0; i < len(inv); i += maxInvSz {
				end := i + maxInvSz
				if end > len(inv) {
					end = len(inv)
				}
				body, err := wire.EncodeInvPayload(inv[i:end])
				if err != nil {
					break
				}
				if err := s.mw.Write("inv", body); err != nil {
					applog.Debug("mempool", fmt.Sprintf("tx inv to %s: %v", s.addr, err))
					break
				}
			}
		}
	}
	pm.sendTxRequests(s, env, now)
	if pool != nil && s.version >= feeFilterVersion {
		pm.maybeSendFeeFilter(s, st, pool, now)
	}
}

// buildTrickle is the inventory part of SendMessages
// (net_processing.cpp:3261-3373).
func (pm *PeerMgr) buildTrickle(s txRelayLinkSnap, st *peerTxRelay, pool *mempool.Pool, view consensus.PrevOutView, now time.Time) []wire.InvEntry {
	st.mu.Lock()
	if !st.trickleDue {
		st.mu.Unlock()
		return nil
	}
	st.trickleDue = false
	if !s.relayTxes {
		st.toSend = map[[32]byte]struct{}{}
	}
	sendMempool := st.sendMempool
	st.sendMempool = false
	st.mu.Unlock()

	var inv []wire.InvEntry
	if sendMempool {
		// BIP35 reply (net_processing.cpp:3276-3306).
		pool.ForEachTxID(func(h [32]byte, raw []byte) {
			tx, err := wire.DeserializeTx(raw)
			if err != nil {
				return
			}
			st.mu.Lock()
			delete(st.toSend, h)
			st.mu.Unlock()
			if !passesFeeFilter(tx, raw, pool, view, s.feeFilter) {
				return
			}
			if s.bloom != nil && !s.bloom.IsEmpty() && !bloom.MatchRelevantTx(s.bloom, tx) {
				return
			}
			st.AddKnown(h)
			inv = append(inv, wire.InvEntry{Type: wire.InvTypeTx, Hash: h})
		})
		st.mu.Lock()
		st.lastMempoolReq = now.Unix()
		st.mu.Unlock()
		s.mw.mempoolReqTime.Store(now.Unix())
	}

	type cand struct {
		h   [32]byte
		id  string
		tx  *wire.Tx
		raw []byte
		key invSortKey
	}
	st.mu.Lock()
	hashes := make([][32]byte, 0, len(st.toSend))
	for h := range st.toSend {
		hashes = append(hashes, h)
	}
	st.mu.Unlock()
	if len(hashes) == 0 {
		return inv
	}
	cands := make([]cand, 0, len(hashes))
	var gone [][32]byte
	for _, h := range hashes {
		id := mempool.TxIDDisplayHex(h)
		raw, err := pool.GetRawByTxID(id)
		if err != nil {
			gone = append(gone, h) // not in the mempool anymore
			continue
		}
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			gone = append(gone, h)
			continue
		}
		cands = append(cands, cand{h: h, id: id, tx: tx, raw: raw, key: txRelay.sortKey(pool, view, id, tx, raw, now)})
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i].key, cands[j].key
		if a.ancestors != b.ancestors {
			return a.ancestors < b.ancestors
		}
		if a.feeRate != b.feeRate {
			return a.feeRate > b.feeRate
		}
		// Equal score: the larger uint256 hash first (txmempool.h
		// CompareTxMemPoolEntryByScore, reversed by CompareInvMempoolOrder).
		return bytes.Compare(cands[i].h[:], cands[j].h[:]) > 0
	})
	st.mu.Lock()
	for _, h := range gone {
		delete(st.toSend, h)
	}
	st.mu.Unlock()
	relayed := 0
	for _, c := range cands {
		if relayed >= inventoryBroadcastMax {
			break
		}
		st.mu.Lock()
		delete(st.toSend, c.h)
		known := st.isKnownLocked(c.h)
		st.mu.Unlock()
		if known {
			continue
		}
		if !passesFeeFilter(c.tx, c.raw, pool, view, s.feeFilter) {
			continue
		}
		if s.bloom != nil && !s.bloom.IsEmpty() && !bloom.MatchRelevantTx(s.bloom, c.tx) {
			continue
		}
		inv = append(inv, wire.InvEntry{Type: wire.InvTypeTx, Hash: c.h})
		relayed++
		txRelay.relayPut(c.h, c.raw)
		st.AddKnown(c.h)
	}
	return inv
}

// sendTxRequests is the "getdata (non-blocks)" part of SendMessages
// (net_processing.cpp:3465-3487).
func (pm *PeerMgr) sendTxRequests(s txRelayLinkSnap, env RelayEnv, now time.Time) {
	t := txRelay.requests
	requestable, expired := t.GetRequestable(s.addr, now)
	for _, e := range expired {
		applog.Debug("net", fmt.Sprintf("timeout of inflight tx %s from peer=%s", mempool.TxIDDisplayHex(e.hash), e.peer))
	}
	if len(requestable) == 0 {
		return
	}
	var utxo consensus.UtxoOutpointSource
	if env.BlockStore != nil && env.BlockStore.Utxo != nil {
		utxo = env.BlockStore.Utxo
	}
	var j consensus.HeaderChain
	if env.Journal != nil {
		j = env.Journal
	}
	have := txHaveEnv{Pool: env.Pool, Orphans: env.Orphans, TxIndex: env.TxIndex, Tip: relayTipKey(j, utxo)}
	kind := uint32(wire.InvTypeTx)
	if witnessFetchEnabled.Load() && s.witness {
		kind = wire.InvTypeWitnessTx // GetFetchFlags, net_processing.cpp:1237-1243
	}
	var get []wire.InvEntry
	flush := func() {
		if len(get) == 0 {
			return
		}
		if body, err := wire.EncodeGetData(get); err == nil {
			if err := s.mw.Write("getdata", body); err != nil {
				applog.Debug("mempool", fmt.Sprintf("getdata tx request failed to %s: %v", s.addr, err))
			}
		}
		get = get[:0]
	}
	for _, h := range requestable {
		if alreadyHaveTx(h, have) {
			t.ForgetTxHash(h)
			continue
		}
		get = append(get, wire.InvEntry{Type: kind, Hash: h})
		t.RequestedTx(s.addr, h, now.Add(getDataTxInterval))
		if len(get) >= maxGetDataSz {
			flush()
		}
	}
	flush()
}

// maybeSendFeeFilter is the feefilter part of SendMessages
// (net_processing.cpp:3490-3516).
func (pm *PeerMgr) maybeSendFeeFilter(s txRelayLinkSnap, st *peerTxRelay, pool *mempool.Pool, now time.Time) {
	current := pool.MinRelayFeePerKB()
	st.mu.Lock()
	var send bool
	var filter uint64
	if now.After(st.nextFeeFilterSend) {
		filter = defaultFeeFilterRounder.round(current)
		// -limitfreerelay defaults to 0 in Dogecoin Core, so the filter is at
		// least the min relay fee (net_processing.cpp:3503-3504).
		if m := consensus.MinRelayTxFeePerKB(); filter < m {
			filter = m
		}
		if filter != st.lastSentFeeFilter {
			send = true
			st.lastSentFeeFilter = filter
		}
		st.nextFeeFilterSend = poissonNextSend(now, avgFeeFilterBroadcastInterval)
	} else if now.Add(maxFeeFilterChangeDelay).Before(st.nextFeeFilterSend) &&
		(current < 3*st.lastSentFeeFilter/4 || current > 4*st.lastSentFeeFilter/3) {
		st.nextFeeFilterSend = now.Add(time.Duration(rand.Int63n(int64(maxFeeFilterChangeDelay/time.Second))) * time.Second)
	}
	st.mu.Unlock()
	if send {
		if err := s.mw.Write("feefilter", wire.EncodeFeeFilterPayload(filter)); err == nil {
			applog.Debug("net", fmt.Sprintf("feefilter %d koinu/kB sent to %s", filter, s.addr))
		}
	}
}

// forgetPeerTxRelay drops a disconnected peer's tx announcements.
func forgetPeerTxRelay(addr string) {
	txRelay.requests.DisconnectedPeer(addr)
}
