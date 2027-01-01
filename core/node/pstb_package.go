// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"dogego/applog"
	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/wire"
)

// PSTB package relay over the ordinary inv/getdata/tx messages. No new
// message or service bit: a peer that does not take the package just rejects
// the below-floor sweep for its fee, which is never penalised.
//
// Child first: the child is an orphan, its parent is requested with getdata;
// when the parent then fails only on the fee floor, up to
// maxPSTBOrphanCandidates orphan children are tried as a package.
// Parent first: a fee-only rejected sweep goes to a small low-fee parent cache;
// a later child that spends it is tried as a package at once.

const (
	maxPSTBOrphanCandidates = 4
	pstbCacheMaxEntries     = 100
	pstbCacheMaxPerPeer     = 10
	pstbCacheMaxBytes       = 5_000_000
	pstbCacheExpiry         = 20 * time.Minute
)

type pstbCacheEntry struct {
	raw   []byte
	tx    *wire.Tx
	peer  string
	added time.Time
}

// pstbParentCache holds PSTB sweeps that passed every check except the fee
// floor, bounded by count, per-peer count, bytes and age.
type pstbParentCache struct {
	mu      sync.Mutex
	entries map[string]*pstbCacheEntry
	perPeer map[string]int
	bytes   int
	now     func() time.Time
}

func newPSTBParentCache() *pstbParentCache {
	return &pstbParentCache{entries: map[string]*pstbCacheEntry{}, perPeer: map[string]int{}, now: time.Now}
}

// pstbParents is this process's low-fee parent cache.
var pstbParents = newPSTBParentCache()

func (c *pstbParentCache) removeLocked(id string) {
	e, ok := c.entries[id]
	if !ok {
		return
	}
	delete(c.entries, id)
	c.bytes -= len(e.raw)
	if c.perPeer[e.peer]--; c.perPeer[e.peer] <= 0 {
		delete(c.perPeer, e.peer)
	}
}

func (c *pstbParentCache) pruneExpiredLocked() {
	cut := c.now().Add(-pstbCacheExpiry)
	for id, e := range c.entries {
		if e.added.Before(cut) {
			c.removeLocked(id)
		}
	}
}

// oldestLocked returns the oldest entry id, optionally only of one peer.
func (c *pstbParentCache) oldestLocked(peer string, onlyPeer bool) string {
	var best string
	var at time.Time
	for id, e := range c.entries {
		if onlyPeer && e.peer != peer {
			continue
		}
		if best == "" || e.added.Before(at) || (e.added.Equal(at) && id < best) {
			best, at = id, e.added
		}
	}
	return best
}

// Add stores a fee-only rejected sweep; it reports whether it is now cached.
func (c *pstbParentCache) Add(raw []byte, tx *wire.Tx, peer string) bool {
	if c == nil || tx == nil || len(raw) == 0 || len(raw) > pstbCacheMaxBytes {
		return false
	}
	id := mempool.TxIDDisplayHex(tx.TxHash())
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked()
	if _, ok := c.entries[id]; ok {
		return true
	}
	for c.perPeer[peer] >= pstbCacheMaxPerPeer {
		c.removeLocked(c.oldestLocked(peer, true))
	}
	for len(c.entries) >= pstbCacheMaxEntries || (len(c.entries) > 0 && c.bytes+len(raw) > pstbCacheMaxBytes) {
		c.removeLocked(c.oldestLocked("", false))
	}
	c.entries[id] = &pstbCacheEntry{raw: append([]byte(nil), raw...), tx: tx, peer: peer, added: c.now()}
	c.perPeer[peer]++
	c.bytes += len(raw)
	return true
}

// Get returns a cached sweep by txid.
func (c *pstbParentCache) Get(id string) ([]byte, *wire.Tx, bool) {
	raw, tx, _, ok := c.getWithPeer(id)
	return raw, tx, ok
}

// getWithPeer is Get plus the peer that sent the sweep (Core
// LowFeeParent.fromPeer).
func (c *pstbParentCache) getWithPeer(id string) ([]byte, *wire.Tx, string, bool) {
	if c == nil {
		return nil, nil, "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked()
	e, ok := c.entries[id]
	if !ok {
		return nil, nil, "", false
	}
	return e.raw, e.tx, e.peer, true
}

// Contains reports whether id is cached (duplicate suppression for inv and
// orphan parent requests).
func (c *pstbParentCache) Contains(id string) bool {
	_, _, ok := c.Get(id)
	return ok
}

// Remove drops one entry.
func (c *pstbParentCache) Remove(id string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.removeLocked(id)
	c.mu.Unlock()
}

// RemovePeer drops the entries a disconnected peer sent.
func (c *pstbParentCache) RemovePeer(peer string) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for id, e := range c.entries {
		if e.peer == peer {
			c.removeLocked(id)
			n++
		}
	}
	return n
}

// PruneSpent drops entries with an input that is no longer unspent (after a
// block or a reorganization).
func (c *pstbParentCache) PruneSpent(utxo consensus.UtxoOutpointSource) int {
	if c == nil || utxo == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked()
	n := 0
	for id, e := range c.entries {
		for _, in := range e.tx.Vin {
			if _, _, ok := utxo.UnspentOutpoint(in.PrevHash, in.PrevIdx); !ok {
				c.removeLocked(id)
				n++
				break
			}
		}
	}
	return n
}

// Stats returns the entry count, total bytes and per-peer counts.
func (c *pstbParentCache) Stats() (entries, bytes int, perPeer map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	perPeer = make(map[string]int, len(c.perPeer))
	for k, v := range c.perPeer {
		perPeer[k] = v
	}
	return len(c.entries), c.bytes, perPeer
}

// IDs lists cached txids (sorted).
func (c *pstbParentCache) IDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.entries))
	for id := range c.entries {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// pstbPackageOptions is the restricted package of P2P relay and mempool
// reload: Core pstbrelay.cpp and LoadMempoolTx call AcceptPSTBPackage with
// nAbsurdFee = 0 and maxFeeRate = 0 (no fee limit; MaxPackageFee -1), and
// AcceptPSTBPackage requires PSTBPhaseAt(tip + 1) == MANDATORY.
func pstbPackageOptions(pool *mempool.Pool) consensus.PSTBPackageOptions {
	return consensus.PSTBPackageOptions{
		Fee:              consensus.NodePackageFeePolicy(pool.MinRelayFeePerKB()),
		MaxPackageFee:    -1,
		RequirePSTBPhase: true,
	}
}

// packageMemberDoS is Core PSTBPackageResult parentDoS and childDoS: the DoS
// of the failing member's own reject. Only a member that is itself invalid
// (parent-invalid:*, child-invalid:*) carries one; a package that fails on
// fee, size, conflict or topology scores nobody. The score comes from the
// node's Core table through classifyTxReject.
func packageMemberDoS(err error) (parentDoS, childDoS int, reason string) {
	var pe *consensus.PackageError
	if !errors.As(err, &pe) || pe.Err == nil {
		return 0, 0, ""
	}
	var mr *consensus.MempoolReject
	if !errors.As(pe.Err, &mr) {
		return 0, 0, pe.Reason
	}
	dos := classifyTxReject(mr, nil).dos
	switch {
	case strings.HasPrefix(pe.Reason, consensus.PackageReasonParentInvalid):
		return dos, 0, pe.Reason
	case strings.HasPrefix(pe.Reason, consensus.PackageReasonChildInvalid):
		return 0, dos, pe.Reason
	}
	return 0, 0, pe.Reason
}

// pstbPackageEnabled reports whether the next block enforces PSTB. The package
// path does not depend on -pstbrelay (the NODE_PSTB hint) or on peer bits.
func pstbPackageEnabled(adm consensus.MempoolAdmission) bool {
	if adm.Journal == nil {
		return false
	}
	tip, err := adm.Journal.TipHeight()
	return err == nil && consensus.PSTBActive(tip+1, adm.Net)
}

// packagePolicyErr makes a package failure look like a fee/policy reject to
// the P2P reject and misbehaviour code, unless a member is plainly invalid.
func packagePolicyErr(err error) error {
	var pe *consensus.PackageError
	if !errors.As(err, &pe) {
		return err
	}
	switch pe.Reason {
	case consensus.PackageReasonFeeTooLow, consensus.PackageReasonMempoolFull, consensus.PackageReasonMaxFee,
		consensus.PackageReasonConflict, consensus.PackageReasonTooLarge, consensus.PackageReasonMissingInputs,
		consensus.PackageReasonNotPSTBPair, consensus.PackageReasonTopology, consensus.PackageReasonDuplicate:
		return fmt.Errorf("%w: %s", consensus.ErrMinRelayFee, pe.Error())
	}
	if pe.Err != nil {
		return pe.Err
	}
	return err
}

// acceptPSTBPair is the child-first step (Core pstbrelay ProcessParent):
// parent raw from peer just failed only on the fee floor; try it with up to
// four orphan children. It returns the admitted child, or nil, and the
// Misbehaving calls of failed tries: an invalid parent scores peer, an
// invalid child scores the peer that sent the orphan.
func acceptPSTBPair(raw []byte, parent *wire.Tx, peer string, pool *mempool.Pool, orphans *mempool.OrphanPool, adm consensus.MempoolAdmission) ([]byte, []txPenalty) {
	if orphans == nil || pool == nil || pstb.CheckFrame(parent) != nil || !pstbPackageEnabled(adm) {
		return nil, nil
	}
	var pens []txPenalty
	pid := mempool.TxIDDisplayHex(parent.TxHash())
	candidates := orphans.ChildrenOfLimit(pid, maxPSTBOrphanCandidates)
	for _, b := range candidates {
		child, err := wire.DeserializeTx(b)
		if err != nil || !consensus.IsPSTBPairCandidate(parent, child) {
			continue
		}
		cid := mempool.TxIDDisplayHex(child.TxHash())
		_, err = consensus.AcceptPSTBPackage(pool, consensus.PackageTx{Raw: raw, Tx: parent}, consensus.PackageTx{Raw: b, Tx: child}, adm, pstbPackageOptions(pool))
		if err == nil {
			orphans.Remove(cid)
			pstbParents.Remove(pid)
			return b, pens
		}
		reason := consensus.PackageRejectReason(err)
		applog.Line("mempool", fmt.Sprintf("PSTB package %s rejected: %s", pid, reason))
		pDoS, cDoS, why := packageMemberDoS(err)
		var pe *consensus.PackageError
		if errors.As(err, &pe) && strings.HasPrefix(pe.Reason, consensus.PackageReasonParentInvalid) {
			// No child rescues an invalid parent.
			if pDoS > 0 {
				pens = append(pens, txPenalty{peer: peer, dos: pDoS, reason: why})
			}
			return nil, pens
		}
		if errors.As(err, &pe) && strings.HasPrefix(pe.Reason, consensus.PackageReasonChildInvalid) {
			if cDoS > 0 {
				pens = append(pens, txPenalty{peer: orphans.PeerOf(cid), dos: cDoS, reason: why})
			}
			orphans.Remove(cid)
		}
	}
	return nil, pens
}

// acceptPSTBChildOfCachedParent is the parent-first step (Core pstbrelay
// ProcessChild): child from peer is an orphan whose only parent waits in the
// low-fee cache. It returns the parent raw when the package was admitted,
// and the Misbehaving calls of a failure: an invalid parent scores the peer
// that sent it, an invalid child scores peer.
func acceptPSTBChildOfCachedParent(raw []byte, child *wire.Tx, peer string, pool *mempool.Pool, orphans *mempool.OrphanPool, adm consensus.MempoolAdmission) ([]byte, []txPenalty, error) {
	if pool == nil || child == nil || len(child.Vin) != 1 || !pstbPackageEnabled(adm) {
		return nil, nil, nil
	}
	pid := mempool.TxIDDisplayHex(child.Vin[0].PrevHash)
	praw, parent, sweepPeer, ok := pstbParents.getWithPeer(pid)
	if !ok || !consensus.IsPSTBPairCandidate(parent, child) {
		return nil, nil, nil
	}
	_, err := consensus.AcceptPSTBPackage(pool, consensus.PackageTx{Raw: praw, Tx: parent}, consensus.PackageTx{Raw: raw, Tx: child}, adm, pstbPackageOptions(pool))
	cid := mempool.TxIDDisplayHex(child.TxHash())
	if err != nil {
		applog.Line("mempool", fmt.Sprintf("PSTB package %s from cache rejected: %s", pid, consensus.PackageRejectReason(err)))
		if orphans != nil {
			orphans.Remove(cid)
		}
		var pens []txPenalty
		pDoS, cDoS, why := packageMemberDoS(err)
		var pe *consensus.PackageError
		if errors.As(err, &pe) && strings.HasPrefix(pe.Reason, consensus.PackageReasonParentInvalid) {
			// The sweep itself fails: forget it.
			pstbParents.Remove(pid)
			if pDoS > 0 {
				pens = append(pens, txPenalty{peer: sweepPeer, dos: pDoS, reason: why})
			}
		} else if cDoS > 0 {
			pens = append(pens, txPenalty{peer: peer, dos: cDoS, reason: why})
		}
		return nil, pens, packagePolicyErr(err)
	}
	if orphans != nil {
		orphans.Remove(cid)
	}
	pstbParents.Remove(pid)
	return praw, nil, nil
}
