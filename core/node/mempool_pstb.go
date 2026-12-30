// SPDX-License-Identifier: MIT

package node

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"dogego/applog"
	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/store"
)

// pstbMempoolState remembers whether PSTB applied to the next block at the
// last check, so the pool is rechecked when the activation state changes.
type pstbMempoolState struct {
	mu   sync.Mutex
	last int // -1 unknown, 0 inactive, 1 active
}

var pstbPoolState = pstbMempoolState{last: -1}

// RecheckMempoolPSTB applies DIP-PSTB "Automatic mempool checks" after a tip
// change: when the next block's PSTB state changed, or when blocks were
// disconnected, every pooled transaction is checked against the rules for
// the next block on the selected branch. Invalid transactions and their
// descendants are removed. It returns the removed txids.
func RecheckMempoolPSTB(pool *mempool.Pool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, raw *store.RawBlockStore, j consensus.HeaderChain, net chain.Network, standard consensus.StandardPolicy, disconnected bool) []string {
	if pool == nil || j == nil || consensus.PSTBActivationHeight(net) == consensus.NoActivationHeight {
		return nil
	}
	tip, err := j.TipHeight()
	if err != nil {
		return nil
	}
	state := 0
	if consensus.PSTBActive(tip+1, net) {
		state = 2
	} else if consensus.PSTBCommitActive(tip+1, net) {
		state = 1
	}
	pstbPoolState.mu.Lock()
	changed := pstbPoolState.last != state
	pstbPoolState.last = state
	pstbPoolState.mu.Unlock()
	if !changed && !disconnected {
		return nil
	}
	if pool.Count() == 0 {
		return nil
	}
	txs, _, _, err := pool.SpendEdges()
	if err != nil {
		return nil
	}
	adm := consensus.NewMempoolAdmissionWithUtxo(pool, pool, utxo, txIx, raw, j, net)
	adm.Standard = standard
	ids := make([]string, 0, len(txs))
	for id := range txs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var removed []string
	gone := map[string]bool{}
	for _, id := range ids {
		if gone[id] {
			continue
		}
		if err := consensus.RecheckMempoolTxPSTB(txs[id], adm); err != nil {
			r, _ := pool.RemoveCluster(id)
			for _, x := range r {
				gone[x] = true
			}
			removed = append(removed, r...)
			applog.Line("mempool", fmt.Sprintf("pstb recheck removed %s (+%d descendants): %v", id, max(len(r)-1, 0), err))
		}
	}
	return removed
}

// pstbReorgSettle is how long the selected tip must stay unchanged after a
// disconnect before the reorg recheck runs. Checking each temporary tip of
// a reorganization can drop a sweep that is valid on the final branch.
var pstbReorgSettle = 750 * time.Millisecond

// pstbReorgMaxDefer caps how long new blocks can push a pending step back:
// during a fast catch-up the recheck still runs at least this often.
var pstbReorgMaxDefer = 5 * time.Second

// pstbReorgScheduler runs one deferred reorg step (resurrect disconnected
// transactions, then RecheckMempoolPSTB) once the tip settles. Runs are
// serialized, and a pending step runs at most pstbReorgMaxDefer after it was
// first queued however often the deadline is pushed back.
type pstbReorgScheduler struct {
	mu      sync.Mutex
	runMu   sync.Mutex
	timer   *time.Timer
	pending []func()
	first   time.Time // when the oldest pending step was queued
}

var pstbReorg pstbReorgScheduler

// schedule queues fn and (re)arms the settle timer.
func (s *pstbReorgScheduler) schedule(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn != nil {
		if len(s.pending) == 0 {
			s.first = time.Now()
		}
		s.pending = append(s.pending, fn)
	}
	s.armLocked()
}

// deferIfPending pushes a pending step's deadline back and reports whether
// one was pending; checking and re-arming happen under one lock, so a step
// that fires in between is never mistaken for a pending one.
func (s *pstbReorgScheduler) deferIfPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) == 0 {
		return false
	}
	s.armLocked()
	return true
}

func (s *pstbReorgScheduler) armLocked() {
	if len(s.pending) == 0 {
		return
	}
	d := pstbReorgSettle
	if left := pstbReorgMaxDefer - time.Since(s.first); left < d {
		d = left
	}
	if d < 0 {
		d = 0
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(d, s.run)
}

// active reports whether a deferred reorg step is waiting.
func (s *pstbReorgScheduler) active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) > 0
}

func (s *pstbReorgScheduler) run() {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	s.mu.Lock()
	fns := s.pending
	s.pending = nil
	s.timer = nil
	s.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}
