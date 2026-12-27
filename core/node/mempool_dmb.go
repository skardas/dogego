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

// dmbMempoolState remembers whether DMB applied to the next block at the
// last check, so the pool is rechecked when the activation state changes.
type dmbMempoolState struct {
	mu   sync.Mutex
	last int // -1 unknown, 0 inactive, 1 active
}

var dmbPoolState = dmbMempoolState{last: -1}

// RecheckMempoolDMB applies DIP-DMB "Automatic mempool checks" after a tip
// change: when the next block's DMB state changed, or when blocks were
// disconnected, every pooled transaction is checked against the rules for
// the next block on the selected branch. Invalid transactions and their
// descendants are removed. It returns the removed txids.
func RecheckMempoolDMB(pool *mempool.Pool, utxo consensus.UtxoOutpointSource, txIx *store.TxIndex, raw *store.RawBlockStore, j consensus.HeaderChain, net chain.Network, standard consensus.StandardPolicy, disconnected bool) []string {
	if pool == nil || j == nil || consensus.DMBActivationHeight(net) == consensus.NoActivationHeight {
		return nil
	}
	tip, err := j.TipHeight()
	if err != nil {
		return nil
	}
	state := 0
	if consensus.DMBActive(tip+1, net) {
		state = 1
	}
	dmbPoolState.mu.Lock()
	changed := dmbPoolState.last != state
	dmbPoolState.last = state
	dmbPoolState.mu.Unlock()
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
		if err := consensus.RecheckMempoolTxDMB(txs[id], adm); err != nil {
			r, _ := pool.RemoveCluster(id)
			for _, x := range r {
				gone[x] = true
			}
			removed = append(removed, r...)
			applog.Line("mempool", fmt.Sprintf("dmb recheck removed %s (+%d descendants): %v", id, max(len(r)-1, 0), err))
		}
	}
	return removed
}

// dmbReorgSettle is how long the selected tip must stay unchanged after a
// disconnect before the reorg recheck runs. Checking each temporary tip of
// a reorganization can drop a sweep that is valid on the final branch.
var dmbReorgSettle = 750 * time.Millisecond

// dmbReorgMaxDefer caps how long new blocks can push a pending step back:
// during a fast catch-up the recheck still runs at least this often.
var dmbReorgMaxDefer = 5 * time.Second

// dmbReorgScheduler runs one deferred reorg step (resurrect disconnected
// transactions, then RecheckMempoolDMB) once the tip settles. Runs are
// serialized, and a pending step runs at most dmbReorgMaxDefer after it was
// first queued however often the deadline is pushed back.
type dmbReorgScheduler struct {
	mu      sync.Mutex
	runMu   sync.Mutex
	timer   *time.Timer
	pending []func()
	first   time.Time // when the oldest pending step was queued
}

var dmbReorg dmbReorgScheduler

// schedule queues fn and (re)arms the settle timer.
func (s *dmbReorgScheduler) schedule(fn func()) {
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
func (s *dmbReorgScheduler) deferIfPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) == 0 {
		return false
	}
	s.armLocked()
	return true
}

func (s *dmbReorgScheduler) armLocked() {
	if len(s.pending) == 0 {
		return
	}
	d := dmbReorgSettle
	if left := dmbReorgMaxDefer - time.Since(s.first); left < d {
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
func (s *dmbReorgScheduler) active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) > 0
}

func (s *dmbReorgScheduler) run() {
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
