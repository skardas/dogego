// SPDX-License-Identifier: MIT

package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/store"
	"dogego/wallet/pstbrecords"
)

type sweepScheduler struct {
	mu          sync.Mutex // cancellation and publication must not pass each other
	file        *pstbrecords.ScheduleFile
	writeFailed bool
	states      map[string]string
	net         chain.Network
	lastTip     string
	retry       time.Time
	// For the Legacy Key Migration Safety checks (may be nil in tests).
	pool *mempool.Pool
	ix   *store.TxIndex
	// lkms holds the state of groups released by the wallet.
	lkms      map[string]string
	lkmsTip   string
	lkmsRetry time.Time
}

// StartPSTBScheduler is called once before the wallet RPC becomes available.
func StartPSTBScheduler(ctx context.Context, paths *DataPaths, net chain.Network, j HeaderJournal, pool *mempool.Pool, blocks *store.RawBlockStore, ix *store.TxIndex, relay func([]byte) error, enabled func() bool) error {
	if consensus.PSTBActivationHeight(net) == consensus.NoActivationHeight {
		return nil
	}
	if paths.ChainDataDir == "" || paths.Utxo == nil || pool == nil || ix == nil {
		return errors.New("wallet chain state unavailable")
	}
	file, err := pstbrecords.LoadSchedule(paths.ChainDataDir)
	if err != nil {
		return err
	}
	s := &sweepScheduler{file: file, net: net, states: make(map[string]string), pool: pool, ix: ix, lkms: map[string]string{}}
	paths.sweeps = s
	lkmsWatchMempool(net, paths, pool)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				s.mu.Lock()
				if !s.writeFailed && enabled() {
					if tip, e := j.BestBlockHashHex(); e == nil && (tip != s.lkmsTip || !now.Before(s.lkmsRetry)) {
						s.lkmsTip, s.lkmsRetry = tip, now.Add(time.Minute)
						s.lkms = lkmsAutoRelease(net, paths, j, pool, blocks, ix, relay)
					}
				}
				if !s.writeFailed && len(s.file.Groups) > 0 {
					if !enabled() {
						for id := range s.file.Groups {
							s.states[id] = "broadcast disabled"
						}
						s.lastTip = ""
					} else if tip, e := j.BestBlockHashHex(); e == nil && (tip != s.lastTip || !now.Before(s.retry)) {
						s.lastTip = tip
						s.retry = now.Add(time.Minute)
						for id, g := range s.file.Groups {
							s.states[id] = s.publish(g, paths, j, pool, blocks, ix, relay, tip)
							if s.states[id] == "waiting for chain sync" || s.states[id] == "tip changed" {
								s.lastTip = ""
							}
						}
					}
				}
				s.mu.Unlock()
			}
		}
	}()
	return nil
}

// A missing or spent commitment has no observable UTXO height. The
// remaining coins still give a lower bound for pending sweeps.
func (s *sweepScheduler) maturity(g *pstbrecords.Group, paths *DataPaths) (int64, bool) {
	var first int64
	known := len(g.Sweeps) > 0
	view := consensus.UtxoPrevOutView{Source: paths.Utxo}
	for _, tx := range g.Sweeps {
		in := tx.Vin[len(tx.Vin)-1]
		e, ok := view.Lookup(in.PrevHash, in.PrevIdx)
		if !ok || e.Height <= 0 || !consensus.PSTBCommitActive(e.Height, s.net) {
			known = false
			continue
		}
		first = max(first, consensus.PSTBFundingMaturity(s.net, e.Height, e.Coinbase))
	}
	return first, known
}

// Validate all pending inputs against the current UTXOs before any broadcast.
// At registration only, simulate the first eligible height without relaying.
func (s *sweepScheduler) verify(g *pstbrecords.Group, i int, paths *DataPaths, height int64) error {
	tx := g.Sweeps[i]
	view := consensus.UtxoPrevOutView{Source: paths.Utxo}
	if !consensus.IsPSTBSweep(tx, view) {
		return errors.New("missing or invalid PSTB inputs")
	}
	flags := consensus.ScriptVerifyPSTB | consensus.ScriptVerifyP2MR | consensus.ScriptVerifyWitness
	if err := consensus.CheckTxInputsAtHeight(tx, view, height, s.net); err != nil {
		return err
	}
	return consensus.VerifyScriptFlagsEnv(tx, view, flags, s.net, &consensus.PSTBEnv{Height: height})
}

func (s *sweepScheduler) publish(g *pstbrecords.Group, paths *DataPaths, j HeaderJournal, pool *mempool.Pool, blocks *store.RawBlockStore, ix *store.TxIndex, relay func([]byte) error, tip string) string {
	h, err := j.TipHeight()
	if err != nil || h != paths.Utxo.TipHeight() {
		return "waiting for chain sync"
	}
	if !consensus.PSTBCommitActive(h, s.net) {
		return "blocked: PSTB inactive"
	}
	if !consensus.PSTBActive(h+1, s.net) {
		return "waiting for maturity"
	}
	if first, _ := s.maturity(g, paths); h+1 < first {
		return "waiting for maturity"
	}
	// Legacy Key Migration Safety: a new coin of a wallet key, or wallet
	// facts that are not reliable, pause the release (wallet policy only).
	if reason := s.lkmsPause(g, paths, j); reason != "" {
		return "paused: " + reason
	}
	var pending []int
	for i, id := range g.TxIDs {
		if txConfirmed(ix, id) {
			continue
		}
		if err := s.verify(g, i, paths, h+1); err != nil {
			return "blocked: " + err.Error()
		}
		if !pool.ContainsTxID(id) {
			if err := consensus.CheckMempoolTxAdmission(g.Sweeps[i], newMempoolAdmission(pool, ix, blocks, j, paths, s.net)); err != nil {
				return "blocked: " + err.Error()
			}
		}
		pending = append(pending, i)
	}
	if len(pending) == 0 {
		return "confirmed"
	}
	for _, i := range pending {
		if current, e := j.BestBlockHashHex(); e != nil || current != tip || paths.Utxo.TipHeight() != h {
			return "tip changed"
		}
		raw, _ := json.Marshal(g.Raw[i])
		_, code, msg := execSendRawTransaction(pool, ix, blocks, j, paths, []json.RawMessage{raw}, relay, false, s.net)
		if code != 0 {
			return "blocked: " + msg
		}
	}
	return "submitted"
}

func execPSTBSchedule(paths *DataPaths, j HeaderJournal, method string, params []json.RawMessage) (any, int, string) {
	if paths == nil || paths.sweeps == nil {
		return nil, -4, "PSTB wallet scheduler unavailable"
	}
	s := paths.sweeps
	s.mu.Lock()
	defer s.mu.Unlock()
	describe := func(id string, g *pstbrecords.Group) map[string]any {
		state := s.states[id]
		if s.writeFailed {
			state = "paused: schedule write failed"
		} else if state == "" {
			state = "queued"
		}
		var firstHeight any
		if first, known := s.maturity(g, paths); known {
			firstHeight = first
		}
		return map[string]any{"id": id, "txids": g.TxIDs, "first_height": firstHeight, "status": state}
	}
	if method == "listpstbschedules" {
		if len(params) != 0 {
			return nil, -8, "expected no arguments"
		}
		out := make([]any, 0, len(s.file.Groups))
		for id, g := range s.file.Groups {
			out = append(out, describe(id, g))
		}
		return out, 0, ""
	}
	allow := false
	if method == "schedulepstbsweeps" && len(params) == 2 {
		raw, a, err := takeAllowIncomplete(params[1])
		var rest map[string]any
		if err != nil || json.Unmarshal(raw, &rest) != nil || len(rest) != 0 {
			return nil, -8, `expected an options object with only "allow_incomplete"`
		}
		allow, params = a, params[:1]
	}
	if len(params) != 1 {
		return nil, -8, "expected one argument"
	}
	if s.writeFailed && method != "cancelpstbschedule" {
		return nil, -4, "scheduling paused after a write failure, restart with -walletbroadcast=0 and verify schedules"
	}
	next := maps.Clone(s.file.Groups)
	var id string
	var result any
	if method == "cancelpstbschedule" {
		if json.Unmarshal(params[0], &id) != nil || next[id] == nil {
			return nil, -8, "unknown schedule"
		}
		delete(next, id)
		result = true
	} else {
		var raws []string
		if json.Unmarshal(params[0], &raws) != nil {
			return nil, -8, "expected array of signed sweep hex"
		}
		g, err := pstbrecords.DecodeGroup(raws)
		if err != nil {
			return nil, -8, err.Error()
		}
		if err := next.Add(g); err != nil {
			return nil, -8, err.Error()
		}
		first, known := s.maturity(g, paths)
		if !known {
			return nil, -8, "missing or invalid PSTB commitment"
		}
		height := max(paths.Utxo.TipHeight()+1, first)
		for i := range g.Sweeps {
			if err := s.verify(g, i, paths, height); err != nil {
				return nil, -8, fmt.Sprintf("sweep %d: %v", i, err)
			}
		}
		id = g.TxIDs[0]
		check, ls := s.lkmsCheck(g, paths, j)
		if check != nil && check.blocked && !allow {
			return nil, -8, check.errorText("schedulepstbsweeps")
		}
		if ls != nil && allow {
			if err := ls.SetScheduleOverride(id, true); err != nil {
				return nil, -4, "schedulepstbsweeps: " + err.Error()
			}
		}
		res := describe(id, g)
		if check != nil {
			check.override = allow
			res["lkms"] = check.result()
		}
		result = res
	}
	if err := s.file.Save(next); err != nil {
		// A failed cancellation must not allow an old group to be sent
		// while the operator checks which version reached the disk.
		s.writeFailed = true
		return nil, -4, "automatic sweeps paused, restart with -walletbroadcast=0 and verify schedules: " + err.Error()
	}
	delete(s.states, id)
	s.lastTip = ""
	if method == "cancelpstbschedule" {
		if ls, err := pstbrecords.OpenLKMS(paths.ChainDataDir); err == nil {
			_ = ls.SetScheduleOverride(id, false)
		}
	}
	return result, 0, ""
}

// lkmsCheck runs the default wallet check for a schedule group.
func (s *sweepScheduler) lkmsCheck(g *pstbrecords.Group, paths *DataPaths, j HeaderJournal) (*lkmsCheck, *pstbrecords.LKMSStore) {
	e, err := newLKMSEnv(s.net, paths, j, s.pool, s.ix)
	if err != nil {
		return nil, nil
	}
	c := e.checkScheduledGroup(g)
	return &c, e.ls
}

// lkmsPause returns why a scheduled group must wait, or "".
func (s *sweepScheduler) lkmsPause(g *pstbrecords.Group, paths *DataPaths, j HeaderJournal) string {
	c, ls := s.lkmsCheck(g, paths, j)
	if c == nil || !c.blocked || ls.ScheduleOverride(g.TxIDs[0]) {
		return ""
	}
	return strings.Join(c.reasons, "; ")
}
