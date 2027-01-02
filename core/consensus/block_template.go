// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/wire"
	"encoding/hex"
	"slices"

	"dogego/mempool"
)

// Coinbase template reservations (Core BlockAssembler::resetBlock).
const (
	coinbaseTemplateWeight = 4000
	coinbaseTemplateSigops = int64(400)
	// prefixTemplateWeight reserves room for what block size and weight
	// count besides the transactions: the 80-byte header, the tx count and
	// a merge-mined AuxPoW (parent coinbase, branches, parent header). A
	// full template must still fit once the miner attaches its AuxPoW.
	prefixTemplateWeight = 4 * (80 + 9 + 2000)
)

// BlockTemplateTx is one non-coinbase transaction for BIP22 getblocktemplate.
type BlockTemplateTx struct {
	TxID    string
	Hash    string
	Data    string
	Fee     int64
	SigOps  int64
	Weight  int
	Depends []int
}

// BlockTemplateSelection is the result of mempool block assembly.
type BlockTemplateSelection struct {
	Txs         []BlockTemplateTx
	TotalFees   int64
	TotalWeight int
	TotalSigOps int64
}

// SelectBlockTemplateTxs chooses mempool transactions for a block template the
// way Core BlockAssembler does: addPriorityTxs, then addPackageTxs.
// maxBlockWeight > 0 acts as -blockmaxweight; 0 uses the configured limits. Packages (a transaction plus its
// ancestors that are not yet in the block) are taken by feerate, highest
// first, and a package paying less than BlockMinTxFeePerKB is left out. A
// low-fee parent is still mined when a child pays enough for both.
//
// Ordering uses modified fees (prioritisetransaction deltas included). Fee and
// TotalFees report the fees the transactions really pay, because the coinbase
// may claim no more than that.
func SelectBlockTemplateTxs(pool *mempool.Pool, view PrevOutView, maxBlockWeight int) (BlockTemplateSelection, error) {
	return selectBlockTemplateTxs(pool, view, maxBlockWeight, nil)
}

// TemplateTarget names the block a template is built for. The pool admits
// transactions under next-block rules for the node's tip; the template
// checks them again for this height, so a tx admitted under other rules
// (an activation edge, a reorg) cannot make the block invalid.
type TemplateTarget struct {
	// ExcludeWitness is a miner preference, independent of activation.
	ExcludeWitness bool
	Height         int64
	Net            chain.Network
	// Journal is retained for callers building a template.
	Journal HeaderChain
	// lockTimeCutoff is Core nLockTimeCutoff: the median time past of the
	// previous block (STANDARD_LOCKTIME_VERIFY_FLAGS has MTP). 0 = unknown.
	lockTimeCutoff int64
}

// SelectBlockTemplateTxsAt is SelectBlockTemplateTxs for a block at t.Height:
// transactions that the soft-fork rules at that height would reject, and
// their descendants, are left out.
func SelectBlockTemplateTxsAt(pool *mempool.Pool, view PrevOutView, maxBlockWeight int, t TemplateTarget) (BlockTemplateSelection, error) {
	return selectBlockTemplateTxs(pool, view, maxBlockWeight, &t)
}

// templateTxAllowed applies the soft-fork rules of the target height that
// the pool's admission height might not have applied.
func templateTxAllowed(tx *wire.Tx, spent []PrevOut, t *TemplateTarget) bool {
	if t == nil {
		return true
	}
	flags := consensusWitnessFlags(t.Height, t.Net)
	if flags&ScriptVerifyP2MR != 0 && checkDIPLocks(tx, spent, t.Height, t.Net, t.Journal) != nil {
		return false
	}
	// Core TestPackageTransactions / TestForBlock: IsFinalTx(tx, nHeight,
	// nLockTimeCutoff). Without the previous block's MTP only height locks
	// can be checked here.
	if t.lockTimeCutoff > 0 {
		if !IsFinalTx(tx, t.Height, t.lockTimeCutoff) {
			return false
		}
	} else if tx.LockTime < wire.LocktimeThreshold && !IsFinalTx(tx, t.Height, 0) {
		return false
	}
	if err := CheckTransactionFlags(tx, true, flags); err != nil {
		return false
	}
	if tx.HasWitness() && (t.ExcludeWitness || flags&ScriptVerifyP2MR == 0) {
		return false
	}
	// A pre-activation pool may contain witness programs spent as legacy
	// scripts. Recheck native and wrapped programs under the target rules.
	if flags&ScriptVerifyP2MR != 0 && !tx.HasWitness() {
		var ctx *witnessTxContext
		for i, prev := range spent {
			_, _, program := witnessProgram(prev.PkScript)
			if isP2SHScript(prev.PkScript) {
				if redeem, err := LastScriptPush(tx.Vin[i].Script); err == nil {
					_, _, program = witnessProgram(redeem)
				}
			}
			if !program {
				continue
			}
			if ctx == nil {
				var err error
				ctx, err = newWitnessTxContext(tx, spent, t.Net)
				if err != nil {
					return false
				}
			}
			if verifyWitnessAwareInput(tx, i, prev.PkScript, flags, ctx) != nil {
				return false
			}
		}
	}
	if flags&pstbFlags != 0 {
		// The pool may have admitted a sweep for another next block (an
		// activation edge, a reorg not yet rechecked): check the input
		// rules and the sweep itself (record, anchor, delay) again here.
		pstbSpend, err := checkPSTBInputs(tx, spent, flags)
		if err != nil {
			return false
		}
		if pstbSpend {
			w, err := checkedWitnessContext(tx, spent, t.Net, pstbSpend)
			if err != nil {
				return false
			}
			w.pstbEnv = &PSTBEnv{Height: t.Height}
			if err := verifyPSTBSpend(tx, w); err != nil {
				return false
			}
		}
	}
	return true
}

func templateVerificationCost(tx *wire.Tx, spent []PrevOut, target *TemplateTarget) (int64, error) {
	if target != nil {
		return TxVerificationCost(tx, spent, consensusWitnessFlags(target.Height, target.Net))
	}
	// Without a target, price a native commitment spend under PSTB.
	// Ordinary transactions still use the P2MR-only interpretation.
	flags := ScriptVerifyP2MR
	for i, p := range spent {
		if _, ok := p2mr.ParseScriptPubKey(p.PkScript); ok && i < len(tx.Vin) && pstb.IsLeaf(tx.Vin[i].Witness) {
			flags |= ScriptVerifyPSTB
			break
		}
	}
	return TxVerificationCost(tx, spent, flags)
}

func selectBlockTemplateTxs(pool *mempool.Pool, view PrevOutView, maxBlockWeight int, target *TemplateTarget) (BlockTemplateSelection, error) {
	var out BlockTemplateSelection
	if pool == nil {
		return out, nil
	}
	// Core BlockAssembler limits (-blockmaxweight, -blockmaxsize,
	// -blockprioritysize). A weight limit from the caller counts as
	// -blockmaxweight; 0 uses the configured options or Core's defaults.
	lim := blockAssemblerLimitsWith(maxBlockWeight)
	maxBlockWeight = lim.MaxWeight
	if target != nil {
		t := *target
		if t.Journal != nil && t.Height > 0 {
			if mtp, err := MedianTimePastAt(t.Journal, t.Height-1); err == nil {
				t.lockTimeCutoff = mtp
			}
		}
		target = &t
	}
	if maxBlockWeight <= coinbaseTemplateWeight+prefixTemplateWeight {
		return out, nil
	}
	fullView := MultiPrevOutView{&MempoolPrevOutView{Pool: pool}, view}
	txs, parents, _, err := pool.SpendEdges()
	if err != nil {
		return out, err
	}
	if len(txs) == 0 {
		return out, nil
	}
	baseFees := make(map[string]int64, len(txs))
	for id, tx := range txs {
		if fee, err := TxFee(tx, fullView); err == nil && fee >= 0 {
			baseFees[id] = fee
		}
	}
	if len(baseFees) == 0 {
		return out, nil
	}
	// A tx whose inputs do not resolve cannot be checked for a block, so it and
	// everything that spends it stay out of the template.
	usable := make(map[string]bool, len(txs))
	visited := make(map[string]bool, len(txs))
	var resolve func(id string) bool
	resolve = func(id string) bool {
		if visited[id] {
			return usable[id]
		}
		visited[id] = true
		ok := false
		if _, known := baseFees[id]; known {
			ok = true
			for _, pid := range parents[id] {
				if !resolve(pid) {
					ok = false
				}
			}
		}
		usable[id] = ok
		return ok
	}
	sizes, err := pool.BuildMempoolSizes()
	if err != nil {
		return out, err
	}
	graph := MinerPackageGraph{
		Parents: make(map[string][]string, len(txs)),
		Fees:    make(map[string]int64, len(txs)),
		Sizes:   make(map[string]int, len(txs)),
	}
	for id := range txs {
		if !resolve(id) || sizes[id] <= 0 {
			continue
		}
		graph.Parents[id] = parents[id]
		graph.Fees[id] = baseFees[id]
		graph.Sizes[id] = sizes[id]
	}
	pool.ApplyFeeDeltas(graph.Fees)

	vtxIndex := make(map[string]int) // coinbase is 0; first selected tx is 1
	curWeight := coinbaseTemplateWeight + prefixTemplateWeight
	// Core nBlockSize starts at 1000 for the coinbase; DogeGo also keeps
	// room for the header and the AuxPoW (see prefixTemplateWeight).
	curSize := 1000 + prefixTemplateWeight/WitnessScaleFactor
	curSigOps := coinbaseTemplateSigops
	var curCost int64
	intra := &blockUndoView{}
	chainView := MultiPrevOutView{intra, fullView}
	var selected []string
	var selectedRaw [][]byte

	// txChecks prices and checks one tx for the target block.
	txChecks := func(tx *wire.Tx) (int64, bool) {
		if target == nil && !tx.HasWitness() {
			return 0, true
		}
		spent, err := resolveSpent(tx, chainView)
		if err != nil {
			return 0, false
		}
		var cost int64
		// Price before performing signature checks.
		if tx.HasWitness() {
			c, err := templateVerificationCost(tx, spent, target)
			if err != nil {
				return 0, false
			}
			cost = c
		}
		return cost, templateTxAllowed(tx, spent, target)
	}
	addTx := func(id string, raw []byte, wt int, size int, sigops, cost int64) {
		vtxIndex[id] = len(selected) + 1
		selected = append(selected, id)
		selectedRaw = append(selectedRaw, raw)
		out.TotalFees += baseFees[id]
		intra.addTx(txs[id], 0)
		curWeight += wt
		curSize += size
		curSigOps += sigops
		curCost += cost
		out.TotalWeight = curWeight
		out.TotalSigOps = curSigOps
	}

	// Core addPriorityTxs: the first -blockprioritysize bytes go to the
	// highest coin-age priority txs, whatever they pay, until a tx is no
	// longer AllowFree. Size is always counted in this phase.
	if lim.PrioritySize > 0 {
		inBlock := make(map[string]bool)
		pri := make(map[string]float64, len(graph.Sizes))
		for id := range graph.Sizes {
			entry := pool.EntryHeight(id)
			at := int64(0)
			if target != nil {
				at = target.Height
			}
			if entry < 0 || at <= 0 {
				continue
			}
			pri[id] = TxPriorityAt(txs[id], view, entry, at, int64(graph.Sizes[id]))
		}
		queue := make([]string, 0, len(pri))
		for id := range pri {
			queue = append(queue, id)
		}
		better := func(a, b string) bool {
			if pri[a] != pri[b] {
				return pri[a] > pri[b]
			}
			ra := float64(graph.Fees[a]) / float64(graph.Sizes[a])
			rb := float64(graph.Fees[b]) / float64(graph.Sizes[b])
			if ra != rb {
				return ra > rb
			}
			return a < b
		}
		waiting := make(map[string]bool)
		lastFew := 0
		for len(queue) > 0 {
			best := 0
			for i := range queue {
				if better(queue[i], queue[best]) {
					best = i
				}
			}
			id := queue[best]
			queue = append(queue[:best], queue[best+1:]...)
			tx := txs[id]
			dependent := false
			for _, pid := range graph.Parents[id] {
				if graph.Sizes[pid] > 0 && !inBlock[pid] {
					dependent = true
				}
			}
			if dependent {
				waiting[id] = true
				continue
			}
			raw, err := pool.GetRawByTxID(id)
			if err != nil {
				continue
			}
			wt, err := TransactionWeight(tx)
			if err != nil {
				continue
			}
			finished := false
			if curWeight+wt >= maxBlockWeight {
				if curWeight > maxBlockWeight-400 || lastFew > 50 {
					finished = true
				} else if curWeight > maxBlockWeight-4000 {
					lastFew++
				}
				if finished {
					break
				}
				continue
			}
			if curSize+len(raw) >= lim.MaxSize {
				if curSize > lim.MaxSize-100 || lastFew > 50 {
					break
				}
				if curSize > lim.MaxSize-1000 {
					lastFew++
				}
				continue
			}
			sigops := GetTransactionSigOpCost(tx, chainView)
			if curSigOps+sigops >= MaxBlockSigopsCost {
				if curSigOps > MaxBlockSigopsCost-8 {
					break
				}
				continue
			}
			cost, ok := txChecks(tx)
			if !ok || curCost+cost > p2mr.MaxBlockCost {
				continue
			}
			addTx(id, raw, wt, len(raw), sigops, cost)
			inBlock[id] = true
			if curSize >= lim.PrioritySize || !AllowFree(pri[id]) {
				break
			}
			for cid, pids := range graph.Parents {
				if waiting[cid] && slices.Contains(pids, id) {
					delete(waiting, cid)
					queue = append(queue, cid)
				}
			}
		}
		// The package phase sees these txs as confirmed.
		for id := range inBlock {
			delete(graph.Sizes, id)
		}
	}

	SelectMinerPackages(graph, BlockMinTxFeePerKB(), func(pkg []string) bool {
		pkgWeight := 0
		pkgVSize := 0
		potentialSize := curSize
		var pkgSigOps, pkgCost int64
		raws := make([][]byte, len(pkg))
		for i, id := range pkg {
			raw, err := pool.GetRawByTxID(id)
			if err != nil {
				return false // left the pool while the template was assembled
			}
			wt, err := TransactionWeight(txs[id])
			if err != nil {
				return false
			}
			raws[i] = raw
			pkgWeight += wt
			pkgVSize += graph.Sizes[id]
			// Core TestPackageTransactions: serialized size with -blockmaxsize.
			if lim.SizeAccounting {
				if potentialSize+len(raw) >= lim.MaxSize {
					return false
				}
				potentialSize += len(raw)
			}
			pkgSigOps += GetTransactionSigOpCost(txs[id], chainView)
			tx := txs[id]
			if target != nil || tx.HasWitness() {
				spent, err := resolveSpent(tx, chainView)
				if err != nil {
					return false
				}
				// Price before performing signature checks.
				if tx.HasWitness() {
					c, err := templateVerificationCost(tx, spent, target)
					if err != nil {
						return false
					}
					pkgCost += c
				}
				if !templateTxAllowed(tx, spent, target) {
					return false
				}
			}
		}
		// Core TestPackage: weight counted as 4 * package vsize, and both
		// limits are strict (>= fails).
		if curWeight+WitnessScaleFactor*pkgVSize >= maxBlockWeight || curWeight+pkgWeight > maxBlockWeight ||
			curSigOps+pkgSigOps >= MaxBlockSigopsCost {
			return false
		}
		if curCost+pkgCost > p2mr.MaxBlockCost {
			return false
		}
		for i, id := range pkg {
			wt, _ := TransactionWeight(txs[id])
			size := 0
			if lim.SizeAccounting {
				size = len(raws[i])
			}
			addTx(id, raws[i], wt, size, GetTransactionSigOpCost(txs[id], chainView), 0)
		}
		curCost += pkgCost
		return true
	})

	out.Txs = make([]BlockTemplateTx, 0, len(selected))
	for i, id := range selected {
		tx := txs[id]
		var deps []int
		for i := range tx.Vin {
			in := &tx.Vin[i]
			if IsNullOutpoint(in) {
				continue
			}
			pid := txidDisplayFromLE(in.PrevHash)
			if idx, ok := vtxIndex[pid]; ok {
				deps = append(deps, idx)
			}
		}
		slices.Sort(deps)
		wt, _ := TransactionWeight(tx)
		wth := tx.WTxHash()
		out.Txs = append(out.Txs, BlockTemplateTx{
			TxID:    id,
			Hash:    txidDisplayFromLE(wth),
			Data:    hex.EncodeToString(selectedRaw[i]),
			Fee:     baseFees[id],
			SigOps:  GetTransactionSigOpCost(tx, chainView) / WitnessScaleFactor,
			Weight:  wt,
			Depends: deps,
		})
	}
	return out, nil
}

func cmpString(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
