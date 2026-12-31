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
// way Core BlockAssembler::addPackageTxs does. Packages (a transaction plus its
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
	Height int64
	Net    chain.Network
	// Journal is retained for callers building a template.
	Journal HeaderChain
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
	if tx.LockTime < wire.LocktimeThreshold && !IsFinalTx(tx, t.Height, 0) {
		return false
	}
	if err := CheckTransactionFlags(tx, true, flags); err != nil {
		return false
	}
	if tx.HasWitness() && flags&ScriptVerifyP2MR == 0 {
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
	if maxBlockWeight <= 0 {
		maxBlockWeight = MaxBlockWeight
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
	curSigOps := coinbaseTemplateSigops
	var curCost int64
	intra := &blockUndoView{}
	chainView := MultiPrevOutView{intra, fullView}
	var selected []string
	var selectedRaw [][]byte

	SelectMinerPackages(graph, BlockMinTxFeePerKB(), func(pkg []string) bool {
		pkgWeight := 0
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
		if curWeight+pkgWeight > maxBlockWeight || curSigOps+pkgSigOps > MaxBlockSigopsCost {
			return false
		}
		if curCost+pkgCost > p2mr.MaxBlockCost {
			return false
		}
		for i, id := range pkg {
			vtxIndex[id] = len(selected) + 1
			selected = append(selected, id)
			selectedRaw = append(selectedRaw, raws[i])
			out.TotalFees += baseFees[id]
			intra.addTx(txs[id], 0)
		}
		curWeight += pkgWeight
		curSigOps += pkgSigOps
		curCost += pkgCost
		out.TotalWeight = curWeight
		out.TotalSigOps = curSigOps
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
