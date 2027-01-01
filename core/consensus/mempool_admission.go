// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"errors"
	"fmt"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/wire"
)

// ErrSpendInMempool is returned when an input spends an outpoint already used by a pooled tx.
var ErrSpendInMempool = errors.New("consensus: outpoint already spent in mempool")

// ErrSpendOnChain is returned when an input spends an outpoint already spent in a stored block.
var ErrSpendOnChain = errors.New("consensus: outpoint already spent on chain")

// ErrTxAlreadyInBlock is returned when the txid is already in the confirmed chain.
// Core treats that as "already have" and does not keep it in the mempool.
var ErrTxAlreadyInBlock = errors.New("consensus: transaction already in block")

// ErrTxInMempool is returned when the same txid is already pooled (Core txn-already-in-mempool).
// Most connected peers offer each tx, so this is routine and not a peer fault.
var ErrTxInMempool = errors.New("consensus: transaction already in mempool")

// mempoolContainsPool is the optional txid lookup used for ErrTxInMempool.
type mempoolContainsPool interface {
	ContainsTxID(rpcTxid string) bool
}

// mayHavePooledParent is false only when the pool can tell that tx spends no pooled output.
func mayHavePooledParent(pool interface{}, tx *wire.Tx) bool {
	p, ok := pool.(interface{ HasPooledParent(*wire.Tx) bool })
	return !ok || p.HasPooledParent(tx)
}

// MempoolConflictPool reports in-mempool double spends (BIP133-style pool conflict).
type MempoolConflictPool interface {
	SpendsOutpoint(rpcTxid string, vout uint32) bool
}

// chainSpendChecker detects whether a prevout is already spent on the confirmed chain.
type chainSpendChecker interface {
	OutpointSpent(prevHash [32]byte, vout uint32) (bool, error)
}

// MempoolAdmission groups prevout resolution and spend-conflict checks for AcceptMempoolTx.
type MempoolAdmission struct {
	View    PrevOutView
	Chain   chainSpendChecker
	Journal HeaderChain
	Index   TxIndexer
	Pool    MempoolConflictPool
	RBFPool MempoolRBFPool // optional; enables BIP125 replacement before conflict rejection
	// FullRBF allows replacing conflicts that do not signal BIP125
	// (-mempoolfullrbf). Not in Dogecoin Core 1.14; the default false keeps
	// Core's opt-in rule.
	FullRBF          bool
	MinRelayFeePerKB uint64         // koinu per kB; 0 uses EffectiveMinRelayFeePerKB(0)
	SkipMinRelayFee  bool           // when true, skip per-tx min relay (caller validated package feerate)
	Net              chain.Network  // chain for maturity and script flags
	Standard         StandardPolicy // relay standardness; zero value uses DefaultStandardPolicy()
	// AcceptNonStandard skips IsStandardTx and AreInputsStandard (Core
	// fRequireStandard = false, the testnet default). The zero value enforces
	// standardness, so an admission built without a network stays strict.
	AcceptNonStandard bool
	// MaxAbsurdFeeKoinu is Core maxTxFee for SourceLocal: 0 uses
	// DefaultMaxAbsurdTxFeeKoinu, negative disables the check (allowhighfees).
	// Core checks it only for sendrawtransaction and the wallet.
	MaxAbsurdFeeKoinu int64
	// Source selects Core's per-caller flags (fLimitFree, nAbsurdFee,
	// fOverrideMempoolLimit). The zero value is a peer relay.
	Source AdmissionSource
	// LimitFree forces Core fLimitFree=true for any source (the child of a
	// PSTB package is added like a relayed transaction).
	LimitFree bool
	// afterFinal runs right after the finality check (the PSTB package
	// parent checks of Core ParentCheapChecks).
	afterFinal func(*wire.Tx) error
	// pstbPhase marks the PSTB package path: the phase is MANDATORY, so the
	// witness and P2MR activation gates are open.
	pstbPhase bool
	// Package limits (0 = Core defaults).
	MaxMempoolAncestors        int
	MaxMempoolDescendants      int
	MaxMempoolAncestorSizeKB   int
	MaxMempoolDescendantSizeKB int
}

// NewMempoolAdmission builds full-node admission policy: mempool + chain prevouts and conflict checks.
func NewMempoolAdmission(pool MempoolPool, conflict MempoolConflictPool, index TxIndexer, raw RawBlockGetter, journal HeaderChain, net chain.Network) MempoolAdmission {
	return NewMempoolAdmissionWithUtxo(pool, conflict, nil, index, raw, journal, net)
}

// NewMempoolAdmissionWithUtxo is like NewMempoolAdmission but uses the UTXO cache for prevouts and spend checks when set.
func NewMempoolAdmissionWithUtxo(pool MempoolPool, conflict MempoolConflictPool, utxo UtxoOutpointSource, index TxIndexer, raw RawBlockGetter, journal HeaderChain, net chain.Network) MempoolAdmission {
	adm := MempoolAdmission{
		View:    admissionPrevOutViewWithHeaders(pool, utxo, index, raw, journal),
		Chain:   NewUtxoChainSpendView(utxo, journal, raw, index),
		Journal: journal,
		Index:   index,
		Pool:    conflict,
		Net:     net,
		// Core chainparams: mainnet requires standard transactions, testnet
		// relays and mines non-standard ones.
		AcceptNonStandard: !net.RequireStandard(),
	}
	if rbf, ok := conflict.(MempoolRBFPool); ok {
		adm.RBFPool = rbf
	}
	return adm
}

// CheckSpendConflicts rejects inputs that double-spend in the mempool or on stored chain blocks.
// With RBFPool set, conflicts that tx is allowed to replace pass. The pool is not changed here.
func (a MempoolAdmission) CheckSpendConflicts(tx *wire.Tx) error {
	if tx == nil {
		return fmt.Errorf("consensus: nil transaction")
	}
	pooled := -1
	for i := range tx.Vin {
		in := &tx.Vin[i]
		if IsNullOutpoint(in) {
			continue
		}
		if pooled < 0 && a.Pool != nil && a.Pool.SpendsOutpoint(txidDisplayFromLE(in.PrevHash), in.PrevIdx) {
			pooled = i
		}
		if a.Chain != nil {
			spent, err := a.Chain.OutpointSpent(in.PrevHash, in.PrevIdx)
			if err != nil {
				return fmt.Errorf("input %d: %w", i, err)
			}
			if spent {
				return fmt.Errorf("%w (input %d)", ErrSpendOnChain, i)
			}
		}
	}
	if pooled < 0 {
		return nil
	}
	if a.RBFPool == nil {
		return fmt.Errorf("%w (input %d)", ErrSpendInMempool, pooled)
	}
	_, err := planMempoolRBF(tx, a.RBFPool, a.View, a.FullRBF)
	return err
}

func (a MempoolAdmission) standardPolicy() StandardPolicy {
	var pol StandardPolicy
	if a.Standard == (StandardPolicy{}) {
		pol = DefaultStandardPolicy()
	} else {
		pol = a.Standard
		if pol.HardDustLimitKoinu == 0 {
			pol.HardDustLimitKoinu = ConfiguredHardDustLimitKoinu()
		}
	}
	if P2MRActive(a.nextBlockHeight(), a.Net) || a.pstbPhase {
		pol.P2MR = true
	}
	pol.PSTBFlags = pstbFlagsAt(a.nextBlockHeight(), a.Net)
	return pol
}

// HasP2MROutput recognizes the exact native program, independent of activation.
func HasP2MROutput(tx *wire.Tx) bool {
	for _, out := range tx.Vout {
		if _, ok := p2mr.ParseScriptPubKey(out.PkScript); ok {
			return true
		}
	}
	return false
}

// CheckStandard applies Core IsStandardTx and AreInputsStandard mempool policy.
// Both checks are skipped when AcceptNonStandard is set (Core fRequireStandard
// = false). Consensus checks, fees, sigop limits and script verification are
// separate and always run.
func (a MempoolAdmission) CheckStandard(tx *wire.Tx) error {
	// Even a permissive regtest relay must not advertise unprotected payments.
	if hp := P2MRActivationHeight(a.Net); !a.pstbPhase && hp != NoActivationHeight && a.nextBlockHeight() < hp && HasP2MROutput(tx) {
		return reject(RejectCodeNonstandard, 0, "premature-p2mr-output", "", fmt.Errorf("%w: scriptpubkey before P2MR activation", ErrNonStandardTx))
	}
	if a.AcceptNonStandard {
		return nil
	}
	pol := a.standardPolicy()
	// Dust uses the static relay rate (Core ::dustRelayFee). a.MinRelayFeePerKB folds in
	// the rolling mempool minimum and peer feefilters; a busy mempool must not turn a
	// 0.1 DOGE payment output into dust.
	if err := IsStandardTx(tx, pol, DustRelayFeePerKB); err != nil {
		return reject(RejectCodeNonstandard, 0, nonStandardRejectReason(err.Error()), "", err)
	}
	if a.View == nil {
		return nil
	}
	// Core reject reasons: AreInputsStandard and IsWitnessStandard.
	if err := AreInputsStandard(tx, a.View); err != nil {
		return reject(RejectCodeNonstandard, 0, "bad-txns-nonstandard-inputs", "", err)
	}
	if err := IsWitnessStandard(tx, a.View, pol); err != nil {
		return reject(RejectCodeNonstandard, 0, "bad-witness-nonstandard", "", err)
	}
	return nil
}

// nextBlockHeight is the height of the block the mempool builds on (tip+1).
func (a MempoolAdmission) nextBlockHeight() int64 {
	if a.Journal != nil {
		if tip, err := a.Journal.TipHeight(); err == nil {
			return tip + 1
		}
	}
	return 0
}
