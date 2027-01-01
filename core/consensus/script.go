// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"dogego/wire"
)

// ErrMempoolCoinbase is returned when a transaction uses a null prevout (coinbase-style input).
var ErrMempoolCoinbase = errors.New("consensus: coinbase transactions are not accepted into the mempool")

// AcceptMempoolTx applies mempool admission with optional view-only policy (no spend conflict checks).
func AcceptMempoolTx(tx *wire.Tx, view PrevOutView) error {
	return AcceptMempoolTxAdmission(tx, MempoolAdmission{View: view})
}

// AcceptMempoolTxAdmission runs CheckTransaction, spend-conflict checks, and script verification.
func AcceptMempoolTxAdmission(tx *wire.Tx, adm MempoolAdmission) error {
	return acceptMempoolTx(tx, adm, true)
}

// CheckMempoolTxAdmission is AcceptMempoolTxAdmission as a dry run: transactions that tx
// would replace stay in the pool (Core testmempoolaccept).
func CheckMempoolTxAdmission(tx *wire.Tx, adm MempoolAdmission) error {
	return checkMempoolTx(tx, adm, true)
}

// acceptMempoolTx evicts replaced transactions only after every check has passed. The
// replacement rules are applied again at that point, because the pool may have changed
// while scripts were verified.
func acceptMempoolTx(tx *wire.Tx, adm MempoolAdmission, verifyScript bool) error {
	if err := checkMempoolTx(tx, adm, verifyScript); err != nil {
		return err
	}
	if adm.RBFPool == nil {
		return nil
	}
	return TryResolveMempoolRBFConflicts(tx, adm.RBFPool, adm.View, adm.FullRBF)
}

// checkMempoolTx runs all admission checks without changing the pool. The
// checks follow the order of Core AcceptToMemoryPoolWorker, so the same tx
// gets the same reject reason, code and DoS score. Every error it returns is
// a *MempoolReject, except missing inputs (ErrMissingPrevout, an orphan).
func checkMempoolTx(tx *wire.Tx, adm MempoolAdmission, verifyScript bool) error {
	err := checkMempoolTxCore(tx, adm, verifyScript)
	if err == nil || errors.Is(err, ErrMissingPrevout) {
		return err
	}
	var r *MempoolReject
	if errors.As(err, &r) {
		return err
	}
	reason := MempoolRejectReason(err)
	code, dos := rejectCodeAndDoS(reason)
	return &MempoolReject{Reason: reason, Code: code, DoS: dos, Err: err}
}

func checkMempoolTxCore(tx *wire.Tx, adm MempoolAdmission, verifyScript bool) error {
	if tx == nil {
		return fmt.Errorf("consensus: nil transaction")
	}
	next := adm.nextBlockHeight()
	// In the PSTB package path the phase is MANDATORY, so witness and P2MR
	// are active (Core ParentCheapChecks has no activation check).
	witnessEnabled := IsWitnessEnabledAt(next, adm.Net) || adm.pstbPhase
	// Core CheckTransaction. A witness before activation is reported below
	// as no-witness-yet, as Core does, so check the stripped form here.
	checkTx := tx
	if tx.HasWitness() && !witnessEnabled {
		checkTx = stripWitness(tx)
	}
	txFlags := consensusWitnessFlags(next, adm.Net)
	if adm.pstbPhase && txFlags == 0 {
		txFlags = ScriptVerifyWitness | ScriptVerifyP2MR
	}
	if err := CheckTransactionFlags(checkTx, true, txFlags); err != nil {
		return err
	}
	if IsCoinbaseTx(tx) {
		return reject(RejectCodeInvalid, 100, "coinbase", "", ErrMempoolCoinbase)
	}
	// Relay policy only. Historical blocks may contain unprotected v2 outputs.
	if hp := P2MRActivationHeight(adm.Net); !adm.pstbPhase && hp != NoActivationHeight && next < hp && HasP2MROutput(tx) {
		return reject(RejectCodeNonstandard, 0, "premature-p2mr-output", "", ErrNonStandardTx)
	}
	if tx.HasWitness() && !witnessEnabled {
		return reject(RejectCodeNonstandard, 0, "no-witness-yet", "", ErrWitnessNotSupported)
	}
	if !adm.AcceptNonStandard {
		if err := IsStandardTx(tx, adm.standardPolicy(), DustRelayFeePerKB); err != nil {
			return reject(RejectCodeNonstandard, 0, nonStandardRejectReason(err.Error()), "", err)
		}
	}
	if err := adm.CheckFinal(tx); err != nil {
		return reject(RejectCodeNonstandard, 0, "non-final", "", err)
	}
	if adm.afterFinal != nil {
		if err := adm.afterFinal(tx); err != nil {
			return err
		}
	}
	txid := txidDisplayFromLE(tx.TxHash())
	if pool, ok := adm.Pool.(mempoolContainsPool); ok && pool.ContainsTxID(txid) {
		return reject(RejectCodeAlreadyKnown, 0, "txn-already-in-mempool", "", ErrTxInMempool)
	}
	if err := adm.checkReplaceable(tx); err != nil {
		return err
	}
	// Core AlreadyHave: a tx mined into a block must not re-enter the pool.
	if adm.Index != nil {
		if _, _, err := adm.Index.Lookup(txid); err == nil {
			return reject(RejectCodeAlreadyKnown, 0, "txn-already-known", "", ErrTxAlreadyInBlock)
		}
	}
	// Do all inputs exist and are they unspent?
	if err := adm.checkInputsAvailable(tx); err != nil {
		return err
	}
	if err := adm.CheckSequenceLocks(tx); err != nil {
		if errors.Is(err, ErrSequenceLock) {
			return reject(RejectCodeNonstandard, 0, "non-BIP68-final", "", err)
		}
		return err
	}
	// DIP rules that need no signature check (Core dip::Check before the fee checks).
	if witnessEnabled {
		if err := adm.checkDIPPrecheck(tx); err != nil {
			return reject(RejectCodeInvalid, 0, "bad-dip-spend", "", err)
		}
	}
	if !adm.AcceptNonStandard && adm.View != nil {
		if err := AreInputsStandard(tx, adm.View); err != nil {
			return reject(RejectCodeNonstandard, 0, "bad-txns-nonstandard-inputs", "", err)
		}
		if tx.HasWitness() {
			if err := IsWitnessStandard(tx, adm.View, adm.standardPolicy()); err != nil {
				return reject(RejectCodeNonstandard, 0, "bad-witness-nonstandard", "", err)
			}
		}
	}
	sigOpCost := GetTransactionSigOpCost(tx, adm.View)
	if sigOpCost > MaxStandardTxSigopsCost {
		return reject(RejectCodeNonstandard, 0, "bad-txns-too-many-sigops", fmt.Sprintf("%d", sigOpCost), ErrTxSigops)
	}
	size := TxVirtualSize(tx, sigOpCost)
	fee, err := txFeeSigned(tx, adm.View)
	if err != nil {
		return err
	}
	delta := adm.feeDelta(txid)
	modFee := fee + delta
	if !adm.SkipMinRelayFee {
		priority := TxPriority(tx, adm.View, next-1, size)
		if err := adm.corePriorityAndFeeChecks(tx, size, modFee, delta, priority); err != nil {
			return err
		}
	}
	if maxFee := adm.absurdFeeLimit(); maxFee > 0 && fee > maxFee {
		return reject(RejectCodeHighFee, 0, "absurdly-high-fee", fmt.Sprintf("%d > %d", fee, maxFee), ErrAbsurdlyHighFee)
	}
	// Count limits only concern chains of unconfirmed txs. Most payments have none.
	if pkg, ok := adm.Pool.(MempoolPackagePool); ok && mayHavePooledParent(adm.Pool, tx) {
		var sizes map[string]int
		if ap, ok := adm.Pool.(MempoolAncestorPackagePool); ok {
			sizes, _ = ap.BuildMempoolSizes()
		}
		if sizes != nil {
			sizes[txid] = int(size)
		}
		if err := CheckMempoolPackageLimits(tx, pkg, sizes, adm.MaxMempoolAncestors, adm.MaxMempoolDescendants, adm.MaxMempoolDescendantSizeKB); err != nil {
			return reject(RejectCodeNonstandard, 0, "too-long-mempool-chain", err.Error(), err)
		}
	}
	if pkg, ok := adm.Pool.(MempoolAncestorPackagePool); ok {
		if err := checkMempoolPackageSizeLimitsVSize(tx, pkg, size, adm.MaxMempoolAncestorSizeKB, adm.MaxMempoolDescendantSizeKB); err != nil {
			return reject(RejectCodeNonstandard, 0, "too-long-mempool-chain", err.Error(), err)
		}
	}
	// BIP125 replacement rules (spends-conflicting-tx, fees, rule 5, rule 2).
	if err := adm.checkReplacementRules(tx); err != nil {
		return err
	}
	// Core CheckInputs starts with Consensus::CheckTxInputs.
	if err := adm.CheckCoinbaseMaturity(tx); err != nil {
		return reject(RejectCodeInvalid, 0, "bad-txns-premature-spend-of-coinbase", "", err)
	}
	if fee < 0 {
		return reject(RejectCodeInvalid, 100, "bad-txns-in-belowout", "", fmt.Errorf("bad-txns-in-belowout"))
	}
	if !verifyScript {
		return nil
	}
	return verifyMempoolScripts(tx, adm)
}

// stripWitness returns tx without witness data.
func stripWitness(tx *wire.Tx) *wire.Tx {
	c := *tx
	c.Vin = make([]wire.TxIn, len(tx.Vin))
	for i, in := range tx.Vin {
		in.Witness = nil
		c.Vin[i] = in
	}
	return &c
}

// txFeeSigned is inputs minus outputs, negative when the outputs are larger
// (Core nFees; CheckTxInputs rejects a negative fee later).
func txFeeSigned(tx *wire.Tx, view PrevOutView) (int64, error) {
	if view == nil {
		return 0, fmt.Errorf("%w (no view)", ErrMissingPrevout)
	}
	var in, out int64
	for i := range tx.Vin {
		prev, ok := view.Lookup(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx)
		if !ok {
			return 0, fmt.Errorf("%w (input %d)", ErrMissingPrevout, i)
		}
		in += prev.Value
	}
	for _, o := range tx.Vout {
		out += o.Value
	}
	return in - out, nil
}

// feeDelta is the prioritisetransaction fee delta of txid (Core ApplyDeltas).
func (a MempoolAdmission) feeDelta(txid string) int64 {
	if p, ok := a.Pool.(interface{ FeeDeltaKoinu(string) int64 }); ok {
		return p.FeeDeltaKoinu(txid)
	}
	return 0
}

// checkInputsAvailable reports an input spent on chain as
// bad-txns-inputs-spent and a missing input as ErrMissingPrevout (orphan).
func (a MempoolAdmission) checkInputsAvailable(tx *wire.Tx) error {
	for i := range tx.Vin {
		in := &tx.Vin[i]
		if a.Chain != nil {
			spent, err := a.Chain.OutpointSpent(in.PrevHash, in.PrevIdx)
			if err != nil {
				return fmt.Errorf("input %d: %w", i, err)
			}
			if spent {
				return reject(RejectCodeDuplicate, 0, "bad-txns-inputs-spent", "", fmt.Errorf("%w (input %d)", ErrSpendOnChain, i))
			}
		}
		if a.View == nil {
			continue
		}
		if _, ok := a.View.Lookup(in.PrevHash, in.PrevIdx); !ok {
			return fmt.Errorf("%w (input %d)", ErrMissingPrevout, i)
		}
	}
	return nil
}

// checkDIPPrecheck runs the DIP-PSTB input rules and the DIP-P2MR witness
// and budget precheck, the part of Core dip::Check that needs no signature.
func (a MempoolAdmission) checkDIPPrecheck(tx *wire.Tx) error {
	if err := a.CheckPSTBInputs(tx); err != nil {
		return err
	}
	if a.View == nil {
		return nil
	}
	spent, err := resolveSpent(tx, a.View)
	if err != nil {
		return nil
	}
	flags := consensusWitnessFlags(a.nextBlockHeight(), a.Net)
	if a.pstbPhase && flags == 0 {
		flags = ScriptVerifyWitness | ScriptVerifyP2MR
	}
	_, _, err = witnessPrecheck(tx, spent, flags)
	return err
}

// mempoolScriptInputs counts inputs whose scripts mempool admission verified
// (read by the package benchmarks to count signature checks).
var mempoolScriptInputs atomic.Uint64

// verifyMempoolScripts is the script and signature step of mempool admission
// for the next block (the last and most expensive check).
func verifyMempoolScripts(tx *wire.Tx, adm MempoolAdmission) error {
	mempoolScriptInputs.Add(uint64(len(tx.Vin)))
	spendHeight := int64(0)
	if adm.Journal != nil {
		if tip, err := adm.Journal.TipHeight(); err == nil {
			spendHeight = tip + 1
		}
	}
	flags := ScriptFlagsForMempool(spendHeight, adm.Net, adm.Journal)
	err := VerifyScriptFlagsEnv(tx, adm.View, flags, adm.Net, &PSTBEnv{Height: spendHeight})
	if err == nil || errors.Is(err, ErrMissingPrevout) {
		return err
	}
	// Core dip::Check with signatures runs before CheckInputs and reports
	// every DIP-P2MR / DIP-PSTB failure as bad-dip-spend.
	// A failing legacy input (in a tx that also spends a witness program)
	// is a CheckInputs failure, so only a failing witness-program input, or
	// a failure with no input index, is bad-dip-spend.
	if IsWitnessEnabledAt(spendHeight, adm.Net) && txSpendsWitnessProgram(tx, adm.View) {
		if i, ok := failingInput(err); !ok || i >= len(tx.Vin) || inputSpendsWitnessProgram(tx, i, adm.View) {
			return reject(RejectCodeInvalid, 0, "bad-dip-spend", "", err)
		}
	}
	// Core CheckInputs: a failure is "non-mandatory" (DoS 0) when the tx
	// passes with only the mandatory flags, else "mandatory" (DoS 100).
	detail := coreScriptErrorString(err)
	if mandatory := flags &^ standardNotMandatoryFlags; mandatory != flags {
		if VerifyScriptFlagsEnv(tx, adm.View, mandatory, adm.Net, &PSTBEnv{Height: spendHeight}) == nil {
			return reject(RejectCodeNonstandard, 0, "non-mandatory-script-verify-flag ("+detail+")", "", err)
		}
	}
	return reject(RejectCodeInvalid, 100, "mandatory-script-verify-flag-failed ("+detail+")", "", err)
}

// txSpendsWitnessProgram reports whether tx has witness data or spends a
// witness program (native or P2SH-wrapped), the inputs DIP rules cover.
// failingInput reads the input index of a VerifyScriptFlagsEnv error
// ("input N: ...").
func failingInput(err error) (int, bool) {
	msg := err.Error()
	i := strings.Index(msg, "input ")
	if i < 0 {
		return 0, false
	}
	var n int
	if _, e := fmt.Sscanf(msg[i:], "input %d:", &n); e != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// inputSpendsWitnessProgram reports whether input i spends a witness
// program (directly, nested in P2SH, or with a witness).
func inputSpendsWitnessProgram(tx *wire.Tx, i int, view PrevOutView) bool {
	if len(tx.Vin[i].Witness) > 0 {
		return true
	}
	if view == nil {
		return false
	}
	prev, ok := view.Lookup(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx)
	if !ok {
		return false
	}
	if _, _, ok := witnessProgram(prev.PkScript); ok {
		return true
	}
	if isP2SHScript(prev.PkScript) {
		if redeem, err := LastScriptPush(tx.Vin[i].Script); err == nil {
			if _, _, ok := witnessProgram(redeem); ok {
				return true
			}
		}
	}
	return false
}

func txSpendsWitnessProgram(tx *wire.Tx, view PrevOutView) bool {
	if tx.HasWitness() {
		return true
	}
	if view == nil {
		return false
	}
	for i := range tx.Vin {
		prev, ok := view.Lookup(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx)
		if !ok {
			continue
		}
		if _, _, ok := witnessProgram(prev.PkScript); ok {
			return true
		}
		if isP2SHScript(prev.PkScript) {
			if redeem, err := LastScriptPush(tx.Vin[i].Script); err == nil {
				if _, _, ok := witnessProgram(redeem); ok {
					return true
				}
			}
		}
	}
	return false
}

// CheckFinal rejects transactions not final for the next block (Core CheckFinalTx / non-final).
func (a MempoolAdmission) CheckFinal(tx *wire.Tx) error {
	if a.Journal == nil {
		return nil
	}
	// Core CheckFinalTx(tx, STANDARD_LOCKTIME_VERIFY_FLAGS): the mempool
	// always uses the median time past of the tip for time locks, whether or
	// not the CSV deployment is active.
	ctx, err := LockTimeContextForNextBlock(a.Journal, true)
	if err != nil {
		return err
	}
	return CheckTxFinal(tx, ctx)
}

// CheckSequenceLocks rejects txs that fail BIP68 relative lock-times for the next block.
func (a MempoolAdmission) CheckSequenceLocks(tx *wire.Tx) error {
	if a.Journal == nil {
		return nil
	}
	if height := a.nextBlockHeight(); P2MRActive(height, a.Net) && EnforceBIP68Sequence(tx) {
		spent, err := resolveSpent(tx, a.View)
		if err != nil {
			return err
		}
		return checkDIPLocks(tx, spent, height, a.Net, a.Journal)
	}
	if !PrevHeightsResolvableForSequenceLocks(tx, a.Index, a.View) {
		return nil
	}
	tip, err := a.Journal.TipHeight()
	if err != nil {
		return err
	}
	next := int(tip + 1)
	prevH, err := PrevHeightsForTx(tx, a.Index, a.Journal, tip+1, nil, next, a.View)
	if err != nil {
		return err
	}
	// Core CheckSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS): the
	// mempool always enforces BIP68 as policy, whether or not the CSV
	// deployment is active for blocks.
	if !SequenceLocks(tx, SequenceEvalBlock{Height: tip + 1}, prevH, a.Journal, true) {
		return fmt.Errorf("%w", ErrSequenceLock)
	}
	return nil
}

// CheckCoinbaseMaturity rejects immature coinbase spends at the next block height.
func (a MempoolAdmission) CheckCoinbaseMaturity(tx *wire.Tx) error {
	if a.Journal == nil || a.Index == nil {
		return nil
	}
	tip, err := a.Journal.TipHeight()
	if err != nil {
		return err
	}
	return CheckTxCoinbaseMaturity(tx, tip+1, a.Net, a.Index, a.Journal)
}

// CheckSigOpCost applies standard MAX_STANDARD_TX_SIGOPS_COST relay policy.
func (a MempoolAdmission) CheckSigOpCost(tx *wire.Tx) error {
	if a.View == nil {
		return nil
	}
	return CheckTxSigOpCost(tx, a.View)
}
