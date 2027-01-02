// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

// Relay policy that follows Dogecoin Core 1.14 exactly: virtual size with
// sigops, coin-age priority, the free-transaction limiter and the reject
// reasons, codes and DoS scores of AcceptToMemoryPoolWorker.

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dogego/wire"
)

// Core defaults (policy.h, validation.h, txmempool.h).
const (
	// DefaultRelayPriority is Core DEFAULT_RELAYPRIORITY (-relaypriority).
	DefaultRelayPriority = true
	// DefaultLimitFreeRelay is Core DEFAULT_LIMITFREERELAY (-limitfreerelay, thousand bytes per minute).
	DefaultLimitFreeRelay = 0
	// DefaultBlockPrioritySize is Core DEFAULT_BLOCK_PRIORITY_SIZE (-blockprioritysize).
	DefaultBlockPrioritySize = 27_000
	// DefaultBlockMaxSize is Core DEFAULT_BLOCK_MAX_SIZE (-blockmaxsize).
	DefaultBlockMaxSize = 750_000
	// DefaultBlockMaxWeight is Core DEFAULT_BLOCK_MAX_WEIGHT (-blockmaxweight).
	DefaultBlockMaxWeight = 3_000_000
	// AllowFreeThreshold is Core AllowFreeThreshold(): COIN * 144 / 250.
	AllowFreeThreshold = float64(KoinuPerCoin) * 144 / 250
)

// Core BIP61 reject codes (validation.h / consensus/validation.h).
const (
	RejectCodeInvalid         = 0x10
	RejectCodeObsolete        = 0x11
	RejectCodeDuplicate       = 0x12
	RejectCodeNonstandard     = 0x40
	RejectCodeInsufficientFee = 0x42
	RejectCodeCheckpoint      = 0x43
	// Internal codes, never sent over P2P.
	RejectCodeHighFee      = 0x100
	RejectCodeAlreadyKnown = 0x101
	RejectCodeConflict     = 0x102
)

var (
	bytesPerSigOp  atomic.Int64
	relayPriority  atomic.Bool
	limitFreeRelay atomic.Int64
)

func init() {
	bytesPerSigOp.Store(DefaultBytesPerSigOp)
	relayPriority.Store(DefaultRelayPriority)
	limitFreeRelay.Store(DefaultLimitFreeRelay)
}

// BytesPerSigOp returns Core nBytesPerSigOp (-bytespersigop).
func BytesPerSigOp() int64 { return bytesPerSigOp.Load() }

// SetBytesPerSigOp sets -bytespersigop. Negative values are ignored.
func SetBytesPerSigOp(n int64) {
	if n >= 0 {
		bytesPerSigOp.Store(n)
	}
}

// RelayPriority reports -relaypriority.
func RelayPriority() bool { return relayPriority.Load() }

// SetRelayPriority sets -relaypriority.
func SetRelayPriority(on bool) { relayPriority.Store(on) }

// LimitFreeRelay returns -limitfreerelay (thousand bytes per minute).
func LimitFreeRelay() int64 { return limitFreeRelay.Load() }

// SetLimitFreeRelay sets -limitfreerelay. Negative values are ignored.
func SetLimitFreeRelay(n int64) {
	if n >= 0 {
		limitFreeRelay.Store(n)
	}
}

// VirtualSizeWithSigOps is Core GetVirtualTransactionSize(nWeight, nSigOpCost):
// max(weight, sigopcost * bytespersigop) / 4, rounded up.
func VirtualSizeWithSigOps(weight, sigOpCost int64) int64 {
	w := weight
	if s := sigOpCost * BytesPerSigOp(); s > w {
		w = s
	}
	return (w + WitnessScaleFactor - 1) / WitnessScaleFactor
}

// TxVirtualSize is Core GetVirtualTransactionSize(tx, nSigOpCost).
func TxVirtualSize(tx *wire.Tx, sigOpCost int64) int64 {
	if tx == nil {
		return 0
	}
	wt, err := TransactionWeight(tx)
	if err != nil {
		wt = len(tx.SerializeForHash()) * WitnessScaleFactor
	}
	return VirtualSizeWithSigOps(int64(wt), sigOpCost)
}

// MempoolTxSize is Core CTxMemPoolEntry::GetTxSize(): the virtual size with
// the sigop cost of tx counted with its prevouts (STANDARD_SCRIPT_VERIFY_FLAGS).
// It is the size every mempool fee, feerate and package limit uses.
func MempoolTxSize(tx *wire.Tx, view PrevOutView) int64 {
	return TxVirtualSize(tx, GetTransactionSigOpCost(tx, view))
}

// FeeForVSize is Core CFeeRate(rate).GetFee(nBytes) on a virtual size.
func FeeForVSize(feePerKB uint64, vsize int64) int64 {
	return FeeForSize(feePerKB, int(vsize))
}

// CalculateModifiedSize is Core CTransaction::CalculateModifiedSize: the size
// used for priority, with part of every input's scriptSig discounted.
func CalculateModifiedSize(tx *wire.Tx, txSize int64) int64 {
	if tx == nil {
		return 0
	}
	if txSize == 0 {
		wt, err := TransactionWeight(tx)
		if err != nil {
			return 0
		}
		txSize = (int64(wt) + WitnessScaleFactor - 1) / WitnessScaleFactor
	}
	for i := range tx.Vin {
		offset := int64(41) + int64(min(110, len(tx.Vin[i].Script)))
		if txSize > offset {
			txSize -= offset
		}
	}
	return txSize
}

// TxPriority is the coin-age priority of tx for the block after tip (Core
// CCoinsViewCache::GetPriority, CTxMemPoolEntry and GetPriority(tip + 1)).
// Only confirmed inputs count: an input with an unknown height (a mempool
// parent) adds nothing. vsize is MempoolTxSize(tx, view).
func TxPriority(tx *wire.Tx, view PrevOutView, tip int64, vsize int64) float64 {
	return TxPriorityAt(tx, view, tip, tip+1, vsize)
}

// TxPriorityAt is Core CTxMemPoolEntry::GetPriority(atHeight) for a tx that
// entered the pool when the tip was entryHeight: the coin age of the inputs
// confirmed by then over CalculateModifiedSize(0), plus one block of age per
// later block for the same inputs over the modified size of vsize.
func TxPriorityAt(tx *wire.Tx, view PrevOutView, entryHeight, atHeight int64, vsize int64) float64 {
	if tx == nil || view == nil || IsCoinbaseTx(tx) {
		return 0
	}
	var inputs float64
	var inChainValue int64
	for i := range tx.Vin {
		prev, ok := view.Lookup(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx)
		if !ok {
			continue
		}
		h := prev.Height
		if uh, ok := utxoHeightFromView(view, tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx); ok {
			h = uh
		}
		if h <= 0 || h > entryHeight {
			continue
		}
		inputs += float64(prev.Value) * float64(entryHeight-h)
		inChainValue += prev.Value
	}
	var entry float64
	if mod := CalculateModifiedSize(tx, 0); mod > 0 {
		entry = inputs / float64(mod)
	}
	// Core GetPriority takes (currentHeight - entryHeight) on unsigned ints
	// (txmempool.cpp CTxMemPoolEntry::GetPriority), so a height below the
	// entry height wraps to a large number instead of going negative.
	if mod := CalculateModifiedSize(tx, vsize); mod > 0 && atHeight != entryHeight {
		entry += float64(uint32(atHeight)-uint32(entryHeight)) * float64(inChainValue) / float64(mod)
	}
	if entry < 0 {
		return 0
	}
	return entry
}

// AllowFree is Core AllowFree(dPriority).
func AllowFree(priority float64) bool {
	return priority > AllowFreeThreshold
}

// DogecoinMinRelayFee is Core GetDogecoinMinRelayFee(tx, nBytes, fAllowFree):
// the min relay fee for nBytes plus the soft dust limit for every output
// below it, or 0 when prioritisetransaction gave tx a positive delta.
func DogecoinMinRelayFee(tx *wire.Tx, nBytes int64, allowFree bool, feeDelta int64) int64 {
	if feeDelta > 0 {
		return 0
	}
	fee := FeeForVSize(MinRelayTxFeePerKB(), nBytes)
	fee += DogecoinDustFee(tx.Vout, SoftDustLimitKoinu())
	if allowFree && nBytes < DefaultBlockPrioritySize-1000 {
		fee = 0
	}
	if fee < 0 || fee > MaxMoney {
		fee = MaxMoney
	}
	return fee
}

// freeLimiter is the decaying ~10 minute window of Core's -limitfreerelay.
var freeLimiter struct {
	sync.Mutex
	count float64
	last  int64
}

// freeRelayAllowed applies Core's "rate limited free transaction" limiter to
// a tx of nSize bytes and records it when allowed. With the default
// -limitfreerelay=0 no free transaction is allowed.
func freeRelayAllowed(nSize int64) bool {
	now := time.Now().Unix()
	freeLimiter.Lock()
	defer freeLimiter.Unlock()
	freeLimiter.count *= math.Pow(1.0-1.0/600.0, float64(now-freeLimiter.last))
	freeLimiter.last = now
	if freeLimiter.count+float64(nSize) >= float64(LimitFreeRelay()*10*1000) {
		return false
	}
	freeLimiter.count += float64(nSize)
	return true
}

// ErrInsufficientPriority is Core "insufficient priority": a tx below the
// min relay fee whose coin-age priority is too low for the free area.
var ErrInsufficientPriority = errors.New("consensus: insufficient priority")

// ErrRateLimitedFree is Core "rate limited free transaction" on the peer path.
var ErrRateLimitedFree = errors.New("consensus: rate limited free transaction")

// MempoolReject is a mempool admission failure with Core's reject reason,
// BIP61 code and DoS score (CValidationState after AcceptToMemoryPool).
type MempoolReject struct {
	Reason string
	Code   int
	DoS    int
	Debug  string
	// Err keeps the DogeGo sentinel for errors.Is.
	Err error
}

func (r *MempoolReject) Error() string {
	msg := r.Reason
	if r.Debug != "" {
		msg += ", " + r.Debug
	}
	if r.Err != nil && r.Err.Error() != msg {
		return msg + " (" + r.Err.Error() + ")"
	}
	return msg
}

// Unwrap returns the underlying DogeGo error.
func (r *MempoolReject) Unwrap() error { return r.Err }

// Is makes a Core REJECT_NONSTANDARD reject with DoS 0 (for example
// "non-mandatory-script-verify-flag (...)") match ErrNonStandardTx, so
// callers that sort policy rejects by sentinel do not punish the peer.
func (r *MempoolReject) Is(target error) bool {
	return target == ErrNonStandardTx && r.Code == RejectCodeNonstandard && r.DoS == 0
}

// DoSScore is Core CValidationState::IsInvalid(nDoS).
func (r *MempoolReject) DoSScore() int { return r.DoS }

// RejectCode is Core CValidationState::GetRejectCode().
func (r *MempoolReject) RejectCode() int { return r.Code }

func reject(code, dos int, reason, debug string, err error) error {
	return &MempoolReject{Reason: reason, Code: code, DoS: dos, Debug: debug, Err: err}
}

// MempoolRejectCode returns Core's reject code for an admission error.
func MempoolRejectCode(err error) int {
	var r *MempoolReject
	if errors.As(err, &r) {
		return r.Code
	}
	code, _ := rejectCodeAndDoS(MempoolRejectReason(err))
	return code
}

// MempoolRejectDoS returns Core's DoS score for an admission error (0 for
// policy rejects, 100 for consensus failures). Missing inputs give 0.
func MempoolRejectDoS(err error) int {
	var r *MempoolReject
	if errors.As(err, &r) {
		return r.DoS
	}
	_, dos := rejectCodeAndDoS(MempoolRejectReason(err))
	return dos
}

// rejectCodeAndDoS maps a Core reject reason to its code and DoS score, for
// errors that do not carry a MempoolReject.
func rejectCodeAndDoS(reason string) (int, int) {
	switch reason {
	case "coinbase":
		return RejectCodeInvalid, 100
	case "txn-already-in-mempool", "txn-already-known":
		return RejectCodeAlreadyKnown, 0
	case "txn-mempool-conflict":
		return RejectCodeConflict, 0
	case "bad-txns-inputs-spent":
		return RejectCodeDuplicate, 0
	case "absurdly-high-fee":
		return RejectCodeHighFee, 0
	case "mempool min fee not met", "insufficient priority", "rate limited free transaction",
		"insufficient fee", "mempool full":
		return RejectCodeInsufficientFee, 0
	case "bad-txns-spends-conflicting-tx":
		return RejectCodeInvalid, 10
	case "bad-txns-premature-spend-of-coinbase", "bad-dip-spend", "Missing inputs", "node still syncing", "unknown":
		return RejectCodeInvalid, 0
	case "bad-txns-vin-empty", "bad-txns-vout-empty", "bad-txns-prevout-null":
		// Core CheckTransaction state.DoS(10) (validation.cpp:529, 531, 571).
		return RejectCodeInvalid, 10
	case "bad-txns-oversize", "bad-txns-vout-negative", "bad-txns-vout-toolarge", "bad-txns-txouttotal-toolarge",
		"bad-txns-inputs-duplicate", "bad-cb-length",
		"bad-txns-inputvalues-outofrange", "bad-txns-in-belowout", "bad-txns-fee-negative", "bad-txns-fee-outofrange":
		// Core CheckTransaction and Consensus::CheckTxInputs state.DoS(100).
		return RejectCodeInvalid, 100
	case "bad-txns-too-many-sigops", "bad-txns-nonstandard-inputs":
		return RejectCodeNonstandard, 0
	}
	switch {
	case strings.HasPrefix(reason, "mandatory-script-verify-flag-failed"):
		// Core CheckInputs scores a mandatory script failure 100
		// (validation.cpp:1531). The same text is also MempoolRejectReason's
		// catch-all for an error it cannot name; that is not proof that the
		// peer misbehaved, so only a detail that is a script result scores.
		if isScriptFailureDetail(reason) {
			return RejectCodeInvalid, 100
		}
		return RejectCodeInvalid, 0
	case strings.HasPrefix(reason, "bad-txns"), strings.HasPrefix(reason, "bad-cb"):
		// A DogeGo-only reason: Core has no DoS for it, so nobody is
		// punished (the node's tx_reject_dos.go table does the same).
		return RejectCodeInvalid, 0
	}
	return RejectCodeNonstandard, 0
}

// corePriorityAndFeeChecks is the fee part of Core AcceptToMemoryPoolWorker,
// in Core's order: the rolling mempool minimum, then the priority rule, then
// (peer path only) the free-transaction limiter with the dust fee.
//
// size is MempoolTxSize, modFee the fee plus any prioritisetransaction delta.
func (a MempoolAdmission) corePriorityAndFeeChecks(tx *wire.Tx, size, modFee, feeDelta int64, priority float64) error {
	if rolling := a.rollingMinFeePerKB(); rolling > 0 {
		if need := FeeForVSize(rolling, size); need > 0 && modFee < need {
			return reject(RejectCodeInsufficientFee, 0, "mempool min fee not met", fmt.Sprintf("%d < %d", modFee, need), a.feeSentinel(errMempoolMinFee))
		}
	}
	if RelayPriority() && modFee < FeeForVSize(MinRelayTxFeePerKB(), size) && !AllowFree(priority) {
		return reject(RejectCodeInsufficientFee, 0, "insufficient priority", "", a.feeSentinel(ErrInsufficientPriority))
	}
	if a.limitFree() && modFee < DogecoinMinRelayFee(tx, size, false, feeDelta) {
		if !freeRelayAllowed(size) {
			return reject(RejectCodeInsufficientFee, 0, "rate limited free transaction", "", a.feeSentinel(ErrRateLimitedFree))
		}
	}
	return nil
}

// errMempoolMinFee is the inner error of "mempool min fee not met".
var errMempoolMinFee = errors.New("mempool min fee not met")

// feeSentinel keeps ErrMinRelayFee in the chain of fee rejects of relayed
// and local txs, so callers that match the sentinel still see it. The
// re-add of a disconnected block's txs (SourceReorg) keeps the plain error.
func (a MempoolAdmission) feeSentinel(err error) error {
	if a.Source == SourceReorg {
		return err
	}
	return feeRejectError{err}
}

type feeRejectError struct{ err error }

func (e feeRejectError) Error() string { return e.err.Error() }

func (e feeRejectError) Is(target error) bool {
	return target == ErrMinRelayFee || target == e.err
}

// rollingMinFeePerKB is the rate behind Core pool.GetMinFee(maxmempool).
// The pool knows it; a caller may also fold it into MinRelayFeePerKB.
func (a MempoolAdmission) rollingMinFeePerKB() uint64 {
	var rate uint64
	if p, ok := a.Pool.(interface{ MinRelayFeePerKB() uint64 }); ok {
		rate = p.MinRelayFeePerKB()
	}
	if a.MinRelayFeePerKB > MinRelayTxFeePerKB() && a.MinRelayFeePerKB > rate {
		rate = a.MinRelayFeePerKB
	}
	return rate
}

// DefaultBytesPerSigOp matches Core DEFAULT_BYTES_PER_SIGOP (policy.h).
const DefaultBytesPerSigOp = 20

// AdmissionSource says where a tx comes from. Core passes fLimitFree, the
// absurd fee limit and fOverrideMempoolLimit per caller.
type AdmissionSource int

const (
	// SourcePeer is a tx relayed by a peer, an orphan, or loaded from
	// mempool.dat (Core fLimitFree = true, no absurd fee limit).
	SourcePeer AdmissionSource = iota
	// SourceLocal is sendrawtransaction or the wallet (Core fLimitFree =
	// false, nAbsurdFee = maxTxFee unless allowhighfees).
	SourceLocal
	// SourceReorg re-adds a tx from a disconnected block (Core DisconnectTip:
	// fLimitFree = false, no absurd fee limit, fOverrideMempoolLimit).
	SourceReorg
)

func (a MempoolAdmission) limitFree() bool { return a.Source == SourcePeer }

// absurdFeeLimit is Core nAbsurdFee for this source (0 = no check).
func (a MempoolAdmission) absurdFeeLimit() int64 {
	if a.Source != SourceLocal {
		return 0
	}
	switch {
	case a.MaxAbsurdFeeKoinu == 0:
		return DefaultMaxAbsurdTxFeeKoinu
	case a.MaxAbsurdFeeKoinu < 0:
		return 0
	}
	return a.MaxAbsurdFeeKoinu
}

// coreScriptErrors maps DogeGo script error codes to Core ScriptErrorString.
var coreScriptErrors = map[ScriptError]string{
	ScriptErrOK:                       "No error",
	ScriptErrEvalFalse:                "Script evaluated without error but finished with a false/empty top stack element",
	ScriptErrVerify:                   "Script failed an OP_VERIFY operation",
	ScriptErrEqualVerify:              "Script failed an OP_EQUALVERIFY operation",
	ScriptErrCheckSigVerify:           "Script failed an OP_CHECKSIGVERIFY operation",
	ScriptErrNumEqualVerify:           "Script failed an OP_NUMEQUALVERIFY operation",
	ScriptErrScriptSize:               "Script is too big",
	ScriptErrPushSize:                 "Push value size limit exceeded",
	ScriptErrOpCount:                  "Operation limit exceeded",
	ScriptErrStackSize:                "Stack size limit exceeded",
	ScriptErrSigCount:                 "Signature count negative or greater than pubkey count",
	ScriptErrPubKeyCount:              "Pubkey count negative or limit exceeded",
	ScriptErrBadOpcode:                "Opcode missing or not understood",
	ScriptErrDisabledOpcode:           "Attempted to use a disabled opcode",
	ScriptErrInvalidStackOperation:    "Operation not valid with the current stack size",
	ScriptErrInvalidAltStackOperation: "Operation not valid with the current altstack size",
	ScriptErrOpReturn:                 "OP_RETURN was encountered",
	ScriptErrUnbalancedConditional:    "Invalid OP_IF construction",
	ScriptErrNegativeLocktime:         "Negative locktime",
	ScriptErrUnsatisfiedLocktime:      "Locktime requirement not satisfied",
	ScriptErrSigHashType:              "Signature hash type missing or not understood",
	ScriptErrSigDer:                   "Non-canonical DER signature",
	ScriptErrMinimalData:              "Data push larger than necessary",
	ScriptErrSigPushOnly:              "Only non-push operators allowed in signatures",
	ScriptErrSigHighS:                 "Non-canonical signature: S value is unnecessarily high",
	ScriptErrSigNullDummy:             "Dummy CHECKMULTISIG argument must be zero",
	ScriptErrSigNullFail:              "Signature must be zero for failed CHECK(MULTI)SIG operation",
	ScriptErrDiscourageUpgradable:     "NOPx reserved for soft-fork upgrades",
	ScriptErrPubKeyType:               "Public key is neither compressed or uncompressed",
	ScriptErrCleanStack:               "unknown error", // Core 1.14 ScriptErrorString has no CLEANSTACK case
	ScriptErrUnknown:                  "unknown error",
}

// coreScriptErrorText maps DogeGo messages that are not script error codes.
var coreScriptErrorText = map[string]string{
	"non-DER signature":            "Non-canonical DER signature",
	"high-S signature (BIP62)":     "Non-canonical signature: S value is unnecessarily high",
	"undefined signature hashtype": "Signature hash type missing or not understood",
	"scriptSig is not push-only":   "Only non-push operators allowed in signatures",
}

// isScriptFailureDetail reports whether a "mandatory-script-verify-flag-failed
// (<detail>)" reason names a script result: a Core ScriptErrorString or a
// DogeGo script engine message ("script-verify: ..."), not the catch-all
// text of an error MempoolRejectReason could not name.
func isScriptFailureDetail(reason string) bool {
	detail := strings.TrimPrefix(reason, "mandatory-script-verify-flag-failed")
	detail = strings.TrimSpace(detail)
	detail = strings.TrimSuffix(strings.TrimPrefix(detail, "("), ")")
	if strings.HasPrefix(detail, "script-verify") {
		return true
	}
	for _, s := range coreScriptErrors {
		if detail == s {
			return true
		}
	}
	for _, s := range coreScriptErrorText {
		if detail == s {
			return true
		}
	}
	return false
}

// coreScriptErrorString returns Core's ScriptErrorString for a script
// verification error, or the DogeGo text when there is no Core equivalent.
func coreScriptErrorString(err error) string {
	msg := err.Error()
	const tag = "script-verify: "
	if i := strings.LastIndex(msg, tag); i >= 0 {
		msg = msg[i+len(tag):]
	}
	if s, ok := coreScriptErrors[ScriptError(msg)]; ok {
		return s
	}
	if s, ok := coreScriptErrorText[msg]; ok {
		return s
	}
	return strings.TrimPrefix(msg, "consensus: ")
}
