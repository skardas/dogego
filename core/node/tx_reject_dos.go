// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"strings"

	"dogego/consensus"
	"dogego/wire"
)

// Core reject codes (validation.h:569-585). Codes at or above rejectInternal
// are AcceptToMemoryPool's internal codes and never go over P2P
// (net_processing.cpp:2119).
const (
	rejectInternal     = 0x100
	rejectHighFee      = 0x100
	rejectAlreadyKnown = 0x101
	rejectConflict     = 0x102

	// maxRejectMessageLength is Core MAX_REJECT_MESSAGE_LENGTH (validation.h:116).
	maxRejectMessageLength = 111
)

// coreTxReject is one CValidationState outcome of Core's AcceptToMemoryPool:
// reject code, nDoS and the corruption-possible flag.
type coreTxReject struct {
	code       int
	dos        int
	corruption bool
}

// coreTxRejectTable maps Core's exact reject reason to the code and nDoS of
// the state.DoS/state.Invalid call that produces it. Line numbers are
// Dogecoin Core e979efe06 src/validation.cpp.
var coreTxRejectTable = map[string]coreTxReject{
	// CheckTransaction
	"bad-txns-vin-empty":           {wire.RejectInvalid, 10, false},  // validation.cpp:532
	"bad-txns-vout-empty":          {wire.RejectInvalid, 10, false},  // validation.cpp:534
	"bad-txns-oversize":            {wire.RejectInvalid, 100, false}, // validation.cpp:537
	"bad-txns-vout-negative":       {wire.RejectInvalid, 100, false}, // validation.cpp:544
	"bad-txns-vout-toolarge":       {wire.RejectInvalid, 100, false}, // validation.cpp:546
	"bad-txns-txouttotal-toolarge": {wire.RejectInvalid, 100, false}, // validation.cpp:549
	"bad-txns-inputs-duplicate":    {wire.RejectInvalid, 100, false}, // validation.cpp:558
	"bad-cb-length":                {wire.RejectInvalid, 100, false}, // validation.cpp:565
	"bad-txns-prevout-null":        {wire.RejectInvalid, 10, false},  // validation.cpp:571
	// AcceptToMemoryPoolWorker
	"coinbase":                        {wire.RejectInvalid, 100, false},       // validation.cpp:624
	"premature-p2mr-output":           {wire.RejectNonstandard, 0, false},     // validation.cpp:632
	"no-witness-yet":                  {wire.RejectNonstandard, 0, true},      // validation.cpp:635
	"non-final":                       {wire.RejectNonstandard, 0, false},     // validation.cpp:647
	"txn-already-in-mempool":          {rejectAlreadyKnown, 0, false},         // validation.cpp:651
	"txn-mempool-conflict":            {rejectConflict, 0, false},             // validation.cpp:690
	"txn-already-known":               {rejectAlreadyKnown, 0, false},         // validation.cpp:714
	"bad-txns-inputs-spent":           {wire.RejectDuplicate, 0, false},       // validation.cpp:732
	"non-BIP68-final":                 {wire.RejectNonstandard, 0, false},     // validation.cpp:748
	"bad-dip-spend":                   {wire.RejectInvalid, 0, false},         // validation.cpp:754, 1003
	"bad-txns-nonstandard-inputs":     {wire.RejectNonstandard, 0, false},     // validation.cpp:758
	"bad-witness-nonstandard":         {wire.RejectNonstandard, 0, true},      // validation.cpp:762
	"bad-txns-too-many-sigops":        {wire.RejectNonstandard, 0, false},     // validation.cpp:797
	"mempool min fee not met":         {wire.RejectInsufficientFee, 0, false}, // validation.cpp:802
	"insufficient priority":           {wire.RejectInsufficientFee, 0, false}, // validation.cpp:805
	"rate limited free transaction":   {wire.RejectInsufficientFee, 0, false}, // validation.cpp:826
	"absurdly-high-fee":               {rejectHighFee, 0, false},              // validation.cpp:832
	"too-long-mempool-chain":          {wire.RejectNonstandard, 0, false},     // validation.cpp:844
	"bad-txns-spends-conflicting-tx":  {wire.RejectInvalid, 10, false},        // validation.cpp:856
	"insufficient fee":                {wire.RejectInsufficientFee, 0, false}, // validation.cpp:910, 971, 982
	"too many potential replacements": {wire.RejectNonstandard, 0, false},     // validation.cpp:939
	"replacement-adds-unconfirmed":    {wire.RejectNonstandard, 0, false},     // validation.cpp:959
	"mempool full":                    {wire.RejectInsufficientFee, 0, false}, // validation.cpp:1060
	// Consensus::CheckTxInputs
	"bad-txns-premature-spend-of-coinbase": {wire.RejectInvalid, 0, false},   // validation.cpp:1454
	"bad-txns-inputvalues-outofrange":      {wire.RejectInvalid, 100, false}, // validation.cpp:1462
	"bad-txns-in-belowout":                 {wire.RejectInvalid, 100, false}, // validation.cpp:1467
	"bad-txns-fee-negative":                {wire.RejectInvalid, 100, false}, // validation.cpp:1473
	"bad-txns-fee-outofrange":              {wire.RejectInvalid, 100, false}, // validation.cpp:1476
	// IsStandardTx reasons, all state.DoS(0, REJECT_NONSTANDARD) (validation.cpp:641).
	"version":                {wire.RejectNonstandard, 0, false},
	"tx-size":                {wire.RejectNonstandard, 0, false},
	"scriptsig-size":         {wire.RejectNonstandard, 0, false},
	"scriptsig-not-pushonly": {wire.RejectNonstandard, 0, false},
	"scriptpubkey":           {wire.RejectNonstandard, 0, false},
	"bare-multisig":          {wire.RejectNonstandard, 0, false},
	"dust":                   {wire.RejectNonstandard, 0, false},
	"multi-op-return":        {wire.RejectNonstandard, 0, false},
}

const (
	// CheckInputs script failures (validation.cpp:1522 and 1531).
	reasonNonMandatoryScript = "non-mandatory-script-verify-flag"
	reasonMandatoryScript    = "mandatory-script-verify-flag-failed"
)

// standardOnlyScriptFailures are DogeGo script error texts that come from a
// flag in Core's STANDARD_NOT_MANDATORY_VERIFY_FLAGS (policy/policy.h:88-105;
// MANDATORY is only P2SH). Core re-runs such a failure without those flags
// and answers non-mandatory-script-verify-flag with DoS 0
// (validation.cpp:1518-1522). Mempool admission does that re-run
// (consensus verifyMempoolScripts); for an error that did not come through
// it, any failure that names such a flag is scored like Core's
// non-mandatory case.
// Witness and P2MR checks are in that set too (SCRIPT_VERIFY_WITNESS is a
// standard flag, validation.cpp:1004), and a panic or an unclassified DogeGo
// error is never proof that the peer misbehaved.
var standardOnlyScriptFailures = []string{
	"MINIMALDATA", "SIG_NULLDUMMY", "NULLDUMMY", "DISCOURAGE_UPGRADABLE", "OP_SUCCESS",
	"SIG_DER", "non-DER", "SIG_HASHTYPE", "hashtype", "SIG_HIGH_S", "high-S", "LOW_S",
	"PUBKEYTYPE", "NULLFAIL", "CLEANSTACK", "MINIMALIF", "SIG_PUSHONLY",
	"NEGATIVE_LOCKTIME", "UNSATISFIED_LOCKTIME", "LOCKTIME", "SEQUENCE",
	"witness", "WITNESS", "p2mr", "P2MR", "panic", "(DogeGo)",
}

// txRejectState is the node's view of a failed admission, in Core terms.
type txRejectState struct {
	// invalid is Core state.IsInvalid(): a reject message may be sent and
	// nDoS applied. A Go-local failure (node still syncing) is not invalid.
	invalid    bool
	reason     string
	code       int
	dos        int
	corruption bool
}

// sendable reports whether Core would send this reject over P2P
// (net_processing.cpp:2119: never the internal codes).
func (s txRejectState) sendable() bool {
	return s.invalid && s.code > 0 && s.code < rejectInternal
}

// p2pReason is the reason text as Core puts it on the wire
// (substr(0, MAX_REJECT_MESSAGE_LENGTH), net_processing.cpp:2122).
func (s txRejectState) p2pReason() string {
	return truncateRejectReason(s.reason)
}

func truncateRejectReason(r string) string {
	if len(r) > maxRejectMessageLength {
		return r[:maxRejectMessageLength]
	}
	return r
}

// coreTxRejectFor returns the code and nDoS for a Core reject reason. Prefixed
// reasons (script flags, pstb-*, p2mr-*) and reasons Core never produces get
// nDoS 0: DogeGo never punishes a peer for a reason it cannot match to Core.
func coreTxRejectFor(reason string) coreTxReject {
	if r, ok := coreTxRejectTable[reason]; ok {
		return r
	}
	switch {
	case strings.HasPrefix(reason, reasonNonMandatoryScript):
		return coreTxReject{wire.RejectNonstandard, 0, false} // validation.cpp:1522
	case strings.HasPrefix(reason, reasonMandatoryScript):
		return coreTxReject{wire.RejectInvalid, 100, false} // validation.cpp:1531
	case strings.HasPrefix(reason, "pstb-"), strings.HasPrefix(reason, "p2mr-"), strings.HasPrefix(reason, "bad-pstb"), strings.HasPrefix(reason, "bad-p2mr"):
		// DogeGo-only policy reasons; Core has no DoS for them.
		return coreTxReject{wire.RejectNonstandard, 0, false}
	case strings.HasPrefix(reason, "too-many-descendants"):
		return coreTxReject{wire.RejectNonstandard, 0, false} // same limit check as validation.cpp:844
	}
	return coreTxReject{wire.RejectInvalid, 0, false}
}

// classifyTxReject maps a DogeGo admission error to Core's reject reason,
// code, nDoS and corruption flag. The reason comes from
// consensus.MempoolRejectReason, which returns Core's strings; the nDoS comes
// from coreTxRejectTable, never from the Go error type.
func classifyTxReject(err error, tx *wire.Tx) txRejectState {
	if err == nil {
		return txRejectState{}
	}
	if errors.Is(err, consensus.ErrNodeSyncing) {
		// DogeGo-local state, like Core's state.Error: nothing to send or score.
		return txRejectState{reason: "node still syncing"}
	}
	if errors.Is(err, ErrWitnessTxRejected) {
		r := coreTxRejectTable["no-witness-yet"]
		return txRejectState{invalid: true, reason: "no-witness-yet", code: r.code, dos: r.dos, corruption: r.corruption}
	}
	reason := consensus.MempoolRejectReason(err)
	if reason == "node still syncing" {
		return txRejectState{reason: reason}
	}
	if strings.HasPrefix(reason, reasonMandatoryScript+" (DogeGo)") {
		// consensus.MempoolRejectReason's catch-all for an error it could not
		// name. It is not a script result, so it carries no DoS.
		return txRejectState{invalid: true, reason: reason, code: wire.RejectInvalid}
	}
	var classified *consensus.MempoolReject
	if strings.HasPrefix(reason, reasonMandatoryScript) && !errors.As(err, &classified) && scriptFailureIsStandardOnly(reason) {
		// Only for an error consensus did not classify: verifyMempoolScripts
		// re-runs a failure with the mandatory flags as Core CheckInputs
		// does (validation.cpp:1518-1531) and its verdict stands.
		detail := strings.TrimSpace(strings.TrimPrefix(reason, reasonMandatoryScript))
		reason = reasonNonMandatoryScript + " " + detail
	}
	r := coreTxRejectFor(reason)
	if strings.HasPrefix(reason, reasonMandatoryScript) {
		// Core CheckInputs scores a mandatory script failure 100
		// (validation.cpp:1531). consensus verifyMempoolScripts classifies
		// real script failures the same way and carries the DoS; the same
		// reason text is also consensus's catch-all for an error it cannot
		// name, which carries DoS 0 (consensus.MempoolRejectDoS).
		r.dos = consensus.MempoolRejectDoS(err)
	}
	if r.code == wire.RejectInvalid && r.dos == 0 && coreTxRejectTable[reason] == (coreTxReject{}) {
		// Unknown reason: keep Go's own hint for the code only.
		switch {
		case errors.Is(err, consensus.ErrMinRelayFee):
			r.code = wire.RejectInsufficientFee
		case errors.Is(err, consensus.ErrNonStandardTx) || strings.Contains(err.Error(), "non-standard") || strings.Contains(err.Error(), "nonstandard"):
			r.code = wire.RejectNonstandard
		}
	}
	st := txRejectState{invalid: true, reason: reason, code: r.code, dos: r.dos, corruption: r.corruption}
	// Core marks a script failure caused only by missing witness data as
	// corruption possible (validation.cpp:1011-1014). DogeGo cannot re-run
	// that check, so any witness-related failure of a tx without witness data
	// is treated that way: it stays out of recentRejects.
	if tx != nil && !tx.HasWitness() && strings.Contains(strings.ToLower(reason), "witness") {
		st.corruption = true
	}
	return st
}

func scriptFailureIsStandardOnly(reason string) bool {
	for _, k := range standardOnlyScriptFailures {
		if strings.Contains(reason, k) {
			return true
		}
	}
	return false
}
