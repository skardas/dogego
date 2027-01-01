// SPDX-License-Identifier: MIT

package lkms

import "strings"

// Exposure status values (per key).
const (
	ExposureKnown   = "known_exposed"
	ExposureNone    = "no_known_exposure"
	ExposureUnknown = "unknown"
)

// NoExposureNote is the wording for no_known_exposure. It promises
// nothing beyond this wallet's own history.
const NoExposureNote = "no known exposure in the history this wallet has"

// Evidence sources for known_exposed.
const (
	SourceWalletSpend = "wallet_spend"   // a wallet transaction spent a coin of the key
	SourceSpentCoin   = "spent_coin"     // a known coin of the key was spent (spender not stored)
	SourceMempool     = "mempool"        // a transaction seen by this node showed the key
	SourceSweep       = "pstb_sweep"     // a PSTB sweep of this wallet was broadcast
	SourceImport      = "imported_state" // restored from a backup
)

// ExposureFacts are the history facts for one key.
type ExposureFacts struct {
	// Exposed is set when there is stored evidence. Once stored it is
	// never cleared. FirstTxid is the first transaction that showed it.
	Exposed   bool
	FirstTxid string
	// HistoryIncomplete: the key was imported without a full rescan,
	// watch-only without history, or an external signer whose history
	// is not in this wallet.
	HistoryIncomplete bool
}

// ExposureStatus decides one key: known_exposed with any evidence, else
// unknown if the history is incomplete, else no_known_exposure.
func ExposureStatus(f ExposureFacts) string {
	switch {
	case f.Exposed:
		return ExposureKnown
	case f.HistoryIncomplete:
		return ExposureUnknown
	default:
		return ExposureNone
	}
}

// ApplyExposure sets the exposure fields of every key and of the report.
// Not synced, rescan incomplete, pruned history or an unknown public key
// make a key without evidence unknown.
func (r *Report) ApplyExposure(f Facts) {
	var st []string
	for i := range r.Keys {
		k := &r.Keys[i]
		ef := f.Exposure[k.KeyID]
		ef.HistoryIncomplete = ef.HistoryIncomplete || !f.Synced || !f.ScanComplete || f.Pruned || strings.HasPrefix(k.KeyID, "addr:")
		k.ExposureStatus = ExposureStatus(ef)
		k.FirstExposedTxid = nil
		if ef.Exposed {
			t := ef.FirstTxid
			k.FirstExposedTxid = &t
		}
		st = append(st, k.ExposureStatus)
	}
	r.ExposureStatus = GroupExposure(st)
}

// GroupExposure: known_exposed if any key is, else unknown if any key is,
// else no_known_exposure. No keys is no_known_exposure.
func GroupExposure(statuses []string) string {
	out := ExposureNone
	for _, s := range statuses {
		switch s {
		case ExposureKnown:
			return ExposureKnown
		case ExposureUnknown:
			out = ExposureUnknown
		}
	}
	return out
}
