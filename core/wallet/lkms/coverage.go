// SPDX-License-Identifier: MIT

package lkms

import (
	"math/bits"
	"sort"
)

// Coverage status values (one per key and per group).
const (
	CoverageUnknown    = "unknown"
	CoverageIncomplete = "incomplete"
	CoverageComplete   = "complete"
)

// Reasons for a known coin that is in no active plan, and the reasons a
// key's coverage is unknown. These are the codes of the shared fixture
// wallet-vectors/pstb-coverage.json.
const (
	ReasonExcluded    = "excluded"
	ReasonUnconfirmed = "unconfirmed"
	ReasonUserLocked  = "locked_by_user"
	ReasonWatchOnly   = "watch_only"
	ReasonNotInPlan   = "not_in_plan"

	UnknownNotSynced      = "not_synced"
	UnknownScanIncomplete = "scan_incomplete"
	UnknownPruned         = "pruned_history"
	UnknownNoPubKey       = "pubkey_unknown"
)

// Pending kinds.
const (
	PendingReceive = "receive"
	PendingSpend   = "spend"
)

// Coin is one known coin of a legacy key, with what the wallet knows
// about it. Height 0 means unconfirmed.
type Coin struct {
	Outpoint
	Value    int64
	Height   int64
	Coinbase bool
	// Hash is the P2PKH key hash of the coin's script.
	Hash [20]byte
	// UserLocked is a manual lock (lockunspent). Never used automatically.
	UserLocked bool
	// WatchOnly is a coin this wallet cannot sign. ExternalSigner marks a
	// watch-only coin that an external signer can still sign.
	WatchOnly      bool
	ExternalSigner bool
	// PendingReceive is an unconfirmed payment to the key.
	PendingReceive bool
	// PendingSpend is the txid of an unconfirmed spend of this coin.
	PendingSpend string
	// Conflicted is set when the wallet saw a conflicting spend.
	Conflicted bool
}

// Mature reports whether a coinbase coin can be spent in block tip+1.
func (c Coin) Mature(tip, maturity int64) bool {
	return !c.Coinbase || (c.Height > 0 && tip+1-c.Height >= maturity)
}

// Plan is one prepared batch (a signed template, a record). Only active
// plans cover coins: a plan whose legacy coins are partly spent, or that
// was cancelled, can never sweep.
type Plan struct {
	ID        string
	Outpoints []Outpoint
	Active    bool
}

// Facts is everything the wallet knows. The RPC layer fills it.
type Facts struct {
	Tip              int64
	Synced           bool
	ScanComplete     bool
	Pruned           bool
	CoinbaseMaturity int64
	Keys             []Key
	Coins            []Coin
	Plans            []Plan
	// Excluded are coins the user chose to leave out, with a reason.
	// Coverage then stays incomplete and shows the reason.
	Excluded map[Outpoint]string
	// UnknownReasons apply to every key. KeyUnknown adds reasons for one
	// key (by Key.ID), for example a key that is not in this wallet.
	UnknownReasons []string
	KeyUnknown     map[string][]string
	// Exposure holds the history facts per key (by Key.ID).
	Exposure map[string]ExposureFacts
	// PKHVersion is the P2PKH address version for the reports.
	PKHVersion byte
}

// Scope names the target plans (a group, or the plans of one release).
// Every active plan covers its coins; the scope only decides which
// covered coins count as covered_by_other_plans. Nil Plans means every
// active plan is a target.
type Scope struct {
	Plans map[string]bool
}

// UncoveredCoin is a known coin that is in no active plan.
type UncoveredCoin struct {
	Outpoint string `json:"outpoint"`
	Amount   int64  `json:"amount"`
	Reason   string `json:"reason"`
	Note     string `json:"note,omitempty"`
}

// PendingCoin is an unconfirmed receive or spend.
type PendingCoin struct {
	Outpoint string `json:"outpoint"`
	Kind     string `json:"kind"`
}

// KeyCoverage is the per-key report. Lists hold "txid:vout" strings in
// batch order: (height, txid, vout).
type KeyCoverage struct {
	KeyID               string          `json:"key_id"`
	Addresses           []string        `json:"addresses"`
	CoverageStatus      string          `json:"coverage_status"`
	ExposureStatus      string          `json:"exposure_status"`
	FirstExposedTxid    *string         `json:"first_exposed_txid"`
	TotalUTXOs          int             `json:"total_utxos"`
	TotalAmount         int64           `json:"total_amount"`
	CoveredUTXOs        int             `json:"covered_utxos"`
	CoveredAmount       int64           `json:"covered_amount"`
	CoveredByOtherPlans int             `json:"covered_by_other_plans"`
	Uncovered           []UncoveredCoin `json:"uncovered"`
	ImmatureCoinbase    []string        `json:"immature_coinbase"`
	Pending             []PendingCoin   `json:"pending"`
	Conflicted          []string        `json:"conflicted"`
	LockedByUser        []string        `json:"locked_by_user"`
	WatchOnly           []string        `json:"watch_only"`
	ScanComplete        bool            `json:"scan_complete"`
	UnknownReasons      []string        `json:"unknown_reasons"`
	// Covered is the exact covered outpoint set (not in JSON).
	Covered []Outpoint `json:"-"`
}

// Report is the coverage of a set of keys.
type Report struct {
	Keys           []KeyCoverage `json:"keys"`
	TotalUTXOs     int           `json:"total_utxos"`
	TotalAmount    int64         `json:"total_amount"`
	CoveredUTXOs   int           `json:"covered_utxos"`
	CoveredAmount  int64         `json:"covered_amount"`
	UncoveredUTXOs int           `json:"uncovered_utxos"`
	CoverageStatus string        `json:"coverage_status"`
	ExposureStatus string        `json:"exposure_status"`
	UnknownReasons []string      `json:"unknown_reasons"`
}

// CoveragePercent is floor(100 * covered_amount / total_amount) over all
// keys, an integer. No amount gives 100.
func (r Report) CoveragePercent() int64 {
	if r.TotalAmount <= 0 {
		return 100
	}
	return int64(bigMulDiv(r.CoveredAmount, 100, r.TotalAmount))
}

// bigMulDiv computes a*b/c without overflow for coin amounts.
func bigMulDiv(a, b, c int64) int64 {
	hi, lo := mul64(uint64(a), uint64(b))
	q, _ := div128(hi, lo, uint64(c))
	return int64(q)
}

// DedupKeys drops repeated keys and address-only keys whose hash is
// already covered by a key with a public key. Order is kept.
func DedupKeys(keys []Key) []Key {
	byHash := map[[20]byte]bool{}
	seen := map[string]bool{}
	var out []Key
	for _, k := range keys {
		if !k.Unknown() && !seen[k.ID] {
			seen[k.ID] = true
			for _, h := range k.Hashes {
				byHash[h] = true
			}
		}
	}
	seen = map[string]bool{}
	for _, k := range keys {
		if seen[k.ID] || (k.Unknown() && byHash[k.Hashes[0]]) {
			continue
		}
		seen[k.ID] = true
		out = append(out, k)
	}
	return out
}

// CoinLess is batch order: confirmation height, then txid as shown in
// hex, then vout.
func CoinLess(a, b Coin) bool {
	if a.Height != b.Height {
		return a.Height < b.Height
	}
	return a.Outpoint.Less(b.Outpoint)
}

// Coverage computes the report for every key in f, counting exact
// outpoint sets. A coin is covered if it is an input of at least one
// active plan; a coin in several plans counts once.
func Coverage(f Facts, scope Scope) Report {
	keys := DedupKeys(f.Keys)
	covering := map[Outpoint][]string{}
	for _, p := range f.Plans {
		if !p.Active {
			continue
		}
		for _, o := range p.Outpoints {
			covering[o] = append(covering[o], p.ID)
		}
	}
	byHash := map[[20]byte][]Coin{}
	seenCoin := map[Outpoint]bool{}
	for _, c := range f.Coins {
		if seenCoin[c.Outpoint] {
			continue
		}
		seenCoin[c.Outpoint] = true
		byHash[c.Hash] = append(byHash[c.Hash], c)
	}
	var global []string
	if !f.Synced {
		global = append(global, UnknownNotSynced)
	}
	if !f.ScanComplete {
		global = append(global, UnknownScanIncomplete)
	}
	if f.Pruned {
		global = append(global, UnknownPruned)
	}
	global = append(global, f.UnknownReasons...)
	rep := Report{Keys: make([]KeyCoverage, 0, len(keys)), UnknownReasons: []string{}}
	for _, k := range keys {
		kc := keyCoverage(k, byHash, covering, scope, f, global)
		rep.Keys = append(rep.Keys, kc)
		rep.TotalUTXOs += kc.TotalUTXOs
		rep.TotalAmount += kc.TotalAmount
		rep.CoveredUTXOs += kc.CoveredUTXOs
		rep.CoveredAmount += kc.CoveredAmount
		rep.UncoveredUTXOs += len(kc.Uncovered)
		rep.UnknownReasons = appendUnique(rep.UnknownReasons, kc.UnknownReasons...)
	}
	rep.CoverageStatus = GroupCoverageStatus(rep.Keys)
	rep.ApplyExposure(f)
	return rep
}

// GroupCoverageStatus: unknown if any key is unknown, else incomplete if
// any key is incomplete, else complete. No keys is complete (nothing to
// cover); callers that need a key say so separately.
func GroupCoverageStatus(keys []KeyCoverage) string {
	st := CoverageComplete
	for _, k := range keys {
		switch k.CoverageStatus {
		case CoverageUnknown:
			return CoverageUnknown
		case CoverageIncomplete:
			st = CoverageIncomplete
		}
	}
	return st
}

// KeyStatus decides one key. Unknown facts win: a wallet that cannot
// verify its coin list never reports complete.
func KeyStatus(unknownReasons []string, uncovered int) string {
	switch {
	case len(unknownReasons) > 0:
		return CoverageUnknown
	case uncovered > 0:
		return CoverageIncomplete
	default:
		return CoverageComplete
	}
}

func keyCoverage(k Key, byHash map[[20]byte][]Coin, covering map[Outpoint][]string, scope Scope, f Facts, global []string) KeyCoverage {
	kc := KeyCoverage{
		KeyID: k.ID, Addresses: k.Addresses(f.PKHVersion), Uncovered: []UncoveredCoin{}, ImmatureCoinbase: []string{},
		Pending: []PendingCoin{}, Conflicted: []string{}, LockedByUser: []string{}, WatchOnly: []string{},
		UnknownReasons: appendUnique([]string{}, global...),
	}
	if k.Unknown() {
		kc.UnknownReasons = appendUnique(kc.UnknownReasons, UnknownNoPubKey)
	}
	kc.UnknownReasons = appendUnique(kc.UnknownReasons, f.KeyUnknown[k.ID]...)
	var coins []Coin
	for _, h := range k.Hashes {
		coins = append(coins, byHash[h]...)
	}
	sort.Slice(coins, func(i, j int) bool { return CoinLess(coins[i], coins[j]) })
	for _, c := range coins {
		op := c.String()
		plans, covered := covering[c.Outpoint]
		if c.Conflicted {
			kc.Conflicted = append(kc.Conflicted, op)
			continue
		}
		if c.PendingSpend != "" && !covered {
			// Spent by a transaction that is not an active plan: it
			// leaves the count.
			kc.Pending = append(kc.Pending, PendingCoin{op, PendingSpend})
			continue
		}
		if c.PendingSpend != "" {
			kc.Pending = append(kc.Pending, PendingCoin{op, PendingSpend})
		} else if c.PendingReceive {
			kc.Pending = append(kc.Pending, PendingCoin{op, PendingReceive})
		}
		kc.TotalUTXOs++
		kc.TotalAmount += c.Value
		if c.Coinbase && c.Height > 0 && !c.Mature(f.Tip, f.CoinbaseMaturity) {
			kc.ImmatureCoinbase = append(kc.ImmatureCoinbase, op)
		}
		if c.UserLocked {
			kc.LockedByUser = append(kc.LockedByUser, op)
		}
		watch := c.WatchOnly && !c.ExternalSigner
		if watch {
			kc.WatchOnly = append(kc.WatchOnly, op)
		}
		if covered {
			kc.CoveredUTXOs++
			kc.CoveredAmount += c.Value
			kc.Covered = append(kc.Covered, c.Outpoint)
			target := scope.Plans == nil
			for _, id := range plans {
				target = target || scope.Plans[id]
			}
			if !target {
				kc.CoveredByOtherPlans++
			}
			continue
		}
		u := UncoveredCoin{Outpoint: op, Amount: c.Value}
		switch {
		case f.Excluded[c.Outpoint] != "":
			u.Reason, u.Note = ReasonExcluded, f.Excluded[c.Outpoint]
		case c.Height <= 0:
			u.Reason = ReasonUnconfirmed
		case c.UserLocked:
			u.Reason = ReasonUserLocked
		case watch:
			u.Reason = ReasonWatchOnly
		default:
			u.Reason = ReasonNotInPlan
		}
		kc.Uncovered = append(kc.Uncovered, u)
	}
	kc.ScanComplete = len(kc.UnknownReasons) == 0
	kc.CoverageStatus = KeyStatus(kc.UnknownReasons, len(kc.Uncovered))
	return kc
}

func appendUnique(dst []string, add ...string) []string {
	for _, a := range add {
		dup := false
		for _, d := range dst {
			if d == a {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, a)
		}
	}
	return dst
}

func mul64(a, b uint64) (uint64, uint64) { return bits.Mul64(a, b) }

func div128(hi, lo, d uint64) (uint64, uint64) { return bits.Div64(hi, lo, d) }
