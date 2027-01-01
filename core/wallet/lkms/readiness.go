// SPDX-License-Identifier: MIT

package lkms

import "sort"

// Group lifecycle values.
const (
	GroupAwaitingFunding  = "awaiting_funding"
	GroupAwaitingMaturity = "awaiting_maturity"
	GroupAwaitingCoinbase = "awaiting_coinbase_maturity"
	GroupReady            = "ready"
	GroupPartial          = "partially_released"
	GroupCompleted        = "completed"
	GroupConflicted       = "conflicted"
	GroupReorgPending     = "reorg_pending"
	GroupCancelled        = "cancelled"
)

// Batch status values.
const (
	BatchAwaitingFunding  = "awaiting_funding"
	BatchAwaitingMaturity = "awaiting_maturity"
	BatchAwaitingCoinbase = "awaiting_coinbase_maturity"
	BatchReady            = "ready"
	BatchBroadcast        = "broadcast"
	BatchConfirmed        = "confirmed"
	BatchConflicted       = "conflicted"
	BatchInvalid          = "invalid_template"
	BatchFeeBlocked       = "fee_blocked"
	BatchReorgPending     = "reorg_pending"
)

// Blocking reason codes, in the order they are listed.
const (
	BlockNotSynced       = "not_synced"
	BlockScanIncomplete  = "scan_incomplete"
	BlockPruned          = "pruned_history"
	BlockPubKeyUnknown   = "pubkey_unknown"
	BlockCoverageIncompl = "coverage_incomplete"
	BlockCoverageUnknown = "coverage_unknown"
	BlockNoGroup         = "no_group"
	BlockCancelled       = "cancelled"
	BlockConflicted      = "conflicted"
	BlockReorgPending    = "reorg_pending"
	BlockNothing         = "nothing_to_release"
	BlockUnfunded        = "batch_unfunded"
	BlockFundingImmature = "funding_immature"
	BlockActivation      = "activation_not_reached"
	BlockCoinbase        = "coinbase_immature"
	BlockInputNotOlder   = "input_not_older"
	BlockTemplate        = "template_missing"
	BlockSigning         = "signing_capacity"
	BlockFee             = "fee_limit"
)

// Funding states.
const (
	FundingUnspent     = "unspent"
	FundingSpentSweep  = "spent_sweep"
	FundingSpentRefund = "spent_refund"
)

// FundingState is one commitment output of a batch.
type FundingState struct {
	Txid   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Amount int64  `json:"amount"`
	// Height 0 is unconfirmed.
	Height         int64 `json:"height"`
	Coinbase       bool  `json:"-"`
	MaturityHeight int64 `json:"maturity_height"`
	RefundHeight   int64 `json:"refund_height"`
	// Status is the display status from listpstbrecords.
	Status string `json:"status"`
	// Chosen is set by the wallet on the funding it picked.
	Chosen bool `json:"chosen"`
	// Unspent is true while the output is in the UTXO set of the tip.
	Unspent bool `json:"-"`
	// UserChosen marks the funding the user picked for this batch.
	UserChosen   bool `json:"-"`
	HasSignature bool `json:"-"`
}

// Outpoint returns "txid:vout".
func (f FundingState) Outpoint() string { return Outpoint{f.Txid, f.Vout}.String() }

// BatchState is what the wallet knows about one batch now.
type BatchState struct {
	BatchID   string
	PlanID    string
	Outpoints []Outpoint
	Fundings  []FundingState
	// OutputValue and LegacyTotal give the fee of the chosen funding.
	OutputValue      int64
	LegacyTotal      int64
	TemplateValid    bool
	LegacyConflicted bool // a legacy coin was spent by another transaction
	// LegacyMinBirth and LegacyMaxBirth are the lowest and highest
	// confirmation heights of the legacy coins (0 = unconfirmed).
	LegacyMinBirth   int64
	LegacyMaxBirth   int64
	ImmatureCoinbase bool // a legacy coinbase coin is not mature for tip+1
	SweepBroadcast   bool // the sweep is in the mempool
	SweepConfirmed   bool
	SweepConflicted  bool
	WasReleased      bool // the wallet broadcast this sweep before
	// Fee is an extra Go fee check of the chosen funding (wallet max fee,
	// unexpected fee). When set and not OK the batch has fee_limit.
	Fee *FeeCheck
}

// ReadinessInput holds every fact for coordinated readiness.
type ReadinessInput struct {
	Tip              int64
	Synced           bool
	ScanComplete     bool
	Pruned           bool
	PubKeyUnknown    bool
	Coverage         string
	ActivationHeight int64
	CommitHeight     int64
	Cancelled        bool
	ReorgPending     bool
	// MaxFee is the user's max fee per batch (0 = none).
	MaxFee  int64
	Batches []BatchState
	// Stateful capacity: checked only when the batches were sized for
	// stateful signatures (otherwise the wallet can sign statelessly).
	Stateful          bool
	SizedForStateful  bool
	StatefulRemaining int64
	// NoSigner: the wallet cannot sign the release (migration key not in
	// this wallet). Reported as signing_capacity.
	NoSigner bool
}

// BatchResult is the decision for one batch.
type BatchResult struct {
	PlanID   string
	Status   string
	Chosen   int // index in Fundings, -1 if none
	Released bool
	Funded   bool
	Mature   bool
	Ready    bool
	Fee      *int64
	// the facts behind the reasons
	activation, coinbase, notOlder, template, conflict, feeOver bool
	Details                                                     []string
}

// Readiness is the result for a group.
type Readiness struct {
	GroupStatus     string
	ReleaseReady    bool
	BlockingReasons []string
	Batches         []BatchResult
	TotalBatches    int
	FundedBatches   int
	MatureBatches   int
	ReadyBatches    int
	// Releasable lists the batches to broadcast now: every ready batch,
	// only when release is ready.
	Releasable []int
}

func usableFunding(f FundingState, b BatchState, commitHeight int64) bool {
	return f.Unspent && f.Height > 0 && f.Height >= commitHeight && f.Amount > 0
}

func olderThan(b BatchState, f FundingState) bool {
	return len(b.Outpoints) == 0 || (b.LegacyMinBirth > 0 && b.LegacyMaxBirth < f.Height)
}

// FundingMature reports whether a funding can be swept in block tip+1.
func FundingMature(f FundingState, tip, activation int64) bool {
	return tip+1 >= max(activation, f.MaturityHeight)
}

// ChooseFunding picks the funding to sweep with. Usable: unspent,
// confirmed at or after the commitment height, and every legacy coin of
// the batch confirmed below it. Then the user's choice if usable, else
// the oldest ready one, else the oldest usable one; ties by height then
// outpoint. It returns -1 if none.
func ChooseFunding(b BatchState, tip, commitHeight, activation int64) int {
	var usable []int
	for i, f := range b.Fundings {
		if usableFunding(f, b, commitHeight) && olderThan(b, f) {
			usable = append(usable, i)
		}
	}
	sort.SliceStable(usable, func(x, y int) bool {
		a, c := b.Fundings[usable[x]], b.Fundings[usable[y]]
		if a.Height != c.Height {
			return a.Height < c.Height
		}
		if a.Txid != c.Txid {
			return a.Txid < c.Txid
		}
		return a.Vout < c.Vout
	})
	for _, i := range usable {
		if b.Fundings[i].UserChosen {
			return i
		}
	}
	for _, i := range usable {
		if FundingMature(b.Fundings[i], tip, activation) {
			return i
		}
	}
	if len(usable) > 0 {
		return usable[0]
	}
	return -1
}

func batchResult(b BatchState, in ReadinessInput) BatchResult {
	r := BatchResult{PlanID: b.PlanID, Chosen: ChooseFunding(b, in.Tip, in.CommitHeight, in.ActivationHeight)}
	next := in.Tip + 1
	r.Released = b.SweepBroadcast || b.SweepConfirmed
	mature := false
	if r.Chosen >= 0 {
		f := b.Fundings[r.Chosen]
		mature = FundingMature(f, in.Tip, in.ActivationHeight)
		fee := b.LegacyTotal + f.Amount - b.OutputValue
		r.Fee = &fee
		r.feeOver = in.MaxFee > 0 && fee > in.MaxFee
		if b.Fee != nil && !b.Fee.OK {
			r.feeOver = true
			r.Details = append(r.Details, b.Fee.Reason)
		}
	}
	r.Funded = r.Released || r.Chosen >= 0
	r.Mature = r.Released || mature
	r.activation = next >= in.ActivationHeight
	r.coinbase = b.ImmatureCoinbase
	if r.Chosen < 0 {
		for _, f := range b.Fundings {
			if usableFunding(f, b, in.CommitHeight) && !olderThan(b, f) {
				r.notOlder = true
			}
		}
	}
	r.template = b.TemplateValid
	r.conflict = b.SweepConflicted || (b.LegacyConflicted && !b.SweepConfirmed)
	r.Ready = !r.Released && !r.conflict && r.Funded && mature && r.activation && !r.coinbase && r.template && !r.feeOver
	switch {
	case b.SweepConfirmed:
		r.Status = BatchConfirmed
	case b.SweepBroadcast:
		r.Status = BatchBroadcast
	case r.conflict:
		r.Status = BatchConflicted
	case b.WasReleased:
		r.Status = BatchReorgPending
	case !r.template:
		r.Status = BatchInvalid
	case !r.Funded:
		r.Status = BatchAwaitingFunding
	case !mature || !r.activation:
		r.Status = BatchAwaitingMaturity
	case r.coinbase:
		r.Status = BatchAwaitingCoinbase
	case r.feeOver:
		r.Status = BatchFeeBlocked
	default:
		r.Status = BatchReady
	}
	return r
}

// GlobalReasons are the reasons that do not depend on a group: sync,
// scan, pruning, unknown public keys and coverage.
func GlobalReasons(synced, scanComplete, pruned, pubKeyUnknown bool, coverage string) []string {
	out := []string{}
	if !synced {
		out = append(out, BlockNotSynced)
	}
	if !scanComplete {
		out = append(out, BlockScanIncomplete)
	}
	if pruned {
		out = append(out, BlockPruned)
	}
	if pubKeyUnknown {
		out = append(out, BlockPubKeyUnknown)
	}
	switch coverage {
	case CoverageIncomplete:
		out = append(out, BlockCoverageIncompl)
	case CoverageUnknown:
		out = append(out, BlockCoverageUnknown)
	}
	return out
}

// Evaluate decides the group status and whether release may run. The
// rules and the order of the reasons are those of the shared fixture
// (wallet-vectors/pstb-coverage.json, "rules"). group_status is the
// lifecycle word only: a ready group can still be blocked, and release
// needs release_ready (an empty blocking list).
func Evaluate(in ReadinessInput) Readiness {
	out := Readiness{TotalBatches: len(in.Batches)}
	reasons := GlobalReasons(in.Synced, in.ScanComplete, in.Pruned, in.PubKeyUnknown, in.Coverage)
	allConfirmed, anyReleased, anyConflict, anyReorg := true, false, false, in.ReorgPending
	var remaining []BatchResult
	for _, b := range in.Batches {
		r := batchResult(b, in)
		out.Batches = append(out.Batches, r)
		if r.Funded {
			out.FundedBatches++
		}
		if r.Mature {
			out.MatureBatches++
		}
		if r.Ready {
			out.ReadyBatches++
		}
		allConfirmed = allConfirmed && b.SweepConfirmed
		anyReleased = anyReleased || r.Released
		anyConflict = anyConflict || r.conflict
		anyReorg = anyReorg || (b.WasReleased && !r.Released && !r.conflict)
		if !r.Released {
			remaining = append(remaining, r)
		}
	}
	anyRem := func(f func(BatchResult) bool) bool {
		for _, r := range remaining {
			if f(r) {
				return true
			}
		}
		return false
	}
	switch {
	case in.Cancelled:
		out.GroupStatus = GroupCancelled
	case allConfirmed:
		out.GroupStatus = GroupCompleted
	case anyConflict:
		out.GroupStatus = GroupConflicted
	case anyReorg:
		out.GroupStatus = GroupReorgPending
	case anyReleased:
		out.GroupStatus = GroupPartial
	case in.Coverage == CoverageIncomplete || anyRem(func(r BatchResult) bool { return !r.Funded }):
		out.GroupStatus = GroupAwaitingFunding
	case anyRem(func(r BatchResult) bool { return !r.Mature || !r.activation }):
		out.GroupStatus = GroupAwaitingMaturity
	case anyRem(func(r BatchResult) bool { return r.coinbase }):
		out.GroupStatus = GroupAwaitingCoinbase
	case in.Coverage == CoverageUnknown:
		out.GroupStatus = GroupAwaitingMaturity
	default:
		out.GroupStatus = GroupReady
	}
	add := func(cond bool, code string) {
		if cond {
			reasons = append(reasons, code)
		}
	}
	add(in.Cancelled, BlockCancelled)
	add(anyConflict, BlockConflicted)
	add(anyReorg, BlockReorgPending)
	add(len(remaining) == 0, BlockNothing)
	add(anyRem(func(r BatchResult) bool { return !r.Funded }), BlockUnfunded)
	add(anyRem(func(r BatchResult) bool { return r.Funded && !r.Mature }), BlockFundingImmature)
	add(anyRem(func(r BatchResult) bool { return !r.activation }), BlockActivation)
	add(anyRem(func(r BatchResult) bool { return r.coinbase }), BlockCoinbase)
	add(anyRem(func(r BatchResult) bool { return r.notOlder }), BlockInputNotOlder)
	add(anyRem(func(r BatchResult) bool { return !r.template }), BlockTemplate)
	add(in.NoSigner && len(remaining) > 0 ||
		in.Stateful && in.SizedForStateful && in.StatefulRemaining < int64(len(remaining)), BlockSigning)
	add(anyRem(func(r BatchResult) bool { return r.feeOver }), BlockFee)
	out.BlockingReasons = reasons
	out.ReleaseReady = len(reasons) == 0
	if out.ReleaseReady {
		for i, r := range out.Batches {
			if r.Ready {
				out.Releasable = append(out.Releasable, i)
			}
		}
	}
	return out
}

// Summary is the summary object of getlegacymigrationinfo, inspect and
// group results. GroupStatus is nil without a group.
type Summary struct {
	LegacyKeyCount  int      `json:"legacy_key_count"`
	TotalUTXOs      int      `json:"total_utxos"`
	CoveredUTXOs    int      `json:"covered_utxos"`
	UncoveredUTXOs  int      `json:"uncovered_utxos"`
	ExposureStatus  string   `json:"exposure_status"`
	CoverageStatus  string   `json:"coverage_status"`
	CoveragePercent int64    `json:"coverage_percent"`
	TotalBatches    int      `json:"total_batches"`
	FundedBatches   int      `json:"funded_batches"`
	MatureBatches   int      `json:"mature_batches"`
	ReadyBatches    int      `json:"ready_batches"`
	GroupStatus     *string  `json:"group_status"`
	ReleaseReady    bool     `json:"release_ready"`
	BlockingReasons []string `json:"blocking_reasons"`
}

// Summarize builds the summary. Without a group (r nil) the reasons end
// with no_group and release is never ready.
func Summarize(rep Report, f Facts, r *Readiness) Summary {
	s := Summary{LegacyKeyCount: len(rep.Keys), TotalUTXOs: rep.TotalUTXOs, CoveredUTXOs: rep.CoveredUTXOs, UncoveredUTXOs: rep.UncoveredUTXOs,
		ExposureStatus: rep.ExposureStatus, CoverageStatus: rep.CoverageStatus, CoveragePercent: rep.CoveragePercent()}
	if r == nil {
		s.BlockingReasons = append(GlobalReasons(f.Synced, f.ScanComplete, f.Pruned, rep.HasUnknownPubKey(), rep.CoverageStatus), BlockNoGroup)
		return s
	}
	st := r.GroupStatus
	s.GroupStatus = &st
	s.TotalBatches, s.FundedBatches, s.MatureBatches, s.ReadyBatches = r.TotalBatches, r.FundedBatches, r.MatureBatches, r.ReadyBatches
	s.ReleaseReady = r.ReleaseReady
	s.BlockingReasons = append([]string{}, r.BlockingReasons...)
	return s
}

// HasUnknownPubKey reports an address-only key in the report.
func (r Report) HasUnknownPubKey() bool {
	for _, k := range r.Keys {
		if len(k.KeyID) > 5 && k.KeyID[:5] == "addr:" {
			return true
		}
	}
	return false
}
