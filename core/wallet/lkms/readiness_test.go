// SPDX-License-Identifier: MIT

package lkms

import (
	"reflect"
	"strings"
	"testing"
)

// P2MR 98, commitment 99, activation 110, N = 10 (like the rpc tests).
func readyBatch(id string, fundHeight int64) BatchState {
	return BatchState{BatchID: id, PlanID: "plan-" + id, Outpoints: []Outpoint{op(int(id[0]), 0)}, TemplateValid: true, LegacyMinBirth: 5, LegacyMaxBirth: 5,
		LegacyTotal: 5000, OutputValue: 5000,
		Fundings: []FundingState{{Txid: "f" + id, Amount: 1000, Height: fundHeight, MaturityHeight: fundHeight + 10, Unspent: true, HasSignature: true}}}
}

func readyInput(batches ...BatchState) ReadinessInput {
	return ReadinessInput{Tip: 130, Synced: true, ScanComplete: true, Coverage: CoverageComplete, ActivationHeight: 110, CommitHeight: 99, Batches: batches}
}

func TestReadinessAllTrue(t *testing.T) {
	r := Evaluate(readyInput(readyBatch("a", 100), readyBatch("b", 101)))
	if !r.ReleaseReady || r.GroupStatus != GroupReady || r.ReadyBatches != 2 || len(r.Releasable) != 2 || len(r.BlockingReasons) != 0 {
		t.Fatalf("%+v", r)
	}
	if *r.Batches[0].Fee != 1000 {
		t.Fatal("fee = legacy + funding - output")
	}
}

// Each condition alone blocks release, with its code and status.
func TestReadinessEachConditionBlocks(t *testing.T) {
	cases := map[string]struct {
		mod    func(*ReadinessInput)
		status string
		codes  []string
	}{
		"not synced":          {func(in *ReadinessInput) { in.Synced = false }, GroupReady, []string{BlockNotSynced}},
		"scan incomplete":     {func(in *ReadinessInput) { in.ScanComplete = false }, GroupReady, []string{BlockScanIncomplete}},
		"pruned":              {func(in *ReadinessInput) { in.Pruned = true }, GroupReady, []string{BlockPruned}},
		"coverage incomplete": {func(in *ReadinessInput) { in.Coverage = CoverageIncomplete }, GroupAwaitingFunding, []string{BlockCoverageIncompl}},
		"coverage unknown":    {func(in *ReadinessInput) { in.Coverage = CoverageUnknown }, GroupAwaitingMaturity, []string{BlockCoverageUnknown}},
		"no funding":          {func(in *ReadinessInput) { in.Batches[1].Fundings = nil }, GroupAwaitingFunding, []string{BlockUnfunded}},
		"funding spent":       {func(in *ReadinessInput) { in.Batches[1].Fundings[0].Unspent = false }, GroupAwaitingFunding, []string{BlockUnfunded}},
		"funding unconfirmed": {func(in *ReadinessInput) { in.Batches[1].Fundings[0].Height = 0 }, GroupAwaitingFunding, []string{BlockUnfunded}},
		"funding immature":    {func(in *ReadinessInput) { in.Batches[1].Fundings[0].MaturityHeight = 140 }, GroupAwaitingMaturity, []string{BlockFundingImmature}},
		"before activation":   {func(in *ReadinessInput) { in.Tip = 105 }, GroupAwaitingMaturity, []string{BlockFundingImmature, BlockActivation}},
		"immature coinbase":   {func(in *ReadinessInput) { in.Batches[0].ImmatureCoinbase = true }, GroupAwaitingCoinbase, []string{BlockCoinbase}},
		"legacy not older":    {func(in *ReadinessInput) { in.Batches[0].LegacyMaxBirth = 100 }, GroupAwaitingFunding, []string{BlockUnfunded, BlockInputNotOlder}},
		"funded before H_C":   {func(in *ReadinessInput) { in.Batches[0].Fundings[0].Height = 98 }, GroupAwaitingFunding, []string{BlockUnfunded}},
		"template missing":    {func(in *ReadinessInput) { in.Batches[0].TemplateValid = false }, GroupReady, []string{BlockTemplate}},
		"capacity":            {func(in *ReadinessInput) { in.Stateful, in.SizedForStateful, in.StatefulRemaining = true, true, 1 }, GroupReady, []string{BlockSigning}},
		"no signer":           {func(in *ReadinessInput) { in.NoSigner = true }, GroupReady, []string{BlockSigning}},
		"user max fee":        {func(in *ReadinessInput) { in.MaxFee = 999 }, GroupReady, []string{BlockFee}},
		"wallet fee check":    {func(in *ReadinessInput) { in.Batches[0].Fee = &FeeCheck{OK: false, Reason: "fee too high"} }, GroupReady, []string{BlockFee}},
		"conflict":            {func(in *ReadinessInput) { in.Batches[0].LegacyConflicted = true }, GroupConflicted, []string{BlockConflicted}},
		"cancelled":           {func(in *ReadinessInput) { in.Cancelled = true }, GroupCancelled, []string{BlockCancelled}},
		"reorg flag":          {func(in *ReadinessInput) { in.ReorgPending = true }, GroupReorgPending, []string{BlockReorgPending}},
	}
	for name, c := range cases {
		in := readyInput(readyBatch("a", 100), readyBatch("b", 101))
		c.mod(&in)
		r := Evaluate(in)
		if r.ReleaseReady || len(r.Releasable) != 0 {
			t.Errorf("%s: released %+v", name, r)
		}
		if r.GroupStatus != c.status || !reflect.DeepEqual(r.BlockingReasons, c.codes) {
			t.Errorf("%s: %s %v, want %s %v", name, r.GroupStatus, r.BlockingReasons, c.status, c.codes)
		}
	}
	// Capacity is not checked for batches sized for a stateless
	// signature: the wallet can sign statelessly.
	in := readyInput(readyBatch("a", 100), readyBatch("b", 101))
	in.Stateful, in.StatefulRemaining = true, 0
	if r := Evaluate(in); !r.ReleaseReady {
		t.Fatal(r.BlockingReasons)
	}
}

// Funding choice: the user's usable pick, else the oldest ready one,
// else the oldest usable one.
func TestReadinessFundingChoice(t *testing.T) {
	b := readyBatch("a", 100)
	b.Fundings = append(b.Fundings, FundingState{Txid: "late", Amount: 5000, Height: 125, MaturityHeight: 135, Unspent: true})
	r := Evaluate(readyInput(b))
	if !r.ReleaseReady || r.Batches[0].Chosen != 0 {
		t.Fatalf("%+v", r)
	}
	// The user picks the younger one: the group waits for it.
	b.Fundings[1].UserChosen = true
	r = Evaluate(readyInput(b))
	if r.ReleaseReady || r.Batches[0].Chosen != 1 || r.GroupStatus != GroupAwaitingMaturity {
		t.Fatalf("%+v", r)
	}
	// A pick that is not usable is ignored.
	b.Fundings[1].Unspent = false
	if r := Evaluate(readyInput(b)); r.Batches[0].Chosen != 0 {
		t.Fatal("unusable pick")
	}
	// The early one is refunded: the late one is chosen, not mature.
	b.Fundings[1].Unspent, b.Fundings[1].UserChosen, b.Fundings[0].Unspent = true, false, false
	if r := Evaluate(readyInput(b)); r.Batches[0].Chosen != 1 || r.GroupStatus != GroupAwaitingMaturity {
		t.Fatalf("%+v", r)
	}
	// Ties by height then txid.
	x := BatchState{Fundings: []FundingState{{Txid: "b", Height: 100, MaturityHeight: 110, Unspent: true, Amount: 1}, {Txid: "a", Height: 100, MaturityHeight: 110, Unspent: true, Amount: 1}}}
	if ChooseFunding(x, 99, 99, 110) != 1 {
		t.Fatal("txid tie break")
	}
}

func TestReadinessLifecycle(t *testing.T) {
	a, b := readyBatch("a", 100), readyBatch("b", 101)
	a.SweepBroadcast = true
	r := Evaluate(readyInput(a, b))
	if r.GroupStatus != GroupPartial || !r.ReleaseReady || len(r.Releasable) != 1 || r.Releasable[0] != 1 || r.FundedBatches != 2 {
		t.Fatalf("partial: %+v", r)
	}
	// After a partial release another blocker still stops the release.
	b.Fundings[0].MaturityHeight = 150
	if r := Evaluate(readyInput(a, b)); r.ReleaseReady || r.GroupStatus != GroupPartial {
		t.Fatalf("%+v", r)
	}
	a.SweepBroadcast, a.SweepConfirmed = false, true
	b = readyBatch("b", 101)
	b.SweepConfirmed = true
	if r := Evaluate(readyInput(a, b)); r.GroupStatus != GroupCompleted || !reflect.DeepEqual(r.BlockingReasons, []string{BlockNothing}) {
		t.Fatalf("%+v", r)
	}
	// A released sweep that fell out (reorg): reorg_pending.
	a = readyBatch("a", 100)
	a.WasReleased = true
	r = Evaluate(readyInput(a, readyBatch("b", 101)))
	if r.GroupStatus != GroupReorgPending || r.ReleaseReady || r.Batches[0].Status != BatchReorgPending {
		t.Fatalf("reorg: %+v", r)
	}
	if r := Evaluate(readyInput()); r.ReleaseReady || r.GroupStatus != GroupCompleted {
		t.Fatalf("no batches: %+v", r)
	}
	in := readyInput(readyBatch("a", 100))
	in.Coverage, in.Synced = CoverageUnknown, false
	if r := Evaluate(in); r.GroupStatus != GroupAwaitingMaturity || !strings.Contains(strings.Join(r.BlockingReasons, ";"), BlockNotSynced) {
		t.Fatalf("%+v", r)
	}
}

func TestSummarizeWithoutGroup(t *testing.T) {
	k := testKey(t, 30)
	f := baseFacts()
	f.Keys = []Key{k, KeyFromAddress("addr-only", testKey(t, 31).Hashes[0])}
	rep := Coverage(f, Scope{})
	s := Summarize(rep, f, nil)
	if s.GroupStatus != nil || s.ReleaseReady || !reflect.DeepEqual(s.BlockingReasons, []string{BlockPubKeyUnknown, BlockCoverageUnknown, BlockNoGroup}) {
		t.Fatalf("%+v", s)
	}
}

func TestCheckFee(t *testing.T) {
	base := FeeInput{LegacyTotal: 1000_000, Funding: 100_000, Output: 1000_000, VSize: 1500, RelayPerKB: 1000, WalletMaxFee: 1_000_000}
	fc := CheckFee(base)
	if !fc.OK || fc.SweepFee != 100_000 || fc.RelayMinFee != 1500 || fc.NeedsCPFP || fc.Refundable != 100_000 {
		t.Fatalf("%+v", fc)
	}
	// Unexpectedly high fee needs a confirmation.
	hi := base
	hi.Funding = 900_000
	if fc := CheckFee(hi); fc.OK || !fc.NeedsConfirm {
		t.Fatalf("%+v", fc)
	}
	hi.Confirmed = true
	if fc := CheckFee(hi); !fc.OK {
		t.Fatalf("%+v", fc)
	}
	// Wallet and user maximums always apply.
	hi.WalletMaxFee = 800_000
	if fc := CheckFee(hi); fc.OK || !strings.Contains(fc.Reason, "wallet max") {
		t.Fatalf("%+v", fc)
	}
	u := base
	u.UserMaxFee = 50_000
	if fc := CheckFee(u); fc.OK || !strings.Contains(fc.Reason, "user max") {
		t.Fatalf("%+v", fc)
	}
	// Below the relay floor: allowed, needs CPFP.
	low := base
	low.Funding = 1000
	if fc := CheckFee(low); !fc.OK || !fc.NeedsCPFP {
		t.Fatalf("%+v", fc)
	}
	// A larger output than the legacy total makes the commitment pay.
	neg := base
	neg.Output = 1200_000
	if fc := CheckFee(neg); fc.OK || fc.SweepFee >= 0 {
		t.Fatalf("%+v", fc)
	}
	if fc := CheckFee(FeeInput{VSize: 10}); fc.OK {
		t.Fatal("zero funding")
	}
}
