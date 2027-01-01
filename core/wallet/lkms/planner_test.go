// SPDX-License-Identifier: MIT

package lkms

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"

	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
)

func synthCands(n int, seed int64) []Candidate {
	r := rand.New(rand.NewSource(seed))
	out := make([]Candidate, n)
	for i := range out {
		out[i] = Candidate{Outpoint: Outpoint{Txid: fmt.Sprintf("%064x", r.Uint64()), Vout: uint32(r.Intn(4))}, Value: 1 + r.Int63n(1e10),
			Height: 1 + r.Int63n(5000), Uncompressed: r.Intn(10) == 0}
	}
	return out
}

// checkPlan verifies the partition and every limit with the real
// functions on the full synthetic sweep.
func checkPlan(t *testing.T, cands []Candidate, batches []PlannedBatch, p PlanParams) {
	t.Helper()
	p = p.withDefaults()
	seen := map[Outpoint]int{}
	form := map[Outpoint]bool{}
	for _, c := range cands {
		form[c.Outpoint] = c.Uncompressed
	}
	var lastKey Candidate
	first := true
	for bi, b := range batches {
		if b.Index != bi {
			t.Fatalf("batch %d has index %d", bi, b.Index)
		}
		forms := make([]bool, len(b.Outpoints))
		for i, o := range b.Outpoints {
			seen[o]++
			forms[i] = form[o]
		}
		tx := SyntheticSweep(forms, p.SigSize)
		w, err := consensus.TransactionWeight(tx)
		if err != nil || w != b.Weight || w >= p.MaxWeight {
			t.Fatalf("batch %d weight %d (reported %d) err %v", bi, w, b.Weight, err)
		}
		q, rest, _ := pstb.SweepCost(tx, tx.Vin[len(tx.Vin)-1].Witness[0])
		if q+rest != b.Cost || q+rest > p.MaxTxCost || q > p.MaxInputCost {
			t.Fatalf("batch %d cost %d", bi, q+rest)
		}
		if int64(consensus.GetLegacySigOpCount(tx))*4 > p.MaxSigOpsCost {
			t.Fatal("sigops")
		}
		// Greedy: the next coin would not have fit.
		if bi+1 < len(batches) {
			next := append(append([]bool(nil), forms...), form[batches[bi+1].Outpoints[0]])
			w2, _ := consensus.TransactionWeight(SyntheticSweep(next, p.SigSize))
			fitsCount := p.MaxInputs == 0 || len(next) <= p.MaxInputs
			if w2 < p.MaxWeight && p.Q+int64(len(next)) <= p.MaxTxCost && fitsCount {
				t.Fatalf("batch %d closed early", bi)
			}
		}
		_ = lastKey
		_ = first
	}
	if len(seen) != len(cands) {
		t.Fatalf("%d coins planned, want %d", len(seen), len(cands))
	}
	for o, n := range seen {
		if n != 1 {
			t.Fatalf("coin %s in %d batches", o, n)
		}
	}
}

func TestPlanBatchesSizes(t *testing.T) {
	sizes := []int{1, 10, 100, 1_000, 5_000, 10_000, 50_000, 100_000}
	if testing.Short() {
		sizes = sizes[:6]
	}
	for _, n := range sizes {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			cands := synthCands(n, int64(n))
			b, err := PlanBatches(cands, PlanParams{})
			if err != nil {
				t.Fatal(err)
			}
			checkPlan(t, cands, b, PlanParams{})
			// Deterministic and independent of the input order.
			shuffled := append([]Candidate(nil), cands...)
			rand.New(rand.NewSource(1)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
			b2, err := PlanBatches(shuffled, PlanParams{})
			if err != nil || !reflect.DeepEqual(b, b2) {
				t.Fatal("plan depends on input order")
			}
			t.Logf("%d coins -> %d batches, first batch %d inputs, weight %d", n, len(b), len(b[0].Outpoints), b[0].Weight)
		})
	}
}

func TestPlanBatchesOrderAndLimits(t *testing.T) {
	cands := []Candidate{
		{Outpoint: op(3, 0), Height: 2, Value: 1},
		{Outpoint: op(1, 1), Height: 2, Value: 1},
		{Outpoint: op(1, 0), Height: 2, Value: 1},
		{Outpoint: op(9, 0), Height: 1, Value: 1},
	}
	b, err := PlanBatches(cands, PlanParams{MaxInputs: 2})
	if err != nil || len(b) != 2 {
		t.Fatal(err, b)
	}
	want := [][]Outpoint{{op(9, 0), op(1, 0)}, {op(1, 1), op(3, 0)}}
	if !reflect.DeepEqual(b[0].Outpoints, want[0]) || !reflect.DeepEqual(b[1].Outpoints, want[1]) {
		t.Fatal("order (height, txid, vout)", b)
	}
	if b[0].LegacyTotal != 2 || b[0].EstFee <= 0 || b[0].VSize != (b[0].Weight+3)/4 {
		t.Fatalf("%+v", b[0])
	}
	// The verification budget binds when the weight limit is lifted.
	many := synthCands(500, 3)
	b, err = PlanBatches(many, PlanParams{MaxWeight: 1 << 40, MaxTxCost: p2mr.CostSHRINCSStateless + 100})
	if err != nil || len(b) != 5 || len(b[0].Outpoints) != 100 {
		t.Fatalf("budget: %v %d", err, len(b))
	}
	// A stateful release signature is smaller: more coins per batch.
	stateless, _ := PlanBatches(synthCands(3000, 4), PlanParams{})
	stateful, _ := PlanBatches(synthCands(3000, 4), PlanParams{SigSize: shrincs.SignatureSize(0), Q: p2mr.CostSHRINCSStateful})
	if len(stateful[0].Outpoints) <= len(stateless[0].Outpoints) {
		t.Fatal("stateful batches should hold more coins")
	}
	// Uncompressed keys have longer scriptSigs: fewer coins per batch.
	unc := synthCands(2000, 5)
	for i := range unc {
		unc[i].Uncompressed = true
	}
	bu, _ := PlanBatches(unc, PlanParams{})
	if len(bu[0].Outpoints) >= len(stateless[0].Outpoints) {
		t.Fatal("uncompressed batches should hold fewer coins")
	}
	checkPlan(t, unc, bu, PlanParams{})
	// Errors: duplicate coin, bad value, nothing fits.
	if _, err := PlanBatches([]Candidate{{Outpoint: op(1, 0)}, {Outpoint: op(1, 0)}}, PlanParams{}); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err := PlanBatches([]Candidate{{Outpoint: op(1, 0), Value: -1}}, PlanParams{}); err == nil {
		t.Fatal("negative value accepted")
	}
	if _, err := PlanBatches([]Candidate{{Outpoint: op(1, 0)}}, PlanParams{MaxWeight: 100}); err == nil {
		t.Fatal("impossible batch accepted")
	}
	if b, err := PlanBatches(nil, PlanParams{}); err != nil || len(b) != 0 {
		t.Fatal("empty plan")
	}
}

// The weight prediction agrees with the real function across the
// compact-size boundary at 253 inputs.
func TestSizerMatchesRealWeight(t *testing.T) {
	sz, err := newSizer(shrincs.StatelessSignatureSize)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 2, 251, 252, 253, 254, 600} {
		for _, nu := range []int{0, 1, n / 3} {
			forms := make([]bool, n)
			for i := 0; i < nu && i < n; i++ {
				forms[i] = true
			}
			w, _ := consensus.TransactionWeight(SyntheticSweep(forms, shrincs.StatelessSignatureSize))
			nc := n - min(nu, n)
			if got := sz.weight(nc, min(nu, n)); got != w {
				t.Fatalf("n=%d nu=%d predicted %d real %d", n, nu, got, w)
			}
		}
	}
}

func BenchmarkPlanBatches(b *testing.B) {
	for _, n := range []int{1, 10, 100, 1_000, 5_000, 10_000, 50_000, 100_000} {
		cands := synthCands(n, int64(n))
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := PlanBatches(cands, PlanParams{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
