// SPDX-License-Identifier: MIT

package lkms

import (
	"errors"
	"fmt"
	"sort"

	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Candidate is one coin to place in a batch.
type Candidate struct {
	Outpoint
	Value  int64
	Height int64
	// Uncompressed is set when the coin pays HASH160 of the 65-byte key:
	// its scriptSig carries the longer public key.
	Uncompressed bool
}

// PlanParams are the limits for one migration key. Zero fields take the
// node defaults (see DefaultPlanParams).
type PlanParams struct {
	// SigSize is the release signature size used for the size limits.
	// The default is the stateless size: the wallet may fall back to a
	// stateless signature, so every batch must fit that case.
	SigSize int
	// Q is the verification cost of the release signature. The default
	// is the stateless cost, for the same reason (Go createpstbrecord
	// also checks the stateless cost).
	Q int64
	// MaxWeight is the exclusive standard weight bound.
	MaxWeight int
	// MaxTxCost and MaxInputCost are the P2MR verification-budget limits.
	MaxTxCost, MaxInputCost int64
	// MaxSigOpsCost is the standard sigop cost limit.
	MaxSigOpsCost int64
	// MaxInputs optionally caps the legacy inputs per batch (0 = none).
	MaxInputs int
	// FeeRatePerKB prices EstFee (koinu per 1000 vbytes).
	FeeRatePerKB uint64
	// MinCommitment and Dust are the floors of EstFee: the commitment
	// must pay at least MinCommitment, and enough for a refund fee plus a
	// relayable (Dust) refund output.
	MinCommitment, Dust int64
}

// DefaultPlanParams uses the existing consensus and policy values.
func DefaultPlanParams() PlanParams {
	return PlanParams{
		SigSize:       shrincs.StatelessSignatureSize,
		Q:             p2mr.CostSHRINCSStateless,
		MaxWeight:     consensus.MaxStandardTxWeight,
		MaxTxCost:     p2mr.MaxTxCost,
		MaxInputCost:  p2mr.MaxInputCost,
		MaxSigOpsCost: consensus.MaxStandardTxSigopsCost,
		FeeRatePerKB:  consensus.MinRelayTxFeePerKB(),
		MinCommitment: consensus.SoftDustLimitKoinu(),
		Dust:          consensus.SoftDustLimitKoinu(),
	}
}

func (p PlanParams) withDefaults() PlanParams {
	d := DefaultPlanParams()
	if p.SigSize <= 0 {
		p.SigSize = d.SigSize
	}
	if p.Q <= 0 {
		p.Q = d.Q
	}
	if p.MaxWeight <= 0 {
		p.MaxWeight = d.MaxWeight
	}
	if p.MaxTxCost <= 0 {
		p.MaxTxCost = d.MaxTxCost
	}
	if p.MaxInputCost <= 0 {
		p.MaxInputCost = d.MaxInputCost
	}
	if p.MaxSigOpsCost <= 0 {
		p.MaxSigOpsCost = d.MaxSigOpsCost
	}
	if p.FeeRatePerKB == 0 {
		p.FeeRatePerKB = d.FeeRatePerKB
	}
	if p.MinCommitment <= 0 {
		p.MinCommitment = d.MinCommitment
	}
	if p.Dust <= 0 {
		p.Dust = d.Dust
	}
	return p
}

// PlannedBatch is one batch of the plan.
type PlannedBatch struct {
	Index       int        `json:"index"`
	Outpoints   []Outpoint `json:"outpoints"`
	LegacyTotal int64      `json:"legacy_total"`
	Weight      int        `json:"weight"`
	VSize       int        `json:"vsize"`
	Cost        int64      `json:"cost"`
	SigOpsCost  int64      `json:"sigops_cost"`
	EstFee      int64      `json:"est_fee"`
}

// Worst-case legacy scriptSig: a 72-byte DER signature plus the 0x81
// byte (73 bytes, one push) and the public key.
const maxDERWithHashType = 73

var (
	sigPush  = append([]byte{maxDERWithHashType}, make([]byte, maxDERWithHashType)...)
	compPush = append([]byte{33, 0x02}, make([]byte, 32)...)
	uncPush  = append([]byte{65, 0x04}, make([]byte, 64)...)
)

func legacyScript(uncompressed bool) []byte {
	s := append([]byte(nil), sigPush...)
	if uncompressed {
		return append(s, uncPush...)
	}
	return append(s, compPush...)
}

// SyntheticSweep builds a worst-case sweep for the given legacy forms:
// same shape, sizes and cost as the real sweep. Only for measuring.
func SyntheticSweep(forms []bool, sigSize int) *wire.Tx {
	tx := &wire.Tx{Version: 2, LockTime: 1}
	sc, su := legacyScript(false), legacyScript(true)
	for i, unc := range forms {
		s := sc
		if unc {
			s = su
		}
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: [32]byte{1, byte(i), byte(i >> 8), byte(i >> 16)}, PrevIdx: uint32(i), Script: s, Sequence: pstb.LegacySequence})
	}
	sig := make([]byte, sigSize)
	sig[0] = shrincs.StatelessIndicator
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: [32]byte{2}, Sequence: 10,
		Witness: [][]byte{sig, make([]byte, 80), {pstb.Control}}})
	tx.Vout = []wire.TxOut{{Value: 1, PkScript: p2mr.ScriptPubKey([32]byte{})}}
	return tx
}

func compactLen(n int) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	default:
		return 5
	}
}

// sizer predicts the weight with the real weight function, calibrated on
// small sweeps. Every finished batch is checked again on the full sweep.
type sizer struct {
	w1c, c4, u4 int
}

func newSizer(sigSize int) (sizer, error) {
	w := func(forms ...bool) (int, error) { return consensus.TransactionWeight(SyntheticSweep(forms, sigSize)) }
	w1c, e1 := w(false)
	w2c, e2 := w(false, false)
	w1c1u, e3 := w(false, true)
	if e1 != nil || e2 != nil || e3 != nil {
		return sizer{}, errors.New("lkms: cannot measure the sweep size")
	}
	return sizer{w1c: w1c, c4: w2c - w1c, u4: w1c1u - w1c}, nil
}

// weight of a sweep with nc compressed and nu uncompressed legacy inputs.
func (s sizer) weight(nc, nu int) int {
	return s.w1c + (nc-1)*s.c4 + nu*s.u4 + 4*(compactLen(nc+nu+1)-compactLen(2))
}

// PlanBatches splits the candidates into batches. Order is (height, txid,
// vout) ascending, and each batch is filled greedily while every limit
// holds: standard weight, the P2MR verification budget (per input and per
// transaction) and the standard sigop cost. The result does not depend on
// the input order. Every candidate is in exactly one batch.
func PlanBatches(cands []Candidate, p PlanParams) ([]PlannedBatch, error) {
	p = p.withDefaults()
	sorted := append([]Candidate(nil), cands...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Height != sorted[j].Height {
			return sorted[i].Height < sorted[j].Height
		}
		return sorted[i].Outpoint.Less(sorted[j].Outpoint)
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Outpoint == sorted[i-1].Outpoint {
			return nil, fmt.Errorf("lkms: duplicate coin %s", sorted[i].Outpoint)
		}
	}
	if p.Q > p.MaxInputCost {
		return nil, errors.New("lkms: the release signature cost exceeds the per-input budget")
	}
	sz, err := newSizer(p.SigSize)
	if err != nil {
		return nil, err
	}
	var out []PlannedBatch
	start, nc, nu := 0, 0, 0
	fits := func(nc, nu int) bool {
		n := nc + nu
		if p.MaxInputs > 0 && n > p.MaxInputs {
			return false
		}
		// cost = Q + n (one chunk per 0x81 preimage, pstb.SweepCost)
		if p.Q+int64(n) > p.MaxTxCost {
			return false
		}
		return sz.weight(nc, nu) < p.MaxWeight
	}
	flush := func(end int) error {
		b, err := finishBatch(sorted[start:end], len(out), p)
		if err != nil {
			return err
		}
		out = append(out, b...)
		return nil
	}
	for i, c := range sorted {
		if c.Value < 0 || c.Value > consensus.MaxMoney {
			return nil, fmt.Errorf("lkms: coin %s value out of range", c.Outpoint)
		}
		a, b := nc, nu
		if c.Uncompressed {
			b++
		} else {
			a++
		}
		if fits(a, b) {
			nc, nu = a, b
			continue
		}
		if i == start {
			return nil, fmt.Errorf("lkms: coin %s does not fit in a sweep", c.Outpoint)
		}
		if err := flush(i); err != nil {
			return nil, err
		}
		start, nc, nu = i, 0, 0
		if c.Uncompressed {
			nu = 1
		} else {
			nc = 1
		}
		if !fits(nc, nu) {
			return nil, fmt.Errorf("lkms: coin %s does not fit in a sweep", c.Outpoint)
		}
	}
	if start < len(sorted) {
		if err := flush(len(sorted)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// finishBatch checks one batch with the real functions on the full
// synthetic sweep. If the prediction was wrong, it splits the batch.
func finishBatch(cs []Candidate, index int, p PlanParams) ([]PlannedBatch, error) {
	forms := make([]bool, len(cs))
	for i, c := range cs {
		forms[i] = c.Uncompressed
	}
	tx := SyntheticSweep(forms, p.SigSize)
	w, err := consensus.TransactionWeight(tx)
	if err != nil {
		return nil, err
	}
	sig := tx.Vin[len(tx.Vin)-1].Witness[0]
	if p.Q == p2mr.CostSHRINCSStateful {
		sig = []byte{0} // any stateful indicator gives Q = 200
	}
	q, rest, err := pstb.SweepCost(tx, sig)
	if err != nil {
		return nil, err
	}
	sigops := int64(consensus.GetLegacySigOpCount(tx)) * consensus.WitnessScaleFactor
	if w >= p.MaxWeight || q+rest > p.MaxTxCost || q > p.MaxInputCost || sigops > p.MaxSigOpsCost || (p.MaxInputs > 0 && len(cs) > p.MaxInputs) {
		if len(cs) == 1 {
			return nil, fmt.Errorf("lkms: coin %s does not fit in a sweep", cs[0].Outpoint)
		}
		a, err := finishBatch(cs[:len(cs)-1], index, p)
		if err != nil {
			return nil, err
		}
		b, err := finishBatch(cs[len(cs)-1:], index+len(a), p)
		return append(a, b...), err
	}
	b := PlannedBatch{Index: index, Weight: w, VSize: (w + 3) / 4, Cost: q + rest, SigOpsCost: sigops}
	for _, c := range cs {
		b.Outpoints = append(b.Outpoints, c.Outpoint)
		b.LegacyTotal += c.Value
	}
	b.EstFee = EstimateCommitment(p, b.VSize)
	return []PlannedBatch{b}, nil
}

// ReleaseWitnessBytes is the serialized witness of the commitment input:
// stack count, release signature, the 80-byte body and the control byte.
func ReleaseWitnessBytes(sigSize int) int {
	return 1 + compactLen(sigSize) + sigSize + 1 + 80 + 1 + 1
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

// EstimateCommitment is the suggested commitment value for a batch:
// max(MinCommitment, sweep fee, refund fee + Dust). The sweep fee is
// ceil(rate * vsize / 1000). The refund spends the commitment alone to
// one 43-byte output: vsize ceil((4*94 + 2 + witness) / 4).
func EstimateCommitment(p PlanParams, vsize int) int64 {
	p = p.withDefaults()
	rate := int64(p.FeeRatePerKB)
	sweep := ceilDiv(rate*int64(vsize), 1000)
	refundVSize := ceilDiv(int64(4*(4+1+41+1+43+4)+2+ReleaseWitnessBytes(p.SigSize)), 4)
	refund := ceilDiv(rate*refundVSize, 1000) + p.Dust
	return max(p.MinCommitment, sweep, refund)
}
