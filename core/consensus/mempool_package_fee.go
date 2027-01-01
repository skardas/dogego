// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"fmt"
	"math"

	"dogego/wire"
)

// Package relay policy (mempool only). Nothing here changes block validity.

// Shared package reject reasons (the same strings as Dogecoin Core).
const (
	PackageReasonNotPSTBPair   = "package-not-pstb-pair"
	PackageReasonTopology      = "package-topology"
	PackageReasonDuplicate     = "package-duplicate"
	PackageReasonTooLarge      = "package-too-large"
	PackageReasonFeeTooLow     = "package-fee-too-low"
	PackageReasonConflict      = "package-conflict"
	PackageReasonMempoolFull   = "package-mempool-full"
	PackageReasonParentInvalid = "parent-invalid"
	PackageReasonChildInvalid  = "child-invalid"
	PackageReasonMissingInputs = "missing-inputs"
	PackageReasonMaxFee        = "max-fee-exceeded"
	PackageReasonAlreadyKnown  = "txn-already-known"
)

// Package limits. The PSTB pair is exactly two transactions; a general
// submitpackage package has at most MaxPackageCount transactions. Both use the
// ancestor size limit (Core DEFAULT_ANCESTOR_SIZE_LIMIT, 101 kvB) for the sum of
// policy sizes.
const (
	MaxPSTBPackageCount = 2
	MaxPackageCount     = 25
	MaxPackageVSize     = 101_000
)

// DefaultBytesPerSigOp matches Core DEFAULT_BYTES_PER_SIGOP.
const DefaultBytesPerSigOp = 20

// PackageError is a package admission failure with a shared reason string.
type PackageError struct {
	Reason string // e.g. "package-fee-too-low" or "parent-invalid:non-final"
	Err    error  // inner error, may be nil
}

func (e *PackageError) Error() string {
	if e.Err == nil {
		return e.Reason
	}
	return e.Reason + ": " + e.Err.Error()
}

func (e *PackageError) Unwrap() error { return e.Err }

func packageErr(reason string, err error) *PackageError {
	return &PackageError{Reason: reason, Err: err}
}

// PackageRejectReason returns the shared reason of a package error, or the
// ordinary mempool reject reason for other errors.
func PackageRejectReason(err error) string {
	var pe *PackageError
	if errors.As(err, &pe) {
		return pe.Reason
	}
	return MempoolRejectReason(err)
}

// CorePolicyVSize is the size Core's AcceptToMemoryPoolWorker prices the fee
// with: CTxMemPoolEntry::GetTxSize() = GetVirtualTransactionSize(weight,
// sigOpCost) = ceil(max(weight, sigOpCost*bytesPerSigOp) / 4). Single-tx
// admission uses the same size (MempoolTxSize).
func CorePolicyVSize(tx *wire.Tx, view PrevOutView) int {
	if tx == nil {
		return 0
	}
	v := MempoolTxSize(tx, view)
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(v)
}

// PackageFeePolicy is the node's fee floor: -minrelaytxfee, -dustlimit and the
// dynamic mempool minimum (Core pool.GetMinFee; 0 when not active).
type PackageFeePolicy struct {
	MinRelayFeePerKB   uint64
	DynamicMinFeePerKB uint64
	SoftDustLimit      int64
}

// NodePackageFeePolicy reads the configured static floor and dust limit and
// takes the pool's current dynamic minimum.
func NodePackageFeePolicy(dynamicPerKB uint64) PackageFeePolicy {
	return PackageFeePolicy{
		MinRelayFeePerKB:   MinRelayTxFeePerKB(),
		DynamicMinFeePerKB: dynamicPerKB,
		SoftDustLimit:      SoftDustLimitKoinu(),
	}
}

// feeForSizeChecked is CFeeRate::GetFee with an overflow guard: floor, and 1
// koinu when the rate is positive and the product rounds to 0.
func feeForSizeChecked(perKB uint64, size int) int64 {
	if perKB == 0 || size <= 0 {
		return 0
	}
	if perKB > uint64(math.MaxInt64)/uint64(size) {
		return MaxMoney
	}
	return FeeForSize(perKB, size)
}

func clampMoney(v int64) int64 {
	if v < 0 || v > MaxMoney {
		return MaxMoney
	}
	return v
}

// DogecoinMinRelayFee is Core GetDogecoinMinRelayFee(tx, size, false) without
// the prioritisetransaction shortcut: minRelayTxFeeRate.GetFee(size) plus
// the soft dust penalty of vout, capped at MAX_MONEY.
func (p PackageFeePolicy) DogecoinMinRelayFee(size int, vout []wire.TxOut) int64 {
	fee := feeForSizeChecked(p.MinRelayFeePerKB, size)
	fee += DogecoinDustFee(vout, p.SoftDustLimit)
	return clampMoney(fee)
}

// StandaloneRequiredFee is the fee one transaction of this policy size must
// pay alone: max(GetDogecoinMinRelayFee, dynamic mempool minimum fee).
func (p PackageFeePolicy) StandaloneRequiredFee(tx *wire.Tx, size int) int64 {
	req := p.DogecoinMinRelayFee(size, tx.Vout)
	if d := feeForSizeChecked(p.DynamicMinFeePerKB, size); d > req {
		req = d
	}
	return req
}

// ErrFeeOutOfRange is returned when values or fees leave MoneyRange.
var ErrFeeOutOfRange = errors.New("bad-txns-fee-outofrange")

// CheckedTxFee is the tx fee with MoneyRange checks on every input, output and sum.
func CheckedTxFee(tx *wire.Tx, view PrevOutView) (int64, error) {
	if tx == nil || view == nil {
		return 0, fmt.Errorf("bad-txns: nil tx or view")
	}
	var in, out int64
	for i := range tx.Vin {
		prev, ok := view.Lookup(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx)
		if !ok {
			return 0, fmt.Errorf("%w (input %d)", ErrMissingPrevout, i)
		}
		if prev.Value < 0 || prev.Value > MaxMoney {
			return 0, fmt.Errorf("bad-txns-inputvalues-outofrange (input %d)", i)
		}
		in += prev.Value
		if in > MaxMoney {
			return 0, fmt.Errorf("bad-txns-inputvalues-outofrange")
		}
	}
	for i, o := range tx.Vout {
		if o.Value < 0 || o.Value > MaxMoney {
			return 0, fmt.Errorf("bad-txns-vout-outofrange (output %d)", i)
		}
		out += o.Value
		if out > MaxMoney {
			return 0, fmt.Errorf("bad-txns-txouttotal-toolarge")
		}
	}
	if in < out {
		return 0, fmt.Errorf("bad-txns-in-belowout")
	}
	return in - out, nil
}

// PackageFees is the fee report of a package: fees, Core policy sizes, the
// required package fee, each tx's standalone floor and the package feerate.
type PackageFees struct {
	Fees          []int64 // per tx
	Sizes         []int   // per tx, CorePolicyVSize
	StandaloneReq []int64 // per tx, StandaloneRequiredFee
	PackageFee    int64
	PackageSize   int
	RequiredFee   int64 // max(DogecoinMinRelayFee(size)+dust of all, dynamic.GetFee(size))
	FeeRatePerKB  int64 // PackageFee*1000/PackageSize, floor
}

// ComputePackageFees prices txs (topologically sorted) as one package. Later
// txs may spend earlier txs' outputs.
func ComputePackageFees(txs []*wire.Tx, view PrevOutView, pol PackageFeePolicy) (PackageFees, error) {
	var r PackageFees
	overlay := &packageOverlayView{}
	var dust int64
	for _, tx := range txs {
		v := PrevOutView(MultiPrevOutView{overlay, view})
		if view == nil {
			v = overlay
		}
		fee, err := CheckedTxFee(tx, v)
		if err != nil {
			return r, err
		}
		size := CorePolicyVSize(tx, v)
		r.Fees = append(r.Fees, fee)
		r.Sizes = append(r.Sizes, size)
		r.StandaloneReq = append(r.StandaloneReq, pol.StandaloneRequiredFee(tx, size))
		r.PackageFee += fee
		if r.PackageFee > MaxMoney {
			return r, ErrFeeOutOfRange
		}
		r.PackageSize += size
		dust += DogecoinDustFee(tx.Vout, pol.SoftDustLimit)
		dust = clampMoney(dust)
		overlay.addTx(tx)
	}
	r.RequiredFee = clampMoney(feeForSizeChecked(pol.MinRelayFeePerKB, r.PackageSize) + dust)
	if d := feeForSizeChecked(pol.DynamicMinFeePerKB, r.PackageSize); d > r.RequiredFee {
		r.RequiredFee = d
	}
	if r.PackageSize > 0 {
		r.FeeRatePerKB = r.PackageFee * 1000 / int64(r.PackageSize)
	}
	return r, nil
}

// CheckPSTBPairFees applies the PSTB package fee rule to [parent, child]:
// package_fee >= required_fee and child_fee >= the child's standalone floor.
func CheckPSTBPairFees(f PackageFees) error {
	if len(f.Fees) != 2 {
		return packageErr(PackageReasonNotPSTBPair, nil)
	}
	if f.Fees[1] < f.StandaloneReq[1] {
		return packageErr(PackageReasonChildInvalid+":"+MempoolRejectReason(ErrMinRelayFee),
			fmt.Errorf("%w: child fee %d < %d", ErrMinRelayFee, f.Fees[1], f.StandaloneReq[1]))
	}
	if f.PackageFee < f.RequiredFee {
		return packageErr(PackageReasonFeeTooLow, fmt.Errorf("package fee %d < %d for %d vbytes", f.PackageFee, f.RequiredFee, f.PackageSize))
	}
	return nil
}
