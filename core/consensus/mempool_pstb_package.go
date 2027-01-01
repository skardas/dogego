// SPDX-License-Identifier: MIT

package consensus

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"

	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/wire"
)

// Restricted PSTB package (DIP-PSTB "Optional CPFP"): exactly [sweep, child],
// where the child spends the sweep's one output. This is the only path that
// lets a transaction below the node's fee floor into the mempool, and only
// together with a child that pays for both. One function serves RPC
// (submitpackage) and P2P relay.

// PackageTx is one decoded package member.
type PackageTx struct {
	Raw []byte
	Tx  *wire.Tx
}

// PackageTxResult is the per-member outcome.
type PackageTxResult struct {
	TxID         string
	WTxID        string
	VSize        int   // CorePolicyVSize
	Fee          int64 // koinu, -1 when unknown
	AlreadyKnown bool  // in the mempool before this call (or confirmed)
	Added        bool  // inserted by this call
	Err          error // member failure, nil on success
}

// PackageResult is the outcome of a package admission.
type PackageResult struct {
	Accepted bool
	Fees     PackageFees // PSTB pair: both members; empty when not computed
	Txs      []PackageTxResult
	Replaced []string
	// Standalone is set when the child was handled as a normal tx because
	// its parent was already pooled or confirmed.
	Standalone bool
	// The fields of Core PSTBPackageResult (src/pstbpackage.h).
	ParentError     string // inner reason of a failing parent
	ChildError      string // inner reason of a failing child
	ParentConfirmed bool
	ParentFee       int64 // set with ParentSize
	ChildFee        int64 // set with ChildSize
	ParentSize      int   // policy size, 0 when not computed
	ChildSize       int   // policy size, 0 when not computed
	RequiredFee     int64 // package fee floor, 0 when not computed
}

// PSTBPackageOptions controls one restricted admission.
type PSTBPackageOptions struct {
	// Fee is the node fee floor (static, dust limit, dynamic minimum).
	Fee PackageFeePolicy
	// MaxPackageFee rejects a package fee above it (0 uses the admission's
	// absurd-fee limit; negative disables). Each member's own absurd-fee
	// check still runs.
	MaxPackageFee int64
	// MaxFeeRatePerKB rejects a package feerate above it (0 disables;
	// submitpackage maxfeerate).
	MaxFeeRatePerKB int64
	// RequirePSTBPhase rejects the restricted path unless PSTB is mandatory
	// for the next block (Core AcceptInner step 3). The RPCs set it.
	RequirePSTBPhase bool
	// TipRetries bounds re-validation when the tip moves during checks
	// (0 means 3).
	TipRetries int
}

// IsPSTBPairCandidate reports whether [parent, child] has the shape of the
// restricted package (cheap, no lookups).
func IsPSTBPairCandidate(parent, child *wire.Tx) bool {
	return CheckPSTBPairShape(parent, child) == nil
}

// CheckPSTBPairShape checks structure and topology of [parent, child].
func CheckPSTBPairShape(parent, child *wire.Tx) error {
	if parent == nil || child == nil {
		return packageErr(PackageReasonNotPSTBPair, nil)
	}
	ph, ch := parent.TxHash(), child.TxHash()
	if ph == ch || parent.WTxHash() == child.WTxHash() {
		return packageErr(PackageReasonDuplicate, nil)
	}
	if pstb.CheckFrame(parent) != nil {
		return packageErr(PackageReasonNotPSTBPair, errors.New("parent is not a PSTB sweep"))
	}
	for _, in := range parent.Vin {
		if in.PrevHash == ch {
			return packageErr(PackageReasonTopology, errors.New("parent spends child"))
		}
	}
	spendsParent := false
	for _, in := range child.Vin {
		if in.PrevHash == ph {
			spendsParent = true
		}
	}
	if !spendsParent {
		return packageErr(PackageReasonTopology, errors.New("child does not spend parent"))
	}
	if len(parent.Vout) != 1 || len(child.Vin) != 1 || child.Vin[0].PrevIdx != 0 {
		return packageErr(PackageReasonNotPSTBPair, errors.New("child must spend only the sweep output 0"))
	}
	seen := make(map[[36]byte]struct{}, len(parent.Vin)+1)
	for _, in := range append(append([]wire.TxIn(nil), parent.Vin...), child.Vin...) {
		k := outpointKey(in.PrevHash, in.PrevIdx)
		if _, dup := seen[k]; dup {
			return packageErr(PackageReasonDuplicate, errors.New("same input twice"))
		}
		seen[k] = struct{}{}
	}
	return nil
}

// tipIdentity names the current tip (height and header hash).
func tipIdentity(j HeaderChain) string {
	if j == nil {
		return ""
	}
	h, err := j.TipHeight()
	if err != nil {
		return "err"
	}
	hdr, err := j.ReadHeaderAt(h)
	if err != nil {
		return fmt.Sprintf("%d", h)
	}
	if len(hdr) > 80 {
		hdr = hdr[:80]
	}
	return fmt.Sprintf("%d:%x", h, sha256.Sum256(hdr))
}

func memberResult(m PackageTx, view PrevOutView) PackageTxResult {
	r := PackageTxResult{
		TxID:  txidDisplayFromLE(m.Tx.TxHash()),
		WTxID: txidDisplayFromLE(m.Tx.WTxHash()),
		VSize: CorePolicyVSize(m.Tx, view),
		Fee:   -1,
	}
	if view != nil {
		if f, err := CheckedTxFee(m.Tx, view); err == nil {
			r.Fee = f
		}
	}
	return r
}

func txConfirmedIn(adm MempoolAdmission, txid string) bool {
	if adm.Index == nil {
		return false
	}
	_, _, err := adm.Index.Lookup(txid)
	return err == nil
}

// mapMemberErr turns an admission error of one member into the shared reason.
func mapMemberErr(prefix string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrSpendInMempool), errors.Is(err, ErrRBFNotReplaceable), errors.Is(err, ErrSpendsConflictingTx):
		return packageErr(PackageReasonConflict, err)
	case errors.Is(err, ErrMissingPrevout):
		return packageErr(PackageReasonMissingInputs, err)
	case errors.Is(err, ErrTxAlreadyInBlock):
		return packageErr(PackageReasonAlreadyKnown, err)
	}
	return packageErr(prefix+":"+MempoolRejectReason(err), err)
}

// pstbPhaseMandatory is Core PSTBPhaseAt(tip + 1) == MANDATORY, checked when
// the caller asks for it (PSTBPackageOptions.RequirePSTBPhase).
func pstbPhaseMandatory(adm MempoolAdmission, require bool) bool {
	return !require || PSTBActive(adm.nextBlockHeight(), adm.Net)
}

// corePSTBTopology is Core CheckPSTBPackageTopology: no duplicate, no cycle,
// and the child has one input, output 0 of the parent.
func corePSTBTopology(parent, child *wire.Tx) error {
	ph, ch := parent.TxHash(), child.TxHash()
	if ph == ch || parent.WTxHash() == child.WTxHash() {
		return packageErr(PackageReasonDuplicate, nil)
	}
	seen := make(map[[36]byte]struct{}, len(parent.Vin))
	for _, in := range parent.Vin {
		k := outpointKey(in.PrevHash, in.PrevIdx)
		if _, dup := seen[k]; dup {
			return packageErr(PackageReasonDuplicate, errors.New("same input twice"))
		}
		seen[k] = struct{}{}
		if in.PrevHash == ch {
			return packageErr(PackageReasonTopology, errors.New("parent spends child"))
		}
	}
	for _, in := range child.Vin {
		if _, dup := seen[outpointKey(in.PrevHash, in.PrevIdx)]; dup {
			return packageErr(PackageReasonDuplicate, errors.New("same input twice"))
		}
	}
	if len(child.Vin) != 1 || child.Vin[0].PrevHash != ph || child.Vin[0].PrevIdx != 0 {
		return packageErr(PackageReasonTopology, errors.New("child must spend only output 0 of the parent"))
	}
	return nil
}

// isFeeFloorReason is Core IsFeeFloorReject.
func isFeeFloorReason(r string) bool {
	return r == "mempool min fee not met" || r == "insufficient priority" || r == "rate limited free transaction"
}

// isConflictReason is Core IsConflictReason (src/pstbpackage.cpp).
func isConflictReason(r string) bool {
	switch r {
	case "txn-mempool-conflict", "bad-txns-spends-conflicting-tx", "insufficient fee", "too many potential replacements", "replacement-adds-unconfirmed":
		return true
	}
	return false
}

// innerReason is Core Inner(state): the reject reason, or "unknown".
func innerReason(err error) string {
	if r := MempoolRejectReason(err); r != "" {
		return r
	}
	return "unknown"
}

// AcceptPSTBPackage admits [parent, child] atomically, in the order of Core
// AcceptPSTBPackage (src/pstbpackage.cpp):
//  1. topology (package-duplicate, package-topology);
//  2. known transactions: a pooled child is success; with the parent pooled
//     or confirmed the child is a normal transaction (fLimitFree=true);
//  3. the restricted path: a PSTB sweep for the next block, size limits;
//  4. the parent checks that need no signature, then the child's;
//  5. package size, fee floor, -maxtxfee and maxfeerate;
//  6. signatures, then both are added or neither.
//
// Replacement is never used on this path. No pool callback runs for a
// failed package.
func AcceptPSTBPackage(pool *mempool.Pool, parent, child PackageTx, adm MempoolAdmission, opt PSTBPackageOptions) (PackageResult, error) {
	return acceptPSTBPackage(pool, parent, child, adm, opt, false)
}

// DryRunPSTBPackage runs every check of AcceptPSTBPackage, the signatures
// included, and adds nothing (Core AcceptPSTBPackage with fDryRun).
func DryRunPSTBPackage(pool *mempool.Pool, parent, child PackageTx, adm MempoolAdmission, opt PSTBPackageOptions) (PackageResult, error) {
	return acceptPSTBPackage(pool, parent, child, adm, opt, true)
}

func acceptPSTBPackage(pool *mempool.Pool, parent, child PackageTx, adm MempoolAdmission, opt PSTBPackageOptions, dryRun bool) (PackageResult, error) {
	res := PackageResult{Txs: []PackageTxResult{memberResult(parent, adm.View), memberResult(child, nil)}}
	if pool == nil {
		return res, packageErr(PackageReasonMempoolFull, errors.New("mempool not available"))
	}
	if parent.Tx == nil || child.Tx == nil {
		return res, packageErr(PackageReasonNotPSTBPair, nil)
	}
	// 1. Structure and topology, before any coin lookup.
	if err := corePSTBTopology(parent.Tx, child.Tx); err != nil {
		return res, err
	}
	overlay := &packageOverlayView{}
	overlay.addTx(parent.Tx)
	childView := PrevOutView(MultiPrevOutView{overlay, adm.View})
	res.Txs[1] = memberResult(child, childView)

	// 2. Transactions this node already has.
	pid, cid := res.Txs[0].TxID, res.Txs[1].TxID
	parentPooled, childPooled := pool.ContainsTxID(pid), pool.ContainsTxID(cid)
	res.ParentConfirmed = !parentPooled && txConfirmedIn(adm, pid)
	res.Txs[0].AlreadyKnown = parentPooled || res.ParentConfirmed
	res.Txs[1].AlreadyKnown = childPooled
	if childPooled {
		res.Accepted = true
		return res, nil
	}
	if parentPooled || res.ParentConfirmed {
		res.Standalone = true
		return acceptStandaloneChild(pool, parent, child, adm, opt, res, dryRun)
	}

	// 3. The restricted path: neither transaction is in the mempool.
	if !pstbPhaseMandatory(adm, opt.RequirePSTBPhase) || pstb.CheckFrame(parent.Tx) != nil || len(parent.Tx.Vout) != 1 {
		return res, packageErr(PackageReasonNotPSTBPair, nil)
	}
	wp, errP := wire.TransactionWeight(parent.Tx)
	wc, errC := wire.TransactionWeight(child.Tx)
	if errP != nil || errC != nil || wp > MaxStandardTxWeight || wc > MaxStandardTxWeight || (wp+3)/4+(wc+3)/4 > MaxPackageVSize {
		return res, packageErr(PackageReasonTooLarge, fmt.Errorf("weights %d and %d", wp, wc))
	}

	retries := opt.TipRetries
	if retries <= 0 {
		retries = 3
	}
	var lastErr error
	for attempt := 0; attempt < retries; attempt++ {
		tip := tipIdentity(adm.Journal)
		fees, err := validatePSTBPairFn(pool, parent, child, adm, childView, opt, &res)
		if fees.PackageSize > 0 {
			res.Fees = fees
		}
		if err != nil {
			var pe *PackageError
			if errors.As(err, &pe) {
				switch {
				case strings.HasPrefix(pe.Reason, PackageReasonChildInvalid) || res.ChildError != "":
					res.Txs[1].Err = err
				case strings.HasPrefix(pe.Reason, PackageReasonParentInvalid) || res.ParentError != "":
					res.Txs[0].Err = err
				}
			}
			return res, err
		}
		if dryRun {
			res.Accepted = true
			return res, nil
		}
		if tipIdentity(adm.Journal) != tip {
			lastErr = packageErr(PackageReasonConflict, errors.New("tip changed during validation"))
			continue
		}
		ins, err := pool.AddPackage(mempool.PackageInsert{
			Raws:     [][]byte{parent.Raw, child.Raw},
			FeeKoinu: fees.PackageFee,
			VSize:    fees.PackageSize,
			EvictionMaps: func() (map[string]int64, map[string]int) {
				f, s := MempoolEvictionMaps(pool, adm.View)
				return f, s
			},
			DependentParent: true,
		})
		if err != nil {
			switch {
			case errors.Is(err, mempool.ErrSpendConflict), errors.Is(err, mempool.ErrPackageChanged):
				return res, packageErr(PackageReasonConflict, err)
			default:
				return res, packageErr(PackageReasonMempoolFull, err)
			}
		}
		res.Txs[0].Added, res.Txs[1].Added = ins.Added[0], ins.Added[1]
		res.Txs[0].AlreadyKnown = res.Txs[0].AlreadyKnown || ins.Present[0]
		res.Txs[1].AlreadyKnown = res.Txs[1].AlreadyKnown || ins.Present[1]
		// A block connected while inserting: drop the pair if its inputs went.
		if tipIdentity(adm.Journal) != tip {
			if err := adm.CheckSpendConflicts(parent.Tx); err != nil && (errors.Is(err, ErrSpendOnChain) || errors.Is(err, ErrMissingPrevout)) {
				pool.RemoveCluster(pid)
				return res, packageErr(PackageReasonConflict, err)
			}
		}
		res.Accepted = true
		return res, nil
	}
	return res, lastErr
}

// validatePSTBPairFn is validatePSTBPair; unit tests of the commit step
// replace it.
var validatePSTBPairFn = validatePSTBPair

// pstbParentAdmission is the admission of a package parent: no fee floor, no
// replacement, no -maxtxfee (the package is limited as a whole), and the
// mempool checks of Core ParentCheapChecks right after finality.
func pstbParentAdmission(pool *mempool.Pool, adm MempoolAdmission) MempoolAdmission {
	adm.RBFPool = nil
	adm.SkipMinRelayFee = true
	adm.MaxAbsurdFeeKoinu = -1
	adm.pstbPhase = true
	adm.afterFinal = func(tx *wire.Tx) error {
		for i := range tx.Vin {
			in := &tx.Vin[i]
			prevID := txidDisplayFromLE(in.PrevHash)
			if pool.SpendsOutpoint(prevID, in.PrevIdx) {
				return packageErr(PackageReasonConflict, fmt.Errorf("parent input %d is spent in the mempool", i))
			}
			if pool.ContainsTxID(prevID) {
				// A sweep spends confirmed coins only.
				return packageErr(PackageReasonTopology, fmt.Errorf("parent input %d is unconfirmed", i))
			}
		}
		return nil
	}
	return adm
}

// parentReason maps a parent check failure to Core's reason.
func parentReason(err error) error {
	var pe *PackageError
	switch {
	case errors.As(err, &pe):
		return err
	case errors.Is(err, ErrMissingPrevout):
		return packageErr(PackageReasonMissingInputs, err)
	}
	return packageErr(PackageReasonParentInvalid+":"+innerReason(err), err)
}

// validatePSTBPair runs all checks of the pair without changing the pool,
// in Core's order: parent checks without signatures, child checks without
// signatures, package size and fee, then signatures.
func validatePSTBPair(pool *mempool.Pool, parent, child PackageTx, adm MempoolAdmission, childView PrevOutView, opt PSTBPackageOptions, res *PackageResult) (PackageFees, error) {
	setParentErr := func(err error) error {
		var pe *PackageError
		if errors.As(err, &pe) {
			res.ParentError = strings.TrimPrefix(pe.Reason, PackageReasonParentInvalid+":")
		}
		return err
	}
	setChildErr := func(err error) error {
		res.ChildError = innerReason(err)
		return packageErr(PackageReasonChildInvalid+":"+res.ChildError, err)
	}
	// 4. Parent checks that need no signature (Core ParentCheapChecks).
	admP := pstbParentAdmission(pool, adm)
	if err := checkMempoolTx(parent.Tx, admP, false); err != nil {
		return PackageFees{}, setParentErr(parentReason(err))
	}
	pFee, err := CheckedTxFee(parent.Tx, adm.View)
	if err != nil {
		return PackageFees{}, setParentErr(parentReason(err))
	}
	res.ParentFee, res.ParentSize = pFee, CorePolicyVSize(parent.Tx, adm.View)
	// The child against a view that holds the parent's outputs.
	admC := admP
	admC.afterFinal = nil
	admC.View = childView
	if err := checkMempoolTx(child.Tx, admC, false); err != nil {
		return PackageFees{}, setChildErr(err)
	}
	cFee, err := CheckedTxFee(child.Tx, childView)
	if err != nil {
		return PackageFees{}, setChildErr(err)
	}
	res.ChildFee, res.ChildSize = cFee, CorePolicyVSize(child.Tx, childView)

	// 5. Package size and fee (modified fees: prioritisetransaction deltas).
	if res.ParentSize+res.ChildSize > MaxPackageVSize {
		return PackageFees{}, packageErr(PackageReasonTooLarge, fmt.Errorf("%d vbytes", res.ParentSize+res.ChildSize))
	}
	fees, err := ComputePackageFees([]*wire.Tx{parent.Tx, child.Tx}, adm.View, opt.Fee)
	if err != nil {
		if errors.Is(err, ErrMissingPrevout) {
			return fees, packageErr(PackageReasonMissingInputs, err)
		}
		return fees, setParentErr(packageErr(PackageReasonParentInvalid+":"+innerReason(err), err))
	}
	res.RequiredFee = fees.RequiredFee
	pDelta, cDelta := adm.feeDelta(res.Txs[0].TxID), adm.feeDelta(res.Txs[1].TxID)
	modified := fees.PackageFee + pDelta + cDelta
	if modified < fees.RequiredFee {
		return fees, packageErr(PackageReasonFeeTooLow, fmt.Errorf("%d < %d", modified, fees.RequiredFee))
	}
	maxFee := opt.MaxPackageFee
	if maxFee == 0 {
		maxFee = adm.MaxAbsurdFeeKoinu
		if maxFee == 0 {
			maxFee = DefaultMaxAbsurdTxFeeKoinu
		}
	}
	if maxFee > 0 && fees.PackageFee > maxFee {
		return fees, packageErr(PackageReasonMaxFee, fmt.Errorf("%d > %d", fees.PackageFee, maxFee))
	}
	if opt.MaxFeeRatePerKB > 0 && fees.PackageSize > 0 && modified*1000/int64(fees.PackageSize) > opt.MaxFeeRatePerKB {
		return fees, packageErr(PackageReasonMaxFee, fmt.Errorf("package feerate above %d", opt.MaxFeeRatePerKB))
	}

	// 6. Signatures: the SHRINCS release and legacy signatures of the sweep,
	// then the child's P2MR witness.
	if err := verifyMempoolScripts(parent.Tx, admP); err != nil {
		return fees, setParentErr(packageErr(PackageReasonParentInvalid+":"+innerReason(err), err))
	}
	if err := verifyMempoolScripts(child.Tx, admC); err != nil {
		return fees, setChildErr(err)
	}
	// The child's own fee floor, as Core AddOne(child, fLimitFree=true) with
	// the parent in the mempool (no coin age priority).
	admF := adm
	admF.LimitFree = true
	if err := admF.corePriorityAndFeeChecks(child.Tx, int64(res.ChildSize), cFee+cDelta, cDelta, 0); err != nil {
		r := innerReason(err)
		res.ChildError = r
		if isFeeFloorReason(r) {
			return fees, packageErr(PackageReasonFeeTooLow, err)
		}
		return fees, packageErr(PackageReasonChildInvalid+":"+r, err)
	}
	return fees, nil
}

// acceptStandaloneChild admits the child as a normal transaction (its
// parent is pooled or confirmed), like Core AddOne(child, fLimitFree=true).
func acceptStandaloneChild(pool *mempool.Pool, parent, child PackageTx, adm MempoolAdmission, opt PSTBPackageOptions, res PackageResult, dryRun bool) (PackageResult, error) {
	in := child.Tx.Vin[0]
	if pool.SpendsOutpoint(txidDisplayFromLE(in.PrevHash), in.PrevIdx) {
		return res, packageErr(PackageReasonConflict, errors.New("the parent output is spent in the mempool"))
	}
	if f, err := CheckedTxFee(child.Tx, adm.View); err == nil {
		res.ChildFee, res.ChildSize = f, CorePolicyVSize(child.Tx, adm.View)
		if opt.MaxFeeRatePerKB > 0 && pool.ContainsTxID(res.Txs[0].TxID) {
			if pf, err := CheckedTxFee(parent.Tx, adm.View); err == nil {
				size := int64(CorePolicyVSize(parent.Tx, adm.View) + res.ChildSize)
				fee := pf + adm.feeDelta(res.Txs[0].TxID) + f
				if size > 0 && fee*1000/size > opt.MaxFeeRatePerKB {
					return res, packageErr(PackageReasonMaxFee, errors.New("package feerate above maxfeerate"))
				}
			}
		}
	}
	if dryRun {
		res.Accepted = true
		return res, nil
	}
	adm.RBFPool = nil
	adm.LimitFree = true
	if opt.MaxPackageFee != 0 {
		adm.MaxAbsurdFeeKoinu = opt.MaxPackageFee
	}
	fail := func(err error) (PackageResult, error) {
		missing := errors.Is(err, ErrMissingPrevout)
		r := innerReason(err)
		if missing {
			r = PackageReasonMissingInputs
		}
		res.ChildError = r
		var out error
		switch {
		case missing:
			out = packageErr(PackageReasonMissingInputs, err)
		case isFeeFloorReason(r):
			out = packageErr(PackageReasonFeeTooLow, err)
		case isConflictReason(r):
			out = packageErr(PackageReasonConflict, err)
		case r == "mempool full":
			out = packageErr(PackageReasonMempoolFull, err)
		case r == "absurdly-high-fee":
			out = packageErr(PackageReasonMaxFee, err)
		default:
			out = packageErr(PackageReasonChildInvalid+":"+r, err)
		}
		res.Txs[1].Err = out
		return res, out
	}
	if err := checkMempoolTx(child.Tx, adm, true); err != nil {
		if errors.Is(err, ErrTxInMempool) {
			res.Accepted = true
			return res, nil
		}
		return fail(err)
	}
	if err := addAdmittedTx(child.Raw, child.Tx, pool, adm); err != nil {
		return fail(err)
	}
	res.Txs[1].Added = true
	res.Accepted = true
	return res, nil
}

// PSTBParentFeeOnly reports whether tx is a PSTB sweep that passes every
// admission check except the fee floor (the P2P low-fee parent test). Like
// Core PrecheckPSTBPackageParent it runs only the checks that need no
// signature: the signatures are checked when the sweep enters the mempool
// with its child. A failure is remembered per txid until the tip changes, so
// a peer relaying the same sweep again costs a map lookup.
func PSTBParentFeeOnly(tx *wire.Tx, adm MempoolAdmission) bool {
	if tx == nil || pstb.CheckFrame(tx) != nil || len(tx.Vout) != 1 {
		return false
	}
	if !PSTBActive(adm.nextBlockHeight(), adm.Net) {
		return false
	}
	txid := txidDisplayFromLE(tx.TxHash())
	tip := tipIdentity(adm.Journal)
	if feeOnlyFailures.has(tip, txid) {
		return false
	}
	adm.RBFPool = nil
	adm.SkipMinRelayFee = true
	if p, ok := adm.Pool.(interface{ ContainsTxID(string) bool }); ok {
		for i := range tx.Vin {
			if p.ContainsTxID(txidDisplayFromLE(tx.Vin[i].PrevHash)) {
				feeOnlyFailures.add(tip, txid)
				return false
			}
		}
	}
	if checkMempoolTx(tx, adm, false) != nil {
		feeOnlyFailures.add(tip, txid)
		return false
	}
	return true
}

// maxFeeOnlyFailures bounds the fee-only failure cache.
const maxFeeOnlyFailures = 10_000

// feeOnlyCache remembers txids that failed the fee-only test at one tip.
type feeOnlyCache struct {
	mu  sync.Mutex
	tip string
	ids map[string]struct{}
}

var feeOnlyFailures feeOnlyCache

func (c *feeOnlyCache) has(tip, txid string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tip != tip {
		return false
	}
	_, ok := c.ids[txid]
	return ok
}

func (c *feeOnlyCache) add(tip, txid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tip != tip || c.ids == nil || len(c.ids) >= maxFeeOnlyFailures {
		// A new tip (or a full cache) starts again: the failure may not hold.
		c.tip = tip
		c.ids = make(map[string]struct{})
	}
	c.ids[txid] = struct{}{}
}

// PrecheckPSTBPackageParent is Core PrecheckPSTBPackageParent: the checks of
// a sweep as a package parent that need no signature. It returns Core's
// reason, "" when the sweep passes.
func PrecheckPSTBPackageParent(pool *mempool.Pool, tx *wire.Tx, adm MempoolAdmission) string {
	if pool == nil || tx == nil || !pstbPhaseMandatory(adm, true) || pstb.CheckFrame(tx) != nil || len(tx.Vout) != 1 {
		return PackageReasonNotPSTBPair
	}
	if w, err := wire.TransactionWeight(tx); err != nil || w > MaxStandardTxWeight {
		return PackageReasonTooLarge
	}
	if err := checkMempoolTx(tx, pstbParentAdmission(pool, adm), false); err != nil {
		return PackageRejectReason(parentReason(err))
	}
	return ""
}
