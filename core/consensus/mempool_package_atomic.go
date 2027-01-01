// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"fmt"

	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/wire"
)

// GeneralPackageOptions controls AcceptPackageAtomic (submitpackage for any
// package that is not the restricted PSTB pair).
type GeneralPackageOptions struct {
	Fee PackageFeePolicy
	// MaxFeeRatePerKB rejects a member whose effective (ancestor) feerate is
	// above it; 0 disables (submitpackage maxfeerate).
	MaxFeeRatePerKB int64
	// MemberCheck runs extra per-member checks (e.g. maxburnamount) before
	// any validation; a non-nil error fails that member and the package.
	MemberCheck func(i int, tx *wire.Tx) error
}

// packageAncestors returns, for each member, the indices of its in-package
// ancestors (members are topologically sorted).
func packageAncestors(txs []*wire.Tx) [][]int {
	pos := make(map[[32]byte]int, len(txs))
	for i, tx := range txs {
		pos[tx.TxHash()] = i
	}
	anc := make([][]int, len(txs))
	for i, tx := range txs {
		seen := map[int]bool{}
		for _, in := range tx.Vin {
			j, ok := pos[in.PrevHash]
			if !ok || j >= i || seen[j] {
				continue
			}
			seen[j] = true
			for _, a := range anc[j] {
				seen[a] = true
			}
		}
		for j := range seen {
			anc[i] = append(anc[i], j)
		}
	}
	return anc
}

// AcceptPackageAtomic validates every member first and then inserts all
// members that are not yet pooled in one step, or none.
//
// Fee rule: a member may be below its own fee floor only when it is an
// ancestor of the last member (child-with-parents CPFP) and is not a PSTB
// sweep; those members and the last member must together pay
// max(GetDogecoinMinRelayFee(size)+dust penalties, dynamic minimum). Every
// other member pays its own floor. BIP125 replacement keeps working: the
// replaced transactions are removed in the same step as the insertion.
func AcceptPackageAtomic(pool *mempool.Pool, members []PackageTx, adm MempoolAdmission, opt GeneralPackageOptions) (PackageResult, error) {
	n := len(members)
	res := PackageResult{Txs: make([]PackageTxResult, n)}
	if pool == nil {
		return res, packageErr(PackageReasonMempoolFull, errors.New("mempool not available"))
	}
	txs := make([]*wire.Tx, n)
	for i, m := range members {
		txs[i] = m.Tx
	}
	overlay := &packageOverlayView{}
	fullView := PrevOutView(MultiPrevOutView{overlay, adm.View})
	for _, tx := range txs {
		overlay.addTx(tx)
	}
	totalSize := 0
	for i, m := range members {
		res.Txs[i] = memberResult(m, fullView)
		totalSize += res.Txs[i].VSize
	}
	if n > MaxPackageCount || totalSize > MaxPackageVSize {
		return res, packageErr(PackageReasonTooLarge, fmt.Errorf("%d transactions, %d vbytes", n, totalSize))
	}
	seenIn := make(map[[36]byte]int)
	for i, tx := range txs {
		for j := 0; j < i; j++ {
			if txs[j].TxHash() == tx.TxHash() {
				return res, packageErr(PackageReasonDuplicate, nil)
			}
		}
		for _, in := range tx.Vin {
			k := outpointKey(in.PrevHash, in.PrevIdx)
			if _, dup := seenIn[k]; dup {
				return res, packageErr(PackageReasonDuplicate, errors.New("same input twice"))
			}
			seenIn[k] = i
		}
	}
	anc := packageAncestors(txs)
	last := n - 1
	inLast := map[int]bool{last: true}
	for _, a := range anc[last] {
		inLast[a] = true
	}

	failed := false
	pooled := make([]bool, n)
	confirmed := make([]bool, n)
	for i, m := range members {
		id := res.Txs[i].TxID
		if txConfirmedIn(adm, id) {
			confirmed[i] = true
			res.Txs[i].AlreadyKnown = true
			res.Txs[i].Err = packageErr(PackageReasonAlreadyKnown, nil)
			failed = true
			continue
		}
		if opt.MemberCheck != nil {
			if err := opt.MemberCheck(i, m.Tx); err != nil {
				res.Txs[i].Err = err
				return res, err
			}
		}
		if pool.ContainsTxID(id) {
			pooled[i] = true
			res.Txs[i].AlreadyKnown = true
		}
	}

	// Package fee rule over the CPFP set (members not pooled or confirmed).
	skip := make([]bool, n)
	var cpfpTxs []*wire.Tx
	for i := range members {
		if pooled[i] || confirmed[i] || !inLast[i] {
			continue
		}
		if i != last && pstb.CheckFrame(txs[i]) == nil {
			continue // a sweep pays its own floor outside the restricted pair
		}
		skip[i] = true
		cpfpTxs = append(cpfpTxs, txs[i])
	}
	if len(cpfpTxs) > 0 {
		fees, err := ComputePackageFees(cpfpTxs, adm.View, opt.Fee)
		if err != nil {
			if errors.Is(err, ErrMissingPrevout) {
				return res, packageErr(PackageReasonMissingInputs, err)
			}
			return res, packageErr(MempoolRejectReason(err), err)
		}
		res.Fees = fees
		if fees.PackageFee < fees.RequiredFee {
			err := packageErr(PackageReasonFeeTooLow, fmt.Errorf("package fee %d < %d for %d vbytes", fees.PackageFee, fees.RequiredFee, fees.PackageSize))
			for i := range members {
				if skip[i] {
					res.Txs[i].Err = err
				}
			}
			return res, err
		}
	}

	// Chain limit with the package members counted as unconfirmed ancestors.
	maxAnc := adm.MaxMempoolAncestors
	if maxAnc <= 0 {
		maxAnc = DefaultMaxMempoolAncestors
	}
	poolAnc := map[string]bool{}
	for i, tx := range txs {
		if pooled[i] || confirmed[i] {
			continue
		}
		if ids, err := pool.AdmissionAncestorTxIDs(tx); err == nil {
			for _, id := range ids {
				poolAnc[id] = true
			}
		}
	}
	if len(poolAnc)+n > maxAnc && len(anc[last]) > 0 {
		err := packageErr("too-long-mempool-chain", fmt.Errorf("%d unconfirmed ancestors", len(poolAnc)+n-1))
		res.Txs[last].Err = err
		return res, err
	}

	// Per-member checks against a view that holds earlier members' outputs.
	stage := &packageOverlayView{}
	var replace, expect []string
	var raws [][]byte
	var insertFee int64
	insertSize := 0
	for i, m := range members {
		if pooled[i] || confirmed[i] {
			stage.addTx(m.Tx)
			continue
		}
		a := adm
		a.View = MultiPrevOutView{stage, adm.View}
		a.SkipMinRelayFee = skip[i]
		if err := checkMempoolTx(m.Tx, a, true); err != nil {
			res.Txs[i].Err = err
			failed = true
			stage.addTx(m.Tx)
			continue
		}
		if opt.MaxFeeRatePerKB > 0 {
			if rate, ok := effectivePackageRate(i, anc[i], members, pooled, confirmed, pool, a.View); ok && rate > opt.MaxFeeRatePerKB {
				res.Txs[i].Err = packageErr(PackageReasonMaxFee, fmt.Errorf("effective feerate %d > %d", rate, opt.MaxFeeRatePerKB))
				failed = true
				stage.addTx(m.Tx)
				continue
			}
		}
		if a.RBFPool != nil {
			conflicts, err := planMempoolRBF(m.Tx, a.RBFPool, a.View, a.FullRBF)
			if err != nil {
				res.Txs[i].Err = err
				failed = true
				stage.addTx(m.Tx)
				continue
			}
			for _, c := range conflicts {
				replace = append(replace, c)
				expect = append(expect, c)
				if ds, err := pool.MempoolDescendantTxIDs(c); err == nil {
					expect = append(expect, ds...)
				}
			}
		}
		raws = append(raws, m.Raw)
		if f := res.Txs[i].Fee; f > 0 {
			insertFee += f
		}
		insertSize += res.Txs[i].VSize
		stage.addTx(m.Tx)
	}
	if failed {
		for i := range members {
			if res.Txs[i].Err != nil && !confirmed[i] {
				return res, errors.New("transaction failed")
			}
		}
	}
	if len(raws) == 0 {
		res.Accepted = !failed
		if failed {
			return res, errors.New("transaction failed")
		}
		return res, nil
	}
	ins, err := pool.AddPackage(mempool.PackageInsert{
		Raws:          raws,
		FeeKoinu:      insertFee,
		VSize:         insertSize,
		Replace:       dedupeStrings(replace),
		ExpectRemoved: dedupeStrings(expect),
		EvictionMaps: func() (map[string]int64, map[string]int) {
			return MempoolEvictionMaps(pool, adm.View)
		},
	})
	if err != nil {
		if errors.Is(err, mempool.ErrSpendConflict) || errors.Is(err, mempool.ErrPackageChanged) {
			return res, packageErr(PackageReasonConflict, err)
		}
		return res, packageErr(PackageReasonMempoolFull, err)
	}
	k := 0
	for i := range members {
		if pooled[i] || confirmed[i] {
			continue
		}
		res.Txs[i].Added = ins.Added[k]
		res.Txs[i].AlreadyKnown = res.Txs[i].AlreadyKnown || ins.Present[k]
		k++
	}
	res.Replaced = ins.Replaced
	res.Accepted = !failed
	if failed {
		return res, errors.New("transaction failed")
	}
	return res, nil
}

func dedupeStrings(in []string) []string {
	if in == nil {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// effectivePackageRate is member i's ancestor feerate with its in-package
// ancestors counted as if already pooled (the old one-by-one behaviour).
func effectivePackageRate(i int, anc []int, members []PackageTx, pooled, confirmed []bool, pool *mempool.Pool, view PrevOutView) (int64, bool) {
	rep, err := PackageFeeReportForTx(members[i].Tx, pool, view)
	if err != nil {
		return 0, false
	}
	fee := rep.AncestorFeeKoinu
	size := TxPolicySize(members[i].Tx)
	if sizes, _ := pool.BuildMempoolSizes(); sizes != nil {
		fees := BuildMempoolFeesKoinuFromPool(pool, view)
		if asz, _, err := pool.AdmissionPackageSizes(members[i].Tx, fees, sizes); err == nil && asz > 0 {
			size = asz
		}
	}
	for _, a := range anc {
		if pooled[a] || confirmed[a] {
			continue
		}
		if f, err := TxFee(members[a].Tx, view); err == nil {
			fee += f
		}
		size += TxPolicySize(members[a].Tx)
	}
	if size <= 0 {
		return 0, false
	}
	return fee * 1000 / int64(size), true
}
