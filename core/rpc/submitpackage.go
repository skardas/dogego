// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

// defaultSubmitPackageMaxFeeRateKoinu is Core's default maxfeerate,
// CFeeRate(COIN / 10): 0.10 DOGE/kB.
const defaultSubmitPackageMaxFeeRateKoinu = consensus.KoinuPerCoin / 10

type parsedPackageTx struct {
	raw []byte
	tx  *wire.Tx
}

// coreAmountFromValue is Core AmountFromValue: a JSON number or string with
// at most 8 decimals, within MoneyRange. Errors are RPC_TYPE_ERROR (-3).
func coreAmountFromValue(raw json.RawMessage) (int64, int, string) {
	v := strings.TrimSpace(string(raw))
	if strings.HasPrefix(v, `"`) {
		var str string
		if json.Unmarshal(raw, &str) != nil {
			return 0, -3, "Invalid amount"
		}
		v = str
	} else if v == "" || v == "true" || v == "false" || v == "null" || strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
		return 0, -3, "Amount is not a number or string"
	}
	amt, ok := parseFixedPoint8(v)
	if !ok {
		return 0, -3, "Invalid amount"
	}
	if amt < 0 || amt > consensus.MaxMoney {
		return 0, -3, "Amount out of range"
	}
	return amt, 0, ""
}

// parseFixedPoint8 is Core ParseFixedPoint(val, 8): a decimal number with an
// optional exponent and at most 8 decimals after scaling.
func parseFixedPoint8(s string) (int64, bool) {
	r, ok := new(big.Rat).SetString(s)
	if !ok || strings.ContainsAny(s, "/_xXpP") {
		return 0, false
	}
	r.Mul(r, big.NewRat(consensus.KoinuPerCoin, 1))
	if !r.IsInt() || r.Num().BitLen() > 62 {
		return 0, false
	}
	return r.Num().Int64(), true
}

// execSubmitPackage is Core's submitpackage (src/rpc/pstbpackage.cpp): a
// DIP-PSTB sweep and one child, both or neither.
//
//	submitpackage ["parent_hex","child_hex"] ( maxfeerate maxburnamount )
func execSubmitPackage(pool *mempool.Pool, txIndex *store.TxIndex, blocks *store.RawBlockStore, j HeaderJournal, paths *DataPaths, params []json.RawMessage, relayTx func([]byte) error, allowUnverified bool, net chain.Network) (interface{}, int, string) {
	if pool == nil {
		return nil, -18, "submitpackage: mempool not available"
	}
	if len(params) < 1 || len(params) > 3 {
		return nil, -32602, "Wrong number of arguments"
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(params[0], &entries); err != nil || strings.TrimSpace(string(params[0])) == "null" {
		return nil, -8, "package must be an array of hex strings"
	}
	if len(entries) == 0 {
		return nil, -8, "package is empty"
	}
	pkg := make([]parsedPackageTx, 0, len(entries))
	for i, e := range entries {
		var h string
		if json.Unmarshal(e, &h) != nil {
			return nil, -8, fmt.Sprintf("package entry %d is not a hex string", i)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(raw) == 0 || len(raw) > maxRawTxBytes {
			return nil, -22, fmt.Sprintf("TX decode failed at index %d", i)
		}
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			return nil, -22, fmt.Sprintf("TX decode failed at index %d", i)
		}
		pkg = append(pkg, parsedPackageTx{raw: raw, tx: tx})
	}
	maxRate := int64(defaultSubmitPackageMaxFeeRateKoinu)
	if len(params) > 1 && strings.TrimSpace(string(params[1])) != "null" {
		v, code, msg := coreAmountFromValue(params[1])
		if code != 0 {
			return nil, code, msg
		}
		maxRate = v
	}
	var maxBurn int64
	if len(params) > 2 && strings.TrimSpace(string(params[2])) != "null" {
		v, code, msg := coreAmountFromValue(params[2])
		if code != 0 {
			return nil, code, msg
		}
		maxBurn = v
	}
	if len(pkg) != 2 {
		return map[string]interface{}{
			"package_msg":           consensus.PackageReasonNotPSTBPair,
			"accepted":              false,
			"tx-results":            map[string]interface{}{},
			"replaced-transactions": []string{},
		}, 0, ""
	}
	if allowUnverified {
		return submitPackageUnverified(pool, pkg, paths, txIndex, blocks, j, net, relayTx)
	}
	var utxo consensus.UtxoOutpointSource
	if paths != nil {
		utxo = paths.Utxo
	}
	view := consensus.AdmissionPrevOutViewWithUtxo(pool, utxo, txIndex, blocks)
	adm := newMempoolAdmission(pool, txIndex, blocks, j, paths, net)
	var rolling uint64
	if paths != nil && paths.MempoolMinRelayFee != nil {
		rolling = paths.MempoolMinRelayFee()
	}
	parent := consensus.PackageTx{Raw: pkg[0].raw, Tx: pkg[0].tx}
	child := consensus.PackageTx{Raw: pkg[1].raw, Tx: pkg[1].tx}
	var res consensus.PackageResult
	var admitErr error
	if burnKoinu(parent.Tx) > maxBurn || burnKoinu(child.Tx) > maxBurn {
		admitErr = &consensus.PackageError{Reason: "max-burn-exceeded"}
	} else {
		res, admitErr = consensus.AcceptPSTBPackage(pool, parent, child, adm, consensus.PSTBPackageOptions{
			Fee:              consensus.NodePackageFeePolicy(rolling),
			MaxFeeRatePerKB:  maxRate,
			RequirePSTBPhase: true,
		})
	}
	for i, tr := range res.Txs {
		if tr.Added {
			TrackMempoolTxFee(paths, pkg[i].tx, pkg[i].raw, pool, txIndex, blocks, j, net)
		}
	}
	pHere := pool.ContainsTxID(txidToRPC(parent.Tx.TxHash()))
	cHere := pool.ContainsTxID(txidToRPC(child.Tx.TxHash()))
	accepted := admitErr == nil && res.Accepted && (pHere || res.ParentConfirmed) && cHere
	if accepted && relayTx != nil {
		for i := range pkg {
			if pool.ContainsTxID(txidToRPC(pkg[i].tx.TxHash())) {
				_ = relayTx(pkg[i].raw)
			}
		}
	}
	return submitPackageResult(pool, pkg, res, admitErr, accepted, pHere, cHere, view), 0, ""
}

// burnKoinu is Core BurnAmount: the value of unspendable outputs.
func burnKoinu(tx *wire.Tx) int64 {
	var sum int64
	for _, o := range tx.Vout {
		if consensus.IsUnspendableScript(o.PkScript) {
			sum += o.Value
		}
	}
	return sum
}

// pooledFeeSize is the base fee and policy size of a pooled transaction
// (Core CTxMemPoolEntry GetFee and GetTxSize).
func pooledFeeSize(pool *mempool.Pool, tx *wire.Tx, view consensus.PrevOutView) (int64, int) {
	fee, _ := consensus.CheckedTxFee(tx, view)
	if s := pool.PolicySize(txidToRPC(tx.TxHash())); s > 0 {
		return fee, s
	}
	return fee, consensus.CorePolicyVSize(tx, view)
}

// submitPackageResult is Core's result: package_msg, accepted, package,
// tx-results (by wtxid) and replaced-transactions (always empty).
func submitPackageResult(pool *mempool.Pool, pkg []parsedPackageTx, res consensus.PackageResult, admitErr error, accepted, pHere, cHere bool, view consensus.PrevOutView) map[string]interface{} {
	reason := ""
	if admitErr != nil {
		reason = consensus.PackageRejectReason(admitErr)
	}
	pFee, pSize, cFee, cSize := int64(0), 0, int64(0), 0
	if pHere {
		pFee, pSize = pooledFeeSize(pool, pkg[0].tx, view)
	} else if res.ParentSize > 0 {
		pFee, pSize = res.ParentFee, res.ParentSize
	}
	if cHere {
		cFee, cSize = pooledFeeSize(pool, pkg[1].tx, view)
	} else if res.ChildSize > 0 {
		cFee, cSize = res.ChildFee, res.ChildSize
	}
	failure := ""
	if !accepted {
		failure = reason
	}
	parentErr, childErr := "", ""
	if !pHere && !res.ParentConfirmed {
		parentErr = res.ParentError
		if parentErr == "" {
			parentErr = failure
		}
	}
	if !cHere {
		childErr = res.ChildError
		if childErr == "" {
			childErr = failure
		}
	}
	row := func(tx *wire.Tx, size int, fee int64, known bool, errStr string) map[string]interface{} {
		r := map[string]interface{}{
			"txid":  txidToRPC(tx.TxHash()),
			"wtxid": txidToRPC(tx.WTxHash()),
		}
		if size > 0 {
			r["vsize"] = size
			r["fees"] = map[string]interface{}{"base": float64(fee) / 1e8}
		} else {
			w, _ := wire.TransactionWeight(tx)
			r["vsize"] = (w + 3) / 4
		}
		r["already_known"] = known
		if errStr != "" {
			r["error"] = errStr
		}
		return r
	}
	var pKnown, cKnown bool
	if len(res.Txs) == 2 {
		pKnown, cKnown = res.Txs[0].AlreadyKnown, res.Txs[1].AlreadyKnown && !res.Txs[1].Added
	}
	pKnown = pKnown || res.ParentConfirmed
	txResults := map[string]interface{}{
		txidToRPC(pkg[0].tx.WTxHash()): row(pkg[0].tx, pSize, pFee, pKnown, parentErr),
		txidToRPC(pkg[1].tx.WTxHash()): row(pkg[1].tx, cSize, cFee, cKnown, childErr),
	}
	summary := map[string]interface{}{
		"parent_txid": txidToRPC(pkg[0].tx.TxHash()),
		"child_txid":  txidToRPC(pkg[1].tx.TxHash()),
	}
	if pSize > 0 && cSize > 0 {
		size := int64(pSize + cSize)
		fee := pFee + cFee
		summary["parent_fee"] = float64(pFee) / 1e8
		summary["child_fee"] = float64(cFee) / 1e8
		summary["package_fee"] = float64(fee) / 1e8
		summary["package_size"] = size
		summary["package_feerate"] = float64(fee*1000/size) / 1e8
	}
	if res.RequiredFee > 0 {
		summary["required_fee"] = float64(res.RequiredFee) / 1e8
	}
	msg := "success"
	if !accepted {
		msg = reason
		if msg == "" {
			msg = "transaction failed"
		}
	}
	return map[string]interface{}{
		"package_msg":           msg,
		"accepted":              accepted,
		"package":               summary,
		"tx-results":            txResults,
		"replaced-transactions": []string{},
	}
}

// submitPackageUnverified keeps the -allowunverifiedmempool behaviour (no
// admission checks) but still stores the package in one step.
func submitPackageUnverified(pool *mempool.Pool, pkg []parsedPackageTx, paths *DataPaths, txIndex *store.TxIndex, blocks *store.RawBlockStore, j HeaderJournal, net chain.Network, relayTx func([]byte) error) (interface{}, int, string) {
	raws := make([][]byte, len(pkg))
	for i := range pkg {
		raws[i] = pkg[i].raw
	}
	ins, err := pool.AddPackage(mempool.PackageInsert{Raws: raws})
	txResults := make(map[string]interface{}, len(pkg))
	for i, ent := range pkg {
		weight, _ := wire.TransactionWeight(ent.tx)
		row := map[string]interface{}{"txid": txidToRPC(ent.tx.TxHash()), "wtxid": txidToRPC(ent.tx.WTxHash()), "vsize": (weight + 3) / 4, "weight": weight}
		if err != nil {
			row["error"] = err.Error()
		} else {
			row["already_known"] = ins.Present[i]
			if ins.Added[i] {
				TrackMempoolTxFee(paths, ent.tx, ent.raw, pool, txIndex, blocks, j, net)
			}
			if relayTx != nil {
				_ = relayTx(ent.raw)
			}
		}
		txResults[txidToRPC(ent.tx.WTxHash())] = row
	}
	msg := "success"
	if err != nil {
		msg = "transaction failed"
	}
	return map[string]interface{}{"package_msg": msg, "accepted": err == nil, "tx-results": txResults, "replaced-transactions": []string{}}, 0, ""
}

func validateSubmitPackageStructure(pkg []parsedPackageTx) error {
	n := len(pkg)
	if n == 0 {
		return fmt.Errorf("empty package")
	}
	pos := make(map[string]int, n)
	for i, ent := range pkg {
		pos[txidToRPC(ent.tx.TxHash())] = i
	}
	for i, ent := range pkg {
		for _, in := range ent.tx.Vin {
			if isCoinbaseWireIn(&in) {
				continue
			}
			pid := txidToRPC(in.PrevHash)
			j, inPkg := pos[pid]
			if !inPkg {
				continue
			}
			if j >= i {
				return fmt.Errorf("package not topologically sorted")
			}
		}
	}
	if n >= 2 {
		for i := 0; i < n-1; i++ {
			for j := 0; j < n-1; j++ {
				if i == j {
					continue
				}
				if packageTxSpends(pkg[j].tx, pkg[i].tx) {
					return fmt.Errorf("package contains dependent parents")
				}
			}
		}
	}
	return nil
}

func packageTxSpends(spender, parent *wire.Tx) bool {
	if spender == nil || parent == nil {
		return false
	}
	ph := parent.TxHash()
	for _, in := range spender.Vin {
		if in.PrevHash == ph {
			return true
		}
	}
	return false
}
