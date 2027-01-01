// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

const pstbCPFPSignRounds = 5

// coreFormatMoney is Core FormatMoney: at least two decimals, trailing
// zeros removed.
func coreFormatMoney(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	str := fmt.Sprintf("%d.%08d", n/consensus.KoinuPerCoin, n%consensus.KoinuPerCoin)
	for strings.HasSuffix(str, "0") && len(str)-strings.IndexByte(str, '.') > 3 {
		str = str[:len(str)-1]
	}
	if neg {
		str = "-" + str
	}
	return str
}

// execCreatePSTBCPFP is Core's createpstbcpfp (src/wallet/pstbcpfp.cpp): it
// signs a child that spends one P2MR output of a PSTB sweep back to the same
// key, minus the child fee. Nothing is broadcast.
//
//	createpstbcpfp "sweep_hex" vout child_fee_koinu ( {"fee_rate":n,"max_fee":n,"allow_high_fee":bool} )
//
// The child is signed with the stateless signers only, so fee retries never
// use a stateful SHRINCS position.
func execCreatePSTBCPFP(chainName string, paths *DataPaths, pool *mempool.Pool, txIndex *store.TxIndex, blocks *store.RawBlockStore, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 3 || len(params) > 4 {
		return nil, -32602, "Wrong number of arguments"
	}
	var raw string
	if json.Unmarshal(params[0], &raw) != nil || len(raw) > 2*maxRawTxBytes {
		return nil, -22, "TX decode failed"
	}
	rawBytes, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(rawBytes) == 0 {
		return nil, -22, "TX decode failed"
	}
	parent, err := wire.DeserializeTx(rawBytes)
	if err != nil {
		return nil, -22, "TX decode failed"
	}
	var index int64
	if json.Unmarshal(params[1], &index) != nil || strings.TrimSpace(string(params[1])) == "null" || index < 0 || index > 0xffffffff {
		return nil, -8, "vout must be a non-negative integer"
	}
	vout := uint32(index)
	var fee int64
	if json.Unmarshal(params[2], &fee) != nil || strings.TrimSpace(string(params[2])) == "null" {
		return nil, -8, "child_fee_koinu must be an integer number of koinu"
	}
	var feeRate, maxFee int64
	allowHighFee := false
	if len(params) == 4 && strings.TrimSpace(string(params[3])) != "null" {
		var opts map[string]json.RawMessage
		if json.Unmarshal(params[3], &opts) != nil {
			return nil, -3, "Expected type object"
		}
		keys := make([]string, 0, len(opts))
		for k := range opts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k != "fee_rate" && k != "max_fee" && k != "allow_high_fee" {
				return nil, -8, "Unknown option: " + k
			}
		}
		for k, dst := range map[string]*int64{"fee_rate": &feeRate, "max_fee": &maxFee} {
			if v, ok := opts[k]; ok && strings.TrimSpace(string(v)) != "null" {
				amt, code, msg := coreAmountFromValue(v)
				if code != 0 {
					return nil, code, msg
				}
				*dst = amt
			}
		}
		if v, ok := opts["allow_high_fee"]; ok {
			allowHighFee = strings.TrimSpace(string(v)) == "true"
		}
	}
	if (feeRate > 0 && fee != 0) || (feeRate <= 0 && fee <= 0) {
		return nil, -8, "Give a positive child_fee_koinu, or 0 with a positive fee_rate"
	}
	if fee < 0 || fee > consensus.MaxMoney {
		return nil, -8, "child_fee_koinu out of range"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if paths == nil || paths.Utxo == nil {
		return nil, -8, "UTXO view unavailable"
	}
	height := paths.Utxo.TipHeight() + 1
	if !consensus.PSTBActive(height, net) {
		return nil, -8, "PSTB is not active for the next block"
	}
	if pstb.CheckFrame(parent) != nil || uint64(vout) >= uint64(len(parent.Vout)) {
		return nil, -8, "Expected a signed PSTB sweep and a valid output index"
	}
	if pool == nil {
		pool = mempool.New(0)
	}
	parentTxid := txidToRPC(parent.TxHash())
	adm := newMempoolAdmission(pool, txIndex, blocks, j, paths, net)
	tipView := consensus.UtxoPrevOutView{Source: paths.Utxo}
	parentInPool := pool.ContainsTxID(parentTxid)
	var parentFee int64
	var parentSize int
	if parentInPool {
		parentFee, parentSize = pooledFeeSize(pool, parent, adm.View)
	} else {
		for _, in := range parent.Vin {
			if _, ok := tipView.Lookup(in.PrevHash, in.PrevIdx); !ok {
				return nil, -8, "The sweep inputs are not all confirmed and unspent"
			}
		}
		if reason := consensus.PrecheckPSTBPackageParent(pool, parent, adm); reason != "" {
			return nil, -26, "The sweep is not valid for the next block: " + reason
		}
		if parentFee, err = consensus.CheckedTxFee(parent, tipView); err != nil {
			return nil, -8, "The sweep fee is out of range"
		}
		parentSize = consensus.CorePolicyVSize(parent, tipView)
	}

	prev := parent.Vout[vout]
	root, ok := p2mr.ParseScriptPubKey(prev.PkScript)
	if !ok {
		return nil, -8, "Select a P2MR output"
	}
	keys, err := p2mrStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	entry, ok := keys.Lookup(root)
	if !ok {
		return nil, -4, "The selected output is not owned by this wallet"
	}
	if rpcWalletIsLockedOutpoint(paths, parentTxid, vout) {
		return nil, -4, "The selected output is locked"
	}
	signers, err := keys.StatelessSigners(entry)
	if err != nil {
		return nil, -4, err.Error()
	}
	var rolling uint64
	if paths.MempoolMinRelayFee != nil {
		rolling = paths.MempoolMinRelayFee()
	}
	feePol := consensus.NodePackageFeePolicy(rolling)
	maxTxFee := consensus.DefaultMaxAbsurdTxFeeKoinu
	if paths.MempoolLimits != nil {
		if l := paths.MempoolLimits(); l.MaxTxFeeKoinu > 0 {
			maxTxFee = l.MaxTxFeeKoinu
		}
	}

	sign := func(childFee int64) (*wire.Tx, []byte, string) {
		child := &wire.Tx{
			Version: 2,
			Vin:     []wire.TxIn{{PrevHash: parent.TxHash(), PrevIdx: vout, Sequence: 0xfffffffd}},
			Vout:    []wire.TxOut{{Value: prev.Value - childFee, PkScript: prev.PkScript}},
		}
		cache, err := p2mr.NewSigHashCache(child, []p2mr.SpentOutput{{Value: prev.Value, PkScript: prev.PkScript}})
		if err != nil {
			return nil, nil, err.Error()
		}
		child.Vin[0].Witness, err = p2mr.SignInput(child, 0, cache, consensus.GenesisWire(net), signers)
		if err != nil {
			return nil, nil, err.Error()
		}
		encoded, err := child.Serialize()
		if err != nil {
			return nil, nil, err.Error()
		}
		return child, encoded, ""
	}
	// need is Core's child fee for this child size: the fee_rate target
	// minus the sweep fee (or the given fee), and at least the child's own
	// fee floor.
	need := func(child *wire.Tx, size int) int64 {
		n := fee
		if feeRate > 0 {
			n = (feeRate*int64(parentSize+size) + 999) / 1000
			n -= parentFee
			if n < 0 {
				n = 0
			}
		}
		if floor := feePol.StandaloneRequiredFee(child, size); floor > n {
			n = floor
		}
		return n
	}
	childFee := fee
	if feeRate > 0 {
		childFee = 0
	}
	var child *wire.Tx
	var encoded []byte
	var childSize int
	childView := consensus.MultiPrevOutView{pstbParentOutputs{parent}, tipView}
	for round := 0; ; round++ {
		if childFee >= prev.Value {
			return nil, -8, "The child fee consumes the selected output"
		}
		var why string
		child, encoded, why = sign(childFee)
		if why != "" {
			return nil, -4, why
		}
		childSize = consensus.CorePolicyVSize(child, childView)
		n := need(child, childSize)
		if childFee >= n {
			break
		}
		if round >= pstbCPFPSignRounds {
			return nil, -4, "The signed child size did not settle"
		}
		childFee = n // sign again: the signed size decides
	}
	if consensus.IsOutputDustEffective(child.Vout[0], consensus.DefaultStandardPolicy(), consensus.MinRelayTxFeePerKB()) {
		return nil, -8, "The child change would be dust"
	}
	if maxFee > 0 && childFee > maxFee {
		return nil, -4, fmt.Sprintf("The child fee %s DOGE is higher than max_fee (%s DOGE)", coreFormatMoney(childFee), coreFormatMoney(maxFee))
	}
	if !allowHighFee && maxTxFee > 0 && childFee > maxTxFee {
		return nil, -4, fmt.Sprintf("The child fee %s DOGE is higher than -maxtxfee (%s DOGE). Use allow_high_fee to override.", coreFormatMoney(childFee), coreFormatMoney(maxTxFee))
	}
	limit := int64(consensus.MaxMoney)
	if !allowHighFee && maxTxFee > 0 {
		limit = maxTxFee
	}
	if parentFee+childFee > limit {
		return nil, -4, fmt.Sprintf("The package fee %s DOGE is higher than the maximum fee (%s DOGE)", coreFormatMoney(parentFee+childFee), coreFormatMoney(limit))
	}
	if !parentInPool {
		fees, err := consensus.ComputePackageFees([]*wire.Tx{parent, child}, tipView, feePol)
		if err == nil && fees.PackageFee < fees.RequiredFee {
			return nil, -8, fmt.Sprintf("The package fee is too low: the child must pay at least %s DOGE", coreFormatMoney(fees.RequiredFee-parentFee))
		}
	}

	// Check with this node's own rules (nothing is added or sent).
	opt := consensus.PSTBPackageOptions{Fee: feePol, MaxPackageFee: maxTxFee, RequirePSTBPhase: true}
	if allowHighFee {
		opt.MaxPackageFee = -1
	}
	res, dryErr := consensus.DryRunPSTBPackage(pool, consensus.PackageTx{Raw: rawBytes, Tx: parent}, consensus.PackageTx{Raw: encoded, Tx: child}, adm, opt)
	accepts := dryErr == nil && res.Accepted
	packageSize := int64(parentSize + childSize)
	if res.ChildSize > 0 {
		packageSize = int64(parentSize + res.ChildSize)
	}
	packageFee := parentFee + childFee
	childHex := hex.EncodeToString(encoded)
	out := map[string]any{
		"hex":                   childHex,
		"txid":                  txidToRPC(child.TxHash()),
		"parent_txid":           parentTxid,
		"package":               []string{raw, childHex},
		"child_fee_koinu":       childFee,
		"package_fee_koinu":     packageFee,
		"package_vsize":         packageSize,
		"package_koinu_per_kvb": float64(packageFee) * 1000 / float64(packageSize),
		"parent_fee":            float64(parentFee) / 1e8,
		"child_fee":             float64(childFee) / 1e8,
		"package_fee":           float64(packageFee) / 1e8,
		"package_size":          packageSize,
		"package_feerate":       float64(packageFee*1000/packageSize) / 1e8,
		"total_migration_cost":  float64(packageFee) / 1e8,
		"node_accepts":          accepts,
	}
	if res.RequiredFee > 0 {
		out["required_fee"] = float64(res.RequiredFee) / 1e8
	}
	if !accepts {
		out["node_reason"] = consensus.PackageRejectReason(dryErr)
	}
	if parentInPool {
		out["submit"] = "sendrawtransaction with hex (the sweep is in the mempool), or submitpackage with package"
	} else {
		out["submit"] = "submitpackage with package"
	}
	return out, 0, ""
}

// pstbParentOutputs exposes the unconfirmed sweep's outputs to the child.
type pstbParentOutputs struct{ tx *wire.Tx }

func (v pstbParentOutputs) Lookup(h [32]byte, idx uint32) (consensus.PrevOut, bool) {
	if v.tx == nil || h != v.tx.TxHash() || uint64(idx) >= uint64(len(v.tx.Vout)) {
		return consensus.PrevOut{}, false
	}
	o := v.tx.Vout[idx]
	return consensus.PrevOut{Value: o.Value, PkScript: o.PkScript}, true
}
