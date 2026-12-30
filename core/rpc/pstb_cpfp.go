// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"encoding/json"

	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/wire"
)

// execCreatePSTBCPFP signs only a self-spend. The explicitly selected output
// bounds the funds available; no other wallet coins are selected or broadcast.
func execCreatePSTBCPFP(chainName string, paths *DataPaths, params []json.RawMessage) (interface{}, int, string) {
	var raw string
	var index *uint32
	var fee int64
	if len(params) != 3 || json.Unmarshal(params[0], &raw) != nil || len(raw) > 2*maxRawTxBytes ||
		json.Unmarshal(params[1], &index) != nil || index == nil || json.Unmarshal(params[2], &fee) != nil || fee <= 0 {
		return nil, -8, "createpstbcpfp requires sweep_hex, vout and a positive child fee in integer koinu"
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
	pkg, code, msg := decodeSubmitPackage([]string{raw}, false)
	if code != 0 {
		return nil, code, msg
	}
	parent := pkg[0].tx
	if pstb.CheckFrame(parent) != nil || uint64(*index) >= uint64(len(parent.Vout)) {
		return nil, -8, "expected a signed PSTB sweep and a valid output index"
	}
	flags := consensus.ScriptVerifyPSTB | consensus.ScriptVerifyP2MR | consensus.ScriptVerifyWitness
	view := consensus.UtxoPrevOutView{Source: paths.Utxo}
	if err := consensus.CheckTransactionFlags(parent, true, flags); err != nil {
		return nil, -8, err.Error()
	}
	if err := consensus.CheckTxInputsAtHeight(parent, view, height, net); err != nil {
		return nil, -8, err.Error()
	}
	if err := consensus.VerifyScriptFlagsEnv(parent, view, flags, net, &consensus.PSTBEnv{Height: height}); err != nil {
		return nil, -8, "sweep verification: " + err.Error()
	}
	prev := parent.Vout[*index]
	root, ok := p2mr.ParseScriptPubKey(prev.PkScript)
	if !ok {
		return nil, -8, "select a P2MR payment or change output"
	}
	if fee >= prev.Value {
		return nil, -8, "child fee consumes the selected output"
	}
	change := wire.TxOut{Value: prev.Value - fee, PkScript: prev.PkScript}
	if consensus.IsOutputDustEffective(change, consensus.DefaultStandardPolicy(), consensus.MinRelayTxFeePerKB()) {
		return nil, -8, "child change would be dust"
	}
	keys, err := p2mrStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	entry, ok := keys.Lookup(root)
	if !ok {
		return nil, -4, "selected output is not owned by this wallet"
	}
	// Fee retries must not consume stateful SHRINCS positions.
	signers, err := keys.StatelessSigners(entry)
	if err != nil {
		return nil, -4, err.Error()
	}
	child := &wire.Tx{
		Version: 2,
		Vin:     []wire.TxIn{{PrevHash: parent.TxHash(), PrevIdx: *index, Sequence: 0xfffffffd}},
		Vout:    []wire.TxOut{change},
	}
	cache, err := p2mr.NewSigHashCache(child, []p2mr.SpentOutput{{Value: prev.Value, PkScript: prev.PkScript}})
	if err != nil {
		return nil, -8, err.Error()
	}
	child.Vin[0].Witness, err = p2mr.SignInput(child, 0, cache, consensus.GenesisWire(net), signers)
	if err != nil {
		return nil, -4, err.Error()
	}
	encoded, err := child.Serialize()
	if err != nil {
		return nil, -4, err.Error()
	}
	pair := []*wire.Tx{parent, child}
	total, size, err := consensus.PackageTxsFeeSize(pair, view)
	if err != nil {
		return nil, -8, err.Error()
	}
	if err := consensus.CheckMinRelayFeePackageTxs(pair, view, localMinRelayFeeFromPaths(paths)); err != nil {
		return nil, -8, err.Error()
	}
	childHex := hex.EncodeToString(encoded)
	return map[string]any{
		"hex":                   childHex,
		"txid":                  txidToRPC(child.TxHash()),
		"parent_txid":           txidToRPC(parent.TxHash()),
		"package":               []string{raw, childHex},
		"child_fee_koinu":       fee,
		"package_fee_koinu":     total,
		"package_vsize":         size,
		"package_koinu_per_kvb": float64(total) * 1000 / float64(size),
	}, 0, ""
}
