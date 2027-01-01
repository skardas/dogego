// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

type pendingAuxBlock struct {
	height      int64
	header80    [80]byte
	txRaws      [][]byte
	coinValue   int64
	displayHash string
}

// ValidMiningAddress checks the network and scheduled payout formats.
// The miner checks activation again for each candidate height.
func ValidMiningAddress(net chain.Network, addr string) bool {
	_, err := coinbasePayoutScript(net.RPCChainName(), addr)
	return err == nil
}

// coinbasePayoutScript returns the payout scriptPubKey for a mining address:
// P2PKH, P2SH or a native witness (P2MR) address. After DIP-PSTB activation
// a P2PKH payout makes the block invalid, so pools must use another type.
func coinbasePayoutScript(chainName, addr string) ([]byte, error) {
	if h160, err := p2pkhScriptFromAddress(chainName, addr); err == nil {
		return consensus.P2PKHPkScript(h160), nil
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, err
	}
	p, err := chain.ParamsFor(net)
	if err != nil {
		return nil, err
	}
	if v, h, err := chain.Base58CheckDecode(addr); err == nil && v == p.ScriptHashAddrID {
		return append(append([]byte{0xa9, 0x14}, h[:]...), 0x87), nil
	}
	if spk, err := chain.P2MRScriptFromAddress(net, addr); err == nil {
		// Where P2MR is not scheduled a v2 output is anyone-can-spend.
		if consensus.P2MRActivationHeight(net) == consensus.NoActivationHeight {
			return nil, fmt.Errorf("P2MR payouts are not enabled on this network")
		}
		return spk, nil
	}
	return nil, fmt.Errorf("invalid coinbase payout address")
}

func p2pkhScriptFromAddress(chainName, addr string) ([20]byte, error) {
	var z [20]byte
	m, code, msg := ValidateAddressString(chainName, addr)
	if code != 0 {
		return z, fmt.Errorf("%s", msg)
	}
	if valid, _ := m["isvalid"].(bool); !valid {
		return z, fmt.Errorf("invalid coinbase payout address")
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return z, err
	}
	p, err := chain.ParamsFor(net)
	if err != nil {
		return z, err
	}
	v, h160, err := chain.Base58CheckDecode(addr)
	if err != nil || v != p.PubkeyHashAddrID {
		return z, fmt.Errorf("invalid coinbase payout address")
	}
	return h160, nil
}

func execCreateAuxBlock(
	j HeaderJournal,
	pool *mempool.Pool,
	txIndex *store.TxIndex,
	rawBlocks *store.RawBlockStore,
	chainName string,
	paths *DataPaths,
	params []json.RawMessage,
) (interface{}, int, string) {
	if len(params) != 1 {
		return nil, -32602, "Wrong number of arguments"
	}
	var addr string
	if err := json.Unmarshal(params[0], &addr); err != nil {
		return nil, -8, "createauxblock: address must be a string"
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, -8, "createauxblock: address required"
	}
	return buildAuxBlockTemplate(j, pool, txIndex, rawBlocks, chainName, paths, addr)
}

func execGetAuxBlock(
	j HeaderJournal,
	pool *mempool.Pool,
	txIndex *store.TxIndex,
	rawBlocks *store.RawBlockStore,
	chainName string,
	paths *DataPaths,
	params []json.RawMessage,
) (interface{}, int, string) {
	if len(params) != 0 && len(params) != 2 {
		return nil, -32602, "Wrong number of arguments"
	}
	if len(params) == 0 {
		return nil, -8, "getauxblock: without arguments requires a wallet in Dogecoin Core; use createauxblock <address> in DogeGo"
	}
	if _, code, msg := parseOneBlockHashParam([]json.RawMessage{params[0]}, "getauxblock"); code != 0 {
		return nil, code, msg
	}
	return submitAuxBlockSolution(j, paths, rawBlocks, chainName, params)
}

func execSubmitAuxBlock(
	j HeaderJournal,
	paths *DataPaths,
	rawBlocks *store.RawBlockStore,
	chainName string,
	params []json.RawMessage,
) (interface{}, int, string) {
	if len(params) != 2 {
		return nil, -32602, "Wrong number of arguments"
	}
	return submitAuxBlockSolution(j, paths, rawBlocks, chainName, params)
}

func buildAuxBlockTemplate(
	j HeaderJournal,
	pool *mempool.Pool,
	txIndex *store.TxIndex,
	rawBlocks *store.RawBlockStore,
	chainName string,
	paths *DataPaths,
	payoutAddr string,
) (interface{}, int, string) {
	if j == nil {
		return nil, -1, "createauxblock: header journal not available"
	}
	pkScript, err := coinbasePayoutScript(chainName, payoutAddr)
	if err != nil {
		if strings.Contains(err.Error(), "invalid") {
			return nil, -5, "Invalid coinbase payout address"
		}
		return nil, -8, "createauxblock: " + err.Error()
	}
	tip, _, _ := activeChainFromJournal(j, rawBlocks, paths)
	h80, err := j.ReadHeaderAt(tip)
	if err != nil || len(h80) != 80 {
		return nil, -1, "createauxblock: header read failed"
	}
	tipHashHex := pow.BlockHashHex(h80)
	globalAuxCache.onTipChange(tipHashHex)
	next := tip + 1
	net := networkFromChainName(chainName)
	dc := consensus.LookupConsensus(net, next)
	if dc.AllowLegacyBlocks {
		return nil, -1, "createauxblock: merge-mining is not yet active at the next block height"
	}
	if err := consensus.CheckPSTBOutputs(&wire.Tx{Vout: []wire.TxOut{{PkScript: pkScript}}}, consensusFlagsForNext(next, net)); err != nil {
		return nil, -8, "createauxblock: P2PKH payouts are invalid once DIP-PSTB is active; use a P2SH or P2MR address"
	}
	if msg := p2mrPayoutInactive(pkScript, next, net); msg != "" {
		return nil, -8, "createauxblock: " + msg
	}
	scriptKey := hex.EncodeToString(pkScript)
	var mempoolSeq uint64
	if pool != nil {
		mempoolSeq = pool.ChangeSequence()
	}
	if cached, ok := globalAuxCache.getByScript(scriptKey, mempoolSeq); ok {
		return auxBlockTemplateResponse(cached, h80, dc), 0, ""
	}
	var prevLE [32]byte
	copy(prevLE[:], h80[4:36])
	subsidy := consensus.BlockSubsidy(next, prevLE, net)
	weightLimit := 0 // Core BlockAssembler defaults unless -blockmaxweight
	if paths != nil && paths.BlockMaxWeight > 0 {
		weightLimit = paths.BlockMaxWeight
	}
	view := blockTemplatePrevOutView(pool, txIndex, rawBlocks, paths)
	sel, _ := consensus.SelectBlockTemplateTxsAt(pool, view, weightLimit, consensus.TemplateTarget{Height: next, Net: net, Journal: templateJournal(j)})
	var feeTotal int64
	for _, ent := range sel.Txs {
		feeTotal += ent.Fee
	}
	coin := consensus.BuildCoinbaseTx(next, subsidy+feeTotal, pkScript)
	var txs []*wire.Tx
	txs = append(txs, coin)
	for _, ent := range sel.Txs {
		raw, err := hex.DecodeString(ent.Data)
		if err != nil {
			continue
		}
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		txs = append(txs, tx)
	}
	consensus.AddWitnessCommitment(txs, next, net)
	merkle := wire.BlockMerkleRoot(txs)
	mtp, err := medianTimePastAfterPrev(j, tip)
	if err != nil {
		return nil, -1, "createauxblock: " + err.Error()
	}
	cur := blockTimeAboveMTP(mtp)
	bitsU, err := consensus.NextBlockBits(j, net, next, uint32(cur))
	if err != nil {
		return nil, -1, "createauxblock: next bits: " + err.Error()
	}
	// Core AuxpowMiner sets VERSION_AUXPOW on the template before hashing it.
	// Mainnet/testnet already carry it at auxpow heights; regtest's
	// CreateNewBlock version (0x00620004) does not.
	ver := consensus.ComputeBlockVersion(j, net, tip) | versionAuxpowFlag
	var hdr primitivesBlockHeader
	hdr.Version = int32(ver)
	tipHashLE := pow.BlockHashLE(h80)
	copy(hdr.PrevBlock[:], tipHashLE[:])
	hdr.MerkleRoot = merkle
	hdr.Timestamp = uint32(cur)
	hdr.Bits = bitsU
	hdr.Nonce = 0
	h80out := hdr.encode()
	display := pow.BlockHashHex(h80out[:])
	txRaws := make([][]byte, len(txs))
	for i, tx := range txs {
		raw, err := tx.Serialize()
		if err != nil {
			return nil, -1, "createauxblock: tx serialize: " + err.Error()
		}
		txRaws[i] = raw
	}
	pending := &pendingAuxBlock{
		height:      next,
		header80:    h80out,
		txRaws:      txRaws,
		coinValue:   coin.Vout[0].Value,
		displayHash: display,
	}
	globalAuxCache.put(scriptKey, display, mempoolSeq, pending)
	return auxBlockTemplateResponse(pending, h80, dc), 0, ""
}

func auxBlockTemplateResponse(p *pendingAuxBlock, prevHeader80 []byte, dc consensus.DogeConsensus) map[string]interface{} {
	bitsU := binary.LittleEndian.Uint32(p.header80[72:76])
	return map[string]interface{}{
		"hash":              p.displayHash,
		"chainid":           dc.AuxpowChainID,
		"previousblockhash": pow.BlockHashHex(prevHeader80),
		"coinbasevalue":     p.coinValue,
		"bits":              pow.BitsHex(bitsU),
		"height":            p.height,
		"target":            pow.TargetHexFromCompact(bitsU),
		"dogego_note":       "template includes mempool txs selected like getblocktemplate; submit solved auxpow via submitauxblock or getauxblock <hash> <auxpow>",
	}
}

// primitivesBlockHeader avoids importing primitives in rpc for a single encode.
type primitivesBlockHeader struct {
	Version    int32
	PrevBlock  [32]byte
	MerkleRoot [32]byte
	Timestamp  uint32
	Bits       uint32
	Nonce      uint32
}

func (h *primitivesBlockHeader) encode() [80]byte {
	var b [80]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(h.Version))
	copy(b[4:36], h.PrevBlock[:])
	copy(b[36:68], h.MerkleRoot[:])
	binary.LittleEndian.PutUint32(b[68:72], h.Timestamp)
	binary.LittleEndian.PutUint32(b[72:76], h.Bits)
	binary.LittleEndian.PutUint32(b[76:80], h.Nonce)
	return b
}

func submitAuxBlockSolution(
	j HeaderJournal,
	paths *DataPaths,
	rawBlocks *store.RawBlockStore,
	chainName string,
	params []json.RawMessage,
) (interface{}, int, string) {
	hash, code, msg := parseOneBlockHashParam([]json.RawMessage{params[0]}, "submitauxblock")
	if code != 0 {
		return nil, code, msg
	}
	var auxhex string
	if err := json.Unmarshal(params[1], &auxhex); err != nil {
		return nil, -8, "submitauxblock: auxpow must be a hex string"
	}
	auxhex = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(auxhex), "0x"))
	if len(auxhex)%2 != 0 {
		return nil, -8, "submitauxblock: AuxPow decode failed"
	}
	auxRaw, err := hex.DecodeString(auxhex)
	if err != nil {
		return nil, -8, "submitauxblock: AuxPow decode failed"
	}
	pending, ok := globalAuxCache.getByHash(hash)
	if !ok {
		return nil, -8, "submitauxblock: block hash unknown (create a template with createauxblock first)"
	}
	aux, err := wire.ReadAuxPow(bytes.NewReader(auxRaw))
	if err != nil {
		return nil, -8, "submitauxblock: AuxPow decode failed"
	}
	payload, err := assembleAuxBlockPayload(pending, aux)
	if err != nil {
		return nil, -8, "submitauxblock: " + err.Error()
	}
	hexPayload := hex.EncodeToString(payload)
	res, code, msg := execSubmitBlock(j, paths.HeaderAux, rawBlocks, paths, chainName, []json.RawMessage{
		json.RawMessage(`"` + hexPayload + `"`),
	})
	if code != 0 {
		return nil, code, msg
	}
	if s, ok := res.(string); ok && s != "" {
		return false, 0, ""
	}
	return true, 0, ""
}

func assembleAuxBlockPayload(p *pendingAuxBlock, aux *wire.AuxPow) ([]byte, error) {
	if p == nil || aux == nil {
		return nil, fmt.Errorf("nil template or auxpow")
	}
	auxBytes, err := wire.SerializeAuxPow(aux)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_, _ = buf.Write(p.header80[:])
	_, _ = buf.Write(auxBytes)
	if err := wire.WriteCompactSize(&buf, uint64(len(p.txRaws))); err != nil {
		return nil, err
	}
	for _, raw := range p.txRaws {
		_, _ = buf.Write(raw)
	}
	return buf.Bytes(), nil
}
