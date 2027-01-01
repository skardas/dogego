// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"dogego/chain"
	"dogego/clock"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

const defaultGenerateMaxTries = 1_000_000
const rebootTestnetGenerateMaxTries = 10_000_000

func effectiveGenerateMaxTries(p chain.Params, maxTries uint64) uint64 {
	// Honor an explicit caller budget. Only raise the default when the caller
	// left maxtries unset (0) on reboot testnet.
	if maxTries == 0 {
		if p.IsRebootTestnet() {
			return rebootTestnetGenerateMaxTries
		}
		return defaultGenerateMaxTries
	}
	return maxTries
}

// execGenerateToAddress mines up to nblocks legacy blocks paying to address (Core generatetoaddress).
// Merge-mined heights require createauxblock instead.
func execGenerateToAddress(
	j HeaderJournal,
	aux *store.HeaderAuxJournal,
	paths *DataPaths,
	raw *store.RawBlockStore,
	pool *mempool.Pool,
	txIndex *store.TxIndex,
	chainName string,
	params []json.RawMessage,
) (interface{}, int, string) {
	if len(params) < 2 || len(params) > 4 {
		return nil, -32602, "Wrong number of arguments"
	}
	var nblocks float64
	if err := json.Unmarshal(params[0], &nblocks); err != nil {
		return nil, -8, "generatetoaddress: invalid nblocks"
	}
	if nblocks < 1 || nblocks != float64(int64(nblocks)) {
		return nil, -8, "generatetoaddress: nblocks must be a positive integer"
	}
	var addr string
	if err := json.Unmarshal(params[1], &addr); err != nil {
		return nil, -8, "generatetoaddress: address must be a string"
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, -8, "generatetoaddress: address required"
	}
	maxTries := uint64(0)
	if len(params) > 2 && strings.TrimSpace(string(params[2])) != "null" {
		var mt float64
		if err := json.Unmarshal(params[2], &mt); err != nil || mt < 1 || mt != float64(uint64(mt)) {
			return nil, -8, "generatetoaddress: invalid maxtries"
		}
		maxTries = uint64(mt)
	}
	if code, msg := parseOptionalMaxTriesAuxPow(params, 2, 3, "generatetoaddress"); code != 0 {
		return nil, code, msg
	}
	mineAuxPow := false
	if len(params) > 3 && strings.TrimSpace(string(params[3])) != "null" {
		var a float64
		_ = json.Unmarshal(params[3], &a)
		mineAuxPow = a != 0
	}
	payout, err := coinbasePayoutScript(chainName, addr)
	if err != nil {
		if strings.Contains(err.Error(), "invalid") {
			return nil, -5, "Error: Invalid address"
		}
		return nil, -8, "generatetoaddress: " + err.Error()
	}
	h160, legacyErr := p2pkhScriptFromAddress(chainName, addr)
	hj, ok := j.(*store.HeaderJournal)
	if !ok || hj == nil {
		return nil, -1, "generatetoaddress: header journal not available"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	p, err := chain.ParamsFor(net)
	if err != nil {
		return nil, -1, err.Error()
	}
	out := make([]interface{}, 0, int(nblocks))
	for i := 0; i < int(nblocks); i++ {
		var display string
		var payload []byte
		if net == chain.Regtest {
			if tip, terr := hj.TipHeight(); terr == nil {
				if err := consensus.CheckPSTBOutputs(&wire.Tx{Vout: []wire.TxOut{{PkScript: payout}}}, consensusFlagsForNext(tip+1, net)); err != nil {
					return nil, -8, "generatetoaddress: P2PKH coinbase payouts are invalid once DIP-PSTB is active; use a P2SH or P2MR address"
				}
				if msg := p2mrPayoutInactive(payout, tip+1, net); msg != "" {
					return nil, -8, "generatetoaddress: " + msg
				}
			}
			display, payload, err = mineRegtestBlockToAddress(hj, raw, paths, pool, txIndex, net, payout, maxTries, mineAuxPow)
		} else {
			if legacyErr != nil {
				return nil, -5, "Error: Invalid address"
			}
			display, payload, err = mineLegacyBlockToAddress(hj, raw, paths, pool, txIndex, p, net, h160, maxTries)
		}
		if err != nil {
			return nil, -1, "generatetoaddress: " + err.Error()
		}
		if paths != nil && raw != nil {
			hexPayload := hex.EncodeToString(payload)
			res, code, msg := execSubmitBlock(j, aux, raw, paths, chainName, []json.RawMessage{
				json.RawMessage(`"` + hexPayload + `"`),
			})
			if code != 0 {
				return nil, code, msg
			}
			if s, ok := res.(string); ok && s != "" {
				return nil, -1, "generatetoaddress: " + s
			}
		} else {
			tip, err := hj.TipHeight()
			if err != nil {
				return nil, -1, "generatetoaddress: " + err.Error()
			}
			if _, err := consensus.ExtendHeadersFromPayload(hj, aux, p, payload, tip, clock.UnixNow()); err != nil {
				return nil, -1, "generatetoaddress: " + err.Error()
			}
		}
		out = append(out, display)
	}
	return out, 0, ""
}

func mineLegacyBlockToAddress(j *store.HeaderJournal, raw *store.RawBlockStore, paths *DataPaths, pool *mempool.Pool, ix *store.TxIndex, p chain.Params, net chain.Network, h160 [20]byte, maxTries uint64) (display string, payload []byte, err error) {
	tip, _, _ := activeChainFromJournal(j, raw, paths)
	next := tip + 1
	dc := consensus.LookupConsensus(net, next)
	if !dc.AllowLegacyBlocks {
		return "", nil, fmt.Errorf("height %d requires merge-mined auxpow blocks; use createauxblock", next)
	}
	h80tip, err := j.ReadHeaderAt(tip)
	if err != nil {
		return "", nil, err
	}
	mtp, err := medianTimePastAfterPrev(j, tip)
	if err != nil {
		return "", nil, err
	}
	cur := blockTimeAboveMTP(mtp)
	blockTime := uint32(cur)
	bits, err := consensus.NextBlockBits(j, net, next, blockTime)
	if err != nil {
		return "", nil, err
	}
	pkScript := consensus.P2PKHPkScript(h160)
	var tipHdr [80]byte
	copy(tipHdr[:], h80tip)
	prevLE := pow.BlockHashLE(tipHdr[:])
	subsidy := consensus.BlockSubsidy(next, prevLE, net)
	extraTxs, mempoolFees := legacyBlockMempoolTxs(pool, ix, raw, paths, j, next, net)
	coin := consensus.BuildCoinbaseTx(next, subsidy+mempoolFees, pkScript)
	txs := make([]*wire.Tx, 0, 1+len(extraTxs))
	txs = append(txs, coin)
	txs = append(txs, extraTxs...)
	consensus.AddWitnessCommitment(txs, next, net)
	merkle := wire.BlockMerkleRoot(txs)
	var h80 [80]byte
	binary.LittleEndian.PutUint32(h80[0:4], consensus.ComputeBlockVersion(j, net, tip))
	copy(h80[4:36], prevLE[:])
	copy(h80[36:68], merkle[:])
	binary.LittleEndian.PutUint32(h80[68:72], blockTime)
	binary.LittleEndian.PutUint32(h80[72:76], bits)
	if !p.RelaxedPoW {
		if err := mineLegacyHeader(&h80, next, 0, effectiveGenerateMaxTries(p, maxTries), consensus.PowLimitHexForParams(p)); err != nil {
			return "", nil, err
		}
	}
	buf, err := serializeBlockPayload(h80[:], nil, txs)
	if err != nil {
		return "", nil, err
	}
	display = pow.BlockHashHex(h80[:])
	return display, buf, nil
}

// mineLegacyHeader searches at most maxTries nonces without wrapping.
func mineLegacyHeader(header *[80]byte, height int64, firstNonce uint32, maxTries uint64, limitHex string) error {
	bits := binary.LittleEndian.Uint32(header[72:76])
	deadline := time.Now().Add(2 * time.Minute)
	for attempt := uint64(0); attempt < maxTries && uint64(firstNonce)+attempt < 1<<32; attempt++ {
		if attempt&0x3ff == 0 && time.Now().After(deadline) {
			return fmt.Errorf("generate timed out after 2 minutes at height %d", height)
		}
		binary.LittleEndian.PutUint32(header[76:80], firstNonce+uint32(attempt))
		ph := pow.ScryptHashLE(header[:])
		if pow.CheckProofOfWorkLE(ph, bits, limitHex) == nil {
			return nil
		}
	}
	return fmt.Errorf("exceeded maxtries (%d) mining block at height %d", maxTries, height)
}

// blockTemplatePrevOutView resolves mempool inputs from the connected UTXO set,
// then the transaction index. Core's block assembler reads CoinsTip. A lagging
// txindex must not drop spendable mempool transactions from the template.
func blockTemplatePrevOutView(pool *mempool.Pool, ix *store.TxIndex, raw *store.RawBlockStore, paths *DataPaths) consensus.PrevOutView {
	if paths != nil && paths.Utxo != nil {
		return consensus.AdmissionPrevOutViewWithUtxo(pool, paths.Utxo, ix, raw)
	}
	return consensus.AdmissionPrevOutView(pool, ix, raw)
}

// legacyBlockMempoolTxs selects mempool transactions for a legacy block (same greedy policy as getblocktemplate).
func legacyBlockMempoolTxs(pool *mempool.Pool, ix *store.TxIndex, raw *store.RawBlockStore, paths *DataPaths, j HeaderJournal, next int64, net chain.Network) ([]*wire.Tx, int64) {
	if pool == nil {
		return nil, 0
	}
	view := blockTemplatePrevOutView(pool, ix, raw, paths)
	sel, err := consensus.SelectBlockTemplateTxsAt(pool, view, consensus.MaxBlockWeight, consensus.TemplateTarget{Height: next, Net: net, Journal: templateJournal(j)})
	if err != nil || len(sel.Txs) == 0 {
		return nil, sel.TotalFees
	}
	out := make([]*wire.Tx, 0, len(sel.Txs))
	for _, ent := range sel.Txs {
		rawTx, err := hex.DecodeString(ent.Data)
		if err != nil {
			continue
		}
		tx, err := wire.DeserializeTx(rawTx)
		if err != nil {
			continue
		}
		out = append(out, tx)
	}
	return out, sel.TotalFees
}

// templateJournal returns j as the header chain a template extends, or a
// true nil interface.
func templateJournal(j HeaderJournal) consensus.HeaderChain {
	if j == nil {
		return nil
	}
	if hj, ok := j.(*store.HeaderJournal); ok && hj == nil {
		return nil
	}
	return j
}

// p2mrPayoutInactive refuses a P2MR coinbase payout in a block where P2MR
// is not active yet: the output would be anyone-can-spend.
func p2mrPayoutInactive(payout []byte, next int64, net chain.Network) string {
	if _, ok := p2mr.ParseScriptPubKey(payout); ok && !consensus.P2MRActive(next, net) {
		return fmt.Sprintf("P2MR payouts are not valid before P2MR activates (next block %d)", next)
	}
	return ""
}
