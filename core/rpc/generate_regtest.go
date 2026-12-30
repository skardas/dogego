// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"dogego/chain"
	"dogego/consensus"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

// versionAuxpowFlag is CPureBlockHeader::VERSION_AUXPOW.
const versionAuxpowFlag = 1 << 8

// serializeBlockPayload writes header80 [+ auxpow] + CompactSize(tx count) + txs.
func serializeBlockPayload(h80 []byte, auxRaw []byte, txs []*wire.Tx) ([]byte, error) {
	var buf bytes.Buffer
	_, _ = buf.Write(h80)
	_, _ = buf.Write(auxRaw)
	if err := wire.WriteCompactSize(&buf, uint64(len(txs))); err != nil {
		return nil, err
	}
	for _, tx := range txs {
		txRaw, err := tx.Serialize()
		if err != nil {
			return nil, err
		}
		_, _ = buf.Write(txRaw)
	}
	return buf.Bytes(), nil
}

// InitCoreAuxPow builds the minimal merge-mining proof of Dogecoin Core
// CAuxPow::initAuxPow for child80 (which must already carry VERSION_AUXPOW):
// a parent block (version 1, null prev, time 0, bits 0) whose only
// transaction is a coinbase with no outputs and scriptSig
// push(reverse(childHash) || 01 00000000000000). The parent nonce is left at 0
// for the caller to grind against the child nBits.
func InitCoreAuxPow(child80 []byte) (*wire.AuxPow, error) {
	if len(child80) != 80 {
		return nil, fmt.Errorf("auxpow child header must be 80 bytes")
	}
	childHash := pow.BlockHashLE(child80)
	input := make([]byte, 0, 40)
	for i := 31; i >= 0; i-- {
		input = append(input, childHash[i])
	}
	input = append(input, 1, 0, 0, 0, 0, 0, 0, 0)
	script := append([]byte{byte(len(input))}, input...) // CScript() << inputData (40-byte direct push)
	cb := &wire.Tx{
		Version: 1,
		Vin: []wire.TxIn{{
			PrevIdx:  0xffffffff,
			Script:   script,
			Sequence: 0xffffffff,
		}},
	}
	merkle := cb.TxHash()
	var parent80 [80]byte
	binary.LittleEndian.PutUint32(parent80[0:4], 1)
	copy(parent80[36:68], merkle[:])
	return &wire.AuxPow{
		Coinbase:       cb,
		ParentHeader80: parent80,
	}, nil
}

// mineRegtestBlockToAddress is Core regtest generateBlocks for one block:
// CreateNewBlock (version SetBaseVersion(4, 0x62), mempool txs), then grind
// the header nonce, or with auxpow initAuxPow and grind the parent nonce.
// Without auxpow the block is neither legacy nor auxpow, which Core accepts
// at every regtest height (including >= 20 where legacy blocks are refused).
func mineRegtestBlockToAddress(j *store.HeaderJournal, raw *store.RawBlockStore, paths *DataPaths, pool *mempool.Pool, ix *store.TxIndex, net chain.Network, h160 [20]byte, maxTries uint64, auxpow bool) (display string, payload []byte, err error) {
	if net != chain.Regtest {
		return "", nil, fmt.Errorf("regtest block assembly on %s", net.Slug())
	}
	tip, _, _ := activeChainFromJournal(j, raw, paths)
	next := tip + 1
	h80tip, err := j.ReadHeaderAt(tip)
	if err != nil {
		return "", nil, err
	}
	mtp, err := medianTimePastAfterPrev(j, tip)
	if err != nil {
		return "", nil, err
	}
	blockTime := uint32(blockTimeAboveMTP(mtp))
	bits, err := consensus.NextBlockBits(j, net, next, blockTime)
	if err != nil {
		return "", nil, err
	}
	prevLE := pow.BlockHashLE(h80tip)
	subsidy := consensus.BlockSubsidy(next, prevLE, net)
	extraTxs, mempoolFees := legacyBlockMempoolTxs(pool, ix, raw, paths, j, next, net)
	coin := consensus.BuildCoinbaseTx(next, subsidy+mempoolFees, consensus.P2PKHPkScript(h160))
	txs := make([]*wire.Tx, 0, 1+len(extraTxs))
	txs = append(txs, coin)
	txs = append(txs, extraTxs...)
	consensus.AddWitnessCommitment(txs, next, net)
	merkle := wire.BlockMerkleRoot(txs)
	ver := consensus.ComputeBlockVersion(j, net, tip)
	if auxpow {
		ver |= versionAuxpowFlag
	}
	var h80 [80]byte
	binary.LittleEndian.PutUint32(h80[0:4], ver)
	copy(h80[4:36], prevLE[:])
	copy(h80[36:68], merkle[:])
	binary.LittleEndian.PutUint32(h80[68:72], blockTime)
	binary.LittleEndian.PutUint32(h80[72:76], bits)
	limit := consensus.PowLimitHexFor(net)
	if maxTries == 0 {
		maxTries = defaultGenerateMaxTries
	}
	var auxRaw []byte
	if !auxpow {
		found := false
		for nonce := uint64(0); nonce < maxTries && nonce <= 0xffffffff; nonce++ {
			binary.LittleEndian.PutUint32(h80[76:80], uint32(nonce))
			if pow.CheckProofOfWorkLE(pow.ScryptHashLE(h80[:]), bits, limit) == nil {
				found = true
				break
			}
		}
		if !found {
			return "", nil, fmt.Errorf("exceeded maxtries (%d) mining block at height %d", maxTries, next)
		}
	} else {
		ap, err := InitCoreAuxPow(h80[:])
		if err != nil {
			return "", nil, err
		}
		found := false
		for nonce := uint64(0); nonce < maxTries && nonce <= 0xffffffff; nonce++ {
			binary.LittleEndian.PutUint32(ap.ParentHeader80[76:80], uint32(nonce))
			if pow.CheckProofOfWorkLE(pow.ScryptHashLE(ap.ParentHeader80[:]), bits, limit) == nil {
				found = true
				break
			}
		}
		if !found {
			return "", nil, fmt.Errorf("exceeded maxtries (%d) mining auxpow block at height %d", maxTries, next)
		}
		if auxRaw, err = wire.SerializeAuxPow(ap); err != nil {
			return "", nil, err
		}
	}
	payload, err = serializeBlockPayload(h80[:], auxRaw, txs)
	if err != nil {
		return "", nil, err
	}
	return pow.BlockHashHex(h80[:]), payload, nil
}
