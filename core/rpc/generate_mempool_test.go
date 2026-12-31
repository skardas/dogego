// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"dogego/chain"
	"dogego/clock"
	"dogego/mempool"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

func TestLegacyBlockMempoolTxsSelectsPoolTx(t *testing.T) {
	var prev [32]byte
	prev[0] = 9
	utxo := store.NewUtxoCache()
	utxo.SetTipHeightForTest(0)
	var op [36]byte
	copy(op[:32], prev[:])
	utxo.AddUtxoForTest(op, store.UtxoEntry{Value: 10_000_000_000, PkScript: []byte{0x51}, Height: 0})
	paths := &DataPaths{Utxo: utxo}
	pool := mempool.New(100)
	tx := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: prev, PrevIdx: 0, Sequence: wire.SequenceFinal}},
		Vout:    []wire.TxOut{{Value: 9_000_000_000, PkScript: []byte{0x51}}},
	}
	rawTx, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(rawTx); err != nil {
		t.Fatal(err)
	}
	txs, fees := legacyBlockMempoolTxs(pool, nil, nil, paths, nil, 0, chain.RebootTestnet)
	if len(txs) != 1 {
		t.Fatalf("txs=%d want 1", len(txs))
	}
	if fees <= 0 {
		t.Fatalf("fees=%d", fees)
	}
}

// Earlier toolchains retain the original live mining path.
var miningClock func(*testing.T, func(*testing.T))

func TestMineLegacyBlockIncludesMempoolTx(t *testing.T) {
	if testing.Short() {
		t.Skip("live scrypt mining with mempool (run without -short)")
	}
	if runtime.GOOS == "windows" && os.Getenv("DOGEGO_RUN_SCRYPT_MINE") != "1" {
		t.Skip("scrypt mining is slow on windows; set DOGEGO_RUN_SCRYPT_MINE=1 to run")
	}
	if miningClock != nil && os.Getenv("DOGEGO_RUN_SCRYPT_MINE") != "1" {
		// The module also supports Go 1.22, whose timer default predates synctest.
		t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",asynctimerchan=0")
		miningClock(t, func(t *testing.T) { checkMinedMempoolTx(t, true) })
		return
	}
	checkMinedMempoolTx(t, false)
}

func checkMinedMempoolTx(t *testing.T, fixed bool) {
	p, err := chain.ParamsFor(chain.RebootTestnet)
	if err != nil {
		t.Fatal(err)
	}
	g80, err := pow.Header80FromParams(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	j, err := store.OpenHeaderJournal(filepath.Join(dir, "headers.bin"), g80[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawBlockStore(filepath.Join(dir, "rawblocks"))
	if err != nil {
		t.Fatal(err)
	}
	var prev [32]byte
	prev[0] = 9
	utxo := store.NewUtxoCache()
	utxo.SetTipHeightForTest(0)
	var op [36]byte
	copy(op[:32], prev[:])
	utxo.AddUtxoForTest(op, store.UtxoEntry{Value: 10_000_000_000, PkScript: []byte{0x51}, Height: 0})
	paths := &DataPaths{Utxo: utxo}
	pool := mempool.New(100)
	tx := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: prev, PrevIdx: 0, Sequence: wire.SequenceFinal}},
		Vout:    []wire.TxOut{{Value: 9_000_000_000, PkScript: []byte{0x51}}},
	}
	rawTx, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(rawTx); err != nil {
		t.Fatal(err)
	}
	// Keep the real testnet target and nonce search. A fixed timestamp and
	// payout reproduce a solution within the original 250,000 attempts.
	if p.RelaxedPoW {
		t.Fatal("expected real scrypt proof of work")
	}
	pay := [20]byte{0x47}
	addr := chain.Base58CheckEncode(p.PubkeyHashAddrID, pay[:])
	if !fixed {
		addr, err = chain.RandomP2PKHAddress(p)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		defer clock.SetMockUnix(clock.MockUnix())
		clock.SetMockUnix(int64(p.GenesisTime) + 3600)
	}
	h160, err := p2pkhScriptFromAddress("testnet", addr)
	if err != nil {
		t.Fatal(err)
	}
	// Cap attempts so this test does not stall CI/dev boxes.
	_, payload, err := mineLegacyBlockToAddress(j, raw, paths, pool, nil, p, chain.RebootTestnet, h160, 250_000)
	if err != nil {
		if !fixed && miningClock == nil {
			t.Skipf("live mining on Go < 1.25: %v", err)
		}
		t.Fatal(err)
	}
	if len(payload) < 82 {
		t.Fatalf("short block: %d bytes", len(payload))
	}
	t.Logf("mined nonce %d", binary.LittleEndian.Uint32(payload[76:80]))
	if err := wire.ValidateBlockPayload(payload, pow.BlockHashLE(payload[:80])); err != nil {
		t.Fatal(err)
	}
	txs, err := wire.ParseBlockTxs(payload)
	if err != nil || len(txs) != 2 || txs[1].TxHash() != tx.TxHash() {
		t.Fatalf("expected mined mempool transaction: %v", err)
	}
	if payload[80] != 2 {
		t.Fatalf("expected 2 txs in block, got tx count byte %d", payload[80])
	}
}
