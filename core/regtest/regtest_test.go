//go:build regtest

// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package regtest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	regtestGenesisHash = "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5"
	coin               = int64(100_000_000)
)

func TestMain(m *testing.M) {
	code := m.Run()
	Cleanup()
	os.Exit(code)
}

type blockVerbose struct {
	Hash          string   `json:"hash"`
	Height        int64    `json:"height"`
	Version       int64    `json:"version"`
	Bits          string   `json:"bits"`
	Tx            []string `json:"tx"`
	Confirmations int64    `json:"confirmations"`
	PreviousHash  string   `json:"previousblockhash"`
}

func getBlock(t *testing.T, n *Node, hash string) blockVerbose {
	t.Helper()
	var b blockVerbose
	n.Call(&b, "getblock", hash)
	return b
}

func blockAt(t *testing.T, n *Node, h int64) blockVerbose {
	t.Helper()
	var hash string
	n.Call(&hash, "getblockhash", h)
	return getBlock(t, n, hash)
}

type txOutInfo struct {
	Value         float64 `json:"value"`
	Confirmations int64   `json:"confirmations"`
	Coinbase      bool    `json:"coinbase"`
	BestBlock     string  `json:"bestblock"`
}

// getTxOut returns gettxout (nil when spent / unknown).
func getTxOut(t *testing.T, n *Node, txid string, vout int, includeMempool bool) *txOutInfo {
	t.Helper()
	raw, err := n.RPC.CallRaw("gettxout", txid, vout, includeMempool)
	if err != nil {
		t.Fatalf("node%d gettxout: %v", n.Index, err)
	}
	if string(raw) == "null" || len(raw) == 0 {
		return nil
	}
	var out txOutInfo
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("gettxout decode: %v", err)
	}
	return &out
}

// coinbaseInput returns a spendable Input for the coinbase of block height h paid to k.
func coinbaseInput(t *testing.T, n *Node, h int64, k *Key) Input {
	t.Helper()
	b := blockAt(t, n, h)
	out := getTxOut(t, n, b.Tx[0], 0, false)
	if out == nil {
		t.Fatalf("coinbase of block %d not in UTXO set", h)
	}
	return Input{
		OutPoint: OutPoint{TxID: b.Tx[0], Vout: 0},
		Value:    int64(out.Value*1e8 + 0.5),
		PkScript: k.PkScript(),
		Key:      k,
	}
}

func inMempool(t *testing.T, n *Node, txid string) bool {
	t.Helper()
	for _, id := range n.RawMempool() {
		if id == txid {
			return true
		}
	}
	return false
}

func TestRegtestSingleNodeChain(t *testing.T) {
	f := New(t)
	n := f.StartNodes(1, NodeOptions{})[0]
	miner := DeterministicKey(1)

	var gh string
	n.Call(&gh, "getblockhash", 0)
	if gh != regtestGenesisHash {
		t.Fatalf("genesis hash %s want %s", gh, regtestGenesisHash)
	}
	var info map[string]any
	n.Call(&info, "getblockchaininfo")
	if info["chain"] != "regtest" {
		t.Fatalf("getblockchaininfo chain=%v want regtest", info["chain"])
	}

	// Cross the digishield (10) and auxpow (20) boundaries with plain
	// generatetoaddress (Core default auxpow=0: version 0x00620004 blocks).
	n.Generate(30, miner.Address)
	// Merge-mined blocks (generatetoaddress ... auxpow=1, Core initAuxPow).
	aux := n.GenerateAuxPow(5, miner.Address)
	if len(aux) != 5 {
		t.Fatalf("auxpow generate returned %d hashes", len(aux))
	}
	n.Generate(66, miner.Address)
	if got := n.BlockCount(); got != 101 {
		t.Fatalf("block count %d want 101", got)
	}
	for _, h := range []int64{1, 9, 10, 19, 20, 21, 101} {
		b := blockAt(t, n, h)
		if b.Bits != "207fffff" {
			t.Fatalf("height %d bits %s want 207fffff", h, b.Bits)
		}
		if uint32(b.Version)&0xffff00ff != 0x00620004 {
			t.Fatalf("height %d version 0x%x want chain 0x62 base 4", h, b.Version)
		}
	}
	for _, h := range aux {
		b := getBlock(t, n, h)
		if uint32(b.Version)&0x100 == 0 {
			t.Fatalf("auxpow block %s version 0x%x lacks VERSION_AUXPOW", h, b.Version)
		}
	}

	// Subsidy: simplified rewards, halving interval 150 -> 500000 DOGE below 150.
	for _, h := range []int64{1, 20, 101} {
		cb := coinbaseInput(t, n, h, miner)
		if cb.Value != 500_000*coin {
			t.Fatalf("height %d coinbase value %d want %d", h, cb.Value, 500_000*coin)
		}
	}

	n.Call(&info, "getblockchaininfo")
	if info["chain"] != "regtest" || info["blocks"].(float64) != 101 {
		t.Fatalf("getblockchaininfo %v", info)
	}
	if ibd, _ := info["initialblockdownload"].(bool); ibd {
		t.Fatalf("still in IBD after mining recent blocks")
	}
}

func TestRegtestCoinbaseMaturity(t *testing.T) {
	f := New(t)
	n := f.StartNodes(1, NodeOptions{})[0]
	miner := DeterministicKey(1)
	dest := DeterministicKey(2)

	n.Generate(59, miner.Address)
	in := coinbaseInput(t, n, 1, miner)
	_, rawHex, err := BuildSignedP2PKH([]Input{in}, []Output{{Value: in.Value - coin, PkScript: dest.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Tip 59: spend height 60, depth 59 < 60.
	if _, err := n.SendRawTransaction(rawHex); err == nil {
		t.Fatalf("immature coinbase spend accepted at tip 59")
	} else if !strings.Contains(strings.ToLower(err.Error()), "premature") && !strings.Contains(strings.ToLower(err.Error()), "immature") {
		t.Logf("immature rejection message: %v", err)
	}
	n.Generate(1, miner.Address)
	// Tip 60: spend height 61, depth 60 >= COINBASE_MATURITY.
	txid, err := n.SendRawTransaction(rawHex)
	if err != nil {
		t.Fatalf("mature coinbase spend rejected at tip 60: %v", err)
	}
	if !inMempool(t, n, txid) {
		t.Fatalf("tx %s not in mempool", txid)
	}
}

func TestRegtestSpend(t *testing.T) {
	f := New(t)
	n := f.StartNodes(1, NodeOptions{})[0]
	miner := DeterministicKey(1)
	dest := DeterministicKey(2)
	n.Generate(101, miner.Address)

	in := coinbaseInput(t, n, 1, miner)
	tx, rawHex, err := BuildSignedP2PKH([]Input{in}, []Output{
		{Value: 100 * coin, PkScript: dest.PkScript()},
		{Value: in.Value - 100*coin - coin, PkScript: miner.PkScript()},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var dec map[string]any
	n.Call(&dec, "decoderawtransaction", rawHex)
	if dec["txid"] != TxIDHex(tx) {
		t.Fatalf("decoderawtransaction txid %v want %s", dec["txid"], TxIDHex(tx))
	}
	txid, err := n.SendRawTransaction(rawHex)
	if err != nil {
		t.Fatalf("sendrawtransaction: %v", err)
	}
	if txid != TxIDHex(tx) {
		t.Fatalf("txid %s want %s", txid, TxIDHex(tx))
	}
	if !inMempool(t, n, txid) {
		t.Fatalf("tx not in mempool")
	}
	var mi map[string]any
	n.Call(&mi, "getmempoolinfo")
	if mi["size"].(float64) != 1 {
		t.Fatalf("getmempoolinfo size %v want 1", mi["size"])
	}
	if out := getTxOut(t, n, txid, 0, true); out == nil || out.Confirmations != 0 {
		t.Fatalf("gettxout mempool view: %+v", out)
	}

	hashes := n.Generate(1, miner.Address)
	b := getBlock(t, n, hashes[0])
	found := false
	for _, id := range b.Tx {
		if id == txid {
			found = true
		}
	}
	if !found {
		t.Fatalf("tx %s not in mined block %v", txid, b.Tx)
	}
	f.WaitFor("mempool to drain", 30*time.Second, func() bool { return len(n.RawMempool()) == 0 })
	var rt map[string]any
	n.Call(&rt, "getrawtransaction", txid, 1)
	if c, _ := rt["confirmations"].(float64); c < 1 {
		t.Fatalf("getrawtransaction confirmations %v", rt["confirmations"])
	}
	if out := getTxOut(t, n, txid, 0, false); out == nil || out.Confirmations != 1 || int64(out.Value*1e8+0.5) != 100*coin {
		t.Fatalf("gettxout after confirm: %+v", out)
	}
	if out := getTxOut(t, n, in.TxID, 0, false); out != nil {
		t.Fatalf("spent coinbase still in UTXO set: %+v", out)
	}
}

func TestRegtestTwoNodeRelay(t *testing.T) {
	f := New(t)
	nodes := f.StartNodes(2, NodeOptions{})
	a, b := nodes[0], nodes[1]
	miner := DeterministicKey(1)
	dest := DeterministicKey(2)

	a.Generate(101, miner.Address)
	f.ConnectNodes(a, b)
	f.SyncBlocks(a, b)
	if b.BlockCount() != 101 {
		t.Fatalf("node1 height %d want 101", b.BlockCount())
	}

	in := coinbaseInput(t, a, 1, miner)
	_, rawHex, err := BuildSignedP2PKH([]Input{in}, []Output{{Value: in.Value - coin, PkScript: dest.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	txid, err := a.SendRawTransaction(rawHex)
	if err != nil {
		t.Fatalf("sendrawtransaction: %v", err)
	}
	f.WaitFor("tx relay to node1", DefaultTimeout, func() bool { return inMempool(t, b, txid) })
	f.SyncMempools(a, b)

	hashes := b.Generate(1, miner.Address)
	f.SyncBlocks(a, b)
	if a.BestBlockHash() != hashes[0] {
		t.Fatalf("node0 tip %s want %s", a.BestBlockHash(), hashes[0])
	}
	f.WaitFor("mempools to drain", DefaultTimeout, func() bool {
		return len(a.RawMempool()) == 0 && len(b.RawMempool()) == 0
	})
	var peers []map[string]any
	a.Call(&peers, "getpeerinfo")
	if len(peers) == 0 {
		t.Fatalf("getpeerinfo empty")
	}
}

func TestRegtestReorg(t *testing.T) {
	f := New(t)
	nodes := f.StartNodes(2, NodeOptions{})
	a, b := nodes[0], nodes[1]
	minerA := DeterministicKey(1)
	minerB := DeterministicKey(3)
	dest := DeterministicKey(2)

	// Shared history, then split.
	a.Generate(101, minerA.Address)
	f.ConnectNodes(a, b)
	f.SyncBlocks(a, b)
	f.DisconnectNodes(a, b)
	fork := a.BestBlockHash()

	// A confirms a spend on its own branch only.
	in := coinbaseInput(t, a, 1, minerA)
	_, rawHex, err := BuildSignedP2PKH([]Input{in}, []Output{{Value: in.Value - coin, PkScript: dest.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	txid, err := a.SendRawTransaction(rawHex)
	if err != nil {
		t.Fatalf("sendrawtransaction: %v", err)
	}
	a.Generate(3, minerA.Address)
	if out := getTxOut(t, a, txid, 0, false); out == nil {
		t.Fatalf("spend not confirmed on node0 branch")
	}
	b.Generate(5, minerB.Address)
	bTip := b.BestBlockHash()
	if a.BlockCount() != 104 || b.BlockCount() != 106 {
		t.Fatalf("heights a=%d b=%d", a.BlockCount(), b.BlockCount())
	}

	f.ConnectNodes(a, b)
	f.SyncBlocks(a, b)
	if a.BestBlockHash() != bTip {
		t.Fatalf("node0 did not reorg to node1 tip")
	}
	var tips []map[string]any
	a.Call(&tips, "getchaintips")
	t.Logf("node0 chaintips after reorg: %v (fork point %s)", tips, fork)

	// The spend is no longer confirmed; it returns to the mempool (Core
	// DisconnectTip re-adds it) and the coinbase it spent is unspent on the
	// winning chain.
	if out := getTxOut(t, a, txid, 0, false); out != nil {
		t.Fatalf("spend output still confirmed after reorg: %+v", out)
	}
	if out := getTxOut(t, a, in.TxID, 0, false); out == nil {
		t.Fatalf("coinbase spent on losing branch not restored to UTXO set")
	}
	f.WaitFor("disconnected tx back in node0 mempool", DefaultTimeout, func() bool { return inMempool(t, a, txid) })
	// Like Core, a transaction re-added to the mempool by a reorg is not
	// re-announced; mining on node0 confirms it on the winning chain.
	a.Generate(1, minerA.Address)
	f.SyncBlocks(a, b)
	for _, n := range []*Node{a, b} {
		if out := getTxOut(t, n, txid, 0, false); out == nil || out.Confirmations != 1 {
			t.Fatalf("node%d: spend not confirmed on winning chain: %+v", n.Index, out)
		}
	}
}

func TestRegtestRestart(t *testing.T) {
	f := New(t)
	n := f.StartNodes(1, NodeOptions{})[0]
	miner := DeterministicKey(1)
	n.Generate(30, miner.Address)
	tip := n.BestBlockHash()
	h := n.BlockCount()
	n.Restart()
	if got := n.BlockCount(); got != h {
		t.Fatalf("height after restart %d want %d", got, h)
	}
	if got := n.BestBlockHash(); got != tip {
		t.Fatalf("tip after restart %s want %s", got, tip)
	}
	n.Generate(2, miner.Address)
	if n.BlockCount() != h+2 {
		t.Fatalf("cannot extend chain after restart")
	}
}

func TestRegtestMiningRPCs(t *testing.T) {
	f := New(t)
	nodes := f.StartNodes(2, NodeOptions{})
	a, b := nodes[0], nodes[1]
	miner := DeterministicKey(1)

	// setmocktime drives block timestamps (Core GetAdjustedTime).
	var tip blockVerbose
	a.Generate(1, miner.Address)
	mock := time.Now().Unix() + 3600
	a.Call(nil, "setmocktime", mock)
	h := a.Generate(1, miner.Address)
	var hdr map[string]any
	a.Call(&hdr, "getblockheader", h[0])
	if int64(hdr["time"].(float64)) != mock {
		t.Fatalf("block time %v want mocktime %d", hdr["time"], mock)
	}
	a.Call(nil, "setmocktime", 0)

	a.Generate(18, miner.Address) // tip 20

	// getblocktemplate: Core CreateNewBlock version and regtest bits.
	var gbt map[string]any
	a.Call(&gbt, "getblocktemplate", map[string]any{})
	if v := uint32(gbt["version"].(float64)); v != 0x00620004 {
		t.Fatalf("getblocktemplate version 0x%x want 0x00620004", v)
	}
	if gbt["bits"] != "207fffff" || int64(gbt["height"].(float64)) != 21 {
		t.Fatalf("getblocktemplate bits=%v height=%v", gbt["bits"], gbt["height"])
	}
	if cv := int64(gbt["coinbasevalue"].(float64)); cv != 500_000*coin {
		t.Fatalf("getblocktemplate coinbasevalue %d", cv)
	}

	// createauxblock / submitauxblock.
	var ab map[string]any
	a.Call(&ab, "createauxblock", miner.Address)
	if int(ab["chainid"].(float64)) != 0x62 {
		t.Fatalf("createauxblock chainid %v", ab["chainid"])
	}
	auxHex, err := SolveAuxBlock(ab["hash"].(string), ab["bits"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	a.Call(&ok, "submitauxblock", ab["hash"], auxHex)
	if !ok {
		t.Fatalf("submitauxblock returned false")
	}
	if a.BestBlockHash() != ab["hash"] || a.BlockCount() != 21 {
		t.Fatalf("auxblock not connected: tip %s height %d", a.BestBlockHash(), a.BlockCount())
	}
	a.GenerateAuxPow(2, miner.Address)
	a.Generate(2, miner.Address) // tip 25

	// submitblock: replay node0's chain into the unconnected node1.
	for i := int64(1); i <= a.BlockCount(); i++ {
		var hash, rawHex string
		a.Call(&hash, "getblockhash", i)
		a.Call(&rawHex, "getblock", hash, false)
		var res any
		b.Call(&res, "submitblock", rawHex)
		if res != nil {
			t.Fatalf("submitblock height %d: %v", i, res)
		}
	}
	if b.BestBlockHash() != a.BestBlockHash() {
		t.Fatalf("node1 tip %s want %s after submitblock replay", b.BestBlockHash(), a.BestBlockHash())
	}

	// invalidateblock / reconsiderblock.
	best := a.BestBlockHash()
	tip = getBlock(t, a, best)
	a.Call(nil, "invalidateblock", best)
	f.WaitFor("invalidateblock to rewind", 30*time.Second, func() bool { return a.BestBlockHash() == tip.PreviousHash })
	a.Call(nil, "reconsiderblock", best)
	f.WaitFor("reconsiderblock to restore tip", 30*time.Second, func() bool { return a.BestBlockHash() == best })
}

func TestRegtestPeerFlagAndStandardness(t *testing.T) {
	f := New(t)
	a := f.AddNode(NodeOptions{})
	a.Start()
	miner := DeterministicKey(1)
	a.Generate(101, miner.Address)

	// Core regtest has fRequireStandard=false: a non-standard output script is relayed.
	nonStd := []byte{0x51} // OP_TRUE: TX_NONSTANDARD
	in := coinbaseInput(t, a, 1, miner)
	_, rawHex, err := BuildSignedP2PKH([]Input{in}, []Output{{Value: in.Value - coin, PkScript: nonStd}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SendRawTransaction(rawHex); err != nil {
		t.Fatalf("non-standard tx rejected on regtest default policy: %v", err)
	}

	// -acceptnonstdtxn=0 enforces standardness (Core flag); started with -peer.
	b := f.AddNode(NodeOptions{ExtraArgs: []string{"-acceptnonstdtxn=false", "-peer", a.P2PAddr()}})
	b.Start()
	f.SyncBlocks(a, b)
	in2 := coinbaseInput(t, b, 2, miner)
	_, rawHex2, err := BuildSignedP2PKH([]Input{in2}, []Output{{Value: in2.Value - coin, PkScript: nonStd}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.SendRawTransaction(rawHex2); err == nil {
		t.Fatalf("non-standard tx accepted with -acceptnonstdtxn=0")
	} else {
		t.Logf("non-standard rejection with -acceptnonstdtxn=0: %v", err)
	}
}

func TestRegtestWallet(t *testing.T) {
	f := New(t)
	n := f.StartNodes(1, NodeOptions{Wallet: true})[0]
	var addr string
	n.Call(&addr, "getnewaddress")
	if _, err := P2PKHScript(addr); err != nil {
		t.Fatalf("wallet address %q is not regtest P2PKH: %v", addr, err)
	}
	n.Generate(61, addr)
	var bal float64
	f.WaitFor("wallet balance from mature coinbase", DefaultTimeout, func() bool {
		if err := n.RPC.Call(&bal, "getbalance"); err != nil {
			return false
		}
		return bal >= 500000
	})
}
