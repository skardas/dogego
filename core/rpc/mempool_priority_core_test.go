// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"dogego/consensus"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

// Core UniValue::setFloat writes a double with std::setprecision(16)
// (univalue.cpp:75-84). The two values are the startingpriority and the
// currentpriority a real Core node reported for the same tx as DogeGo
// (3e9/44 at entry, plus 1e9/44 one block later).
func TestCoreDoubleJSONFormat(t *testing.T) {
	for _, c := range []struct {
		v    float64
		want string
	}{
		{3e9 / 44, "68181818.18181819"},
		{3e9/44 + 1e9/44, "90909090.90909091"},
		{0, "0"},
		{0.5, "0.5"},
		{1e16, "1e+16"},
		{123456789012345678, "1.234567890123457e+17"},
		{1e-5, "1e-05"},
	} {
		if got := string(coreDoubleJSON(c.v)); got != c.want {
			t.Errorf("%v: %s, want %s", c.v, got, c.want)
		}
	}
}

// Core entryToJSON (rpc/blockchain.cpp:411-412): startingpriority is
// GetPriority(entry height), currentpriority GetPriority(chainActive
// height). GetPriority (txmempool.cpp:50-57) is entryPriority +
// (currentHeight - entryHeight) * inChainInputValue / nModSize, and
// entryPriority is the coin age of the inputs confirmed at the entry height
// over CalculateModifiedSize(0) (coins.cpp:298-315,
// primitives/transaction.cpp:98-121).
func TestMempoolEntryPriorityCore(t *testing.T) {
	utxo := store.NewUtxoCache()
	fund := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{9}, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 10e8, PkScript: []byte{0x51}}}}
	for h := int64(0); h <= 10; h++ {
		var txs []*wire.Tx
		if h == 10 {
			txs = []*wire.Tx{fund}
		}
		if err := utxo.ApplyBlock(&wire.ParsedBlock{Txs: txs}, h); err != nil {
			t.Fatal(err)
		}
	}
	script := make([]byte, 106)
	spend := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: fund.TxHash(), PrevIdx: 0, Sequence: 0xffffffff, Script: script}},
		Vout: []wire.TxOut{{Value: 10e8 - 1e6, PkScript: []byte{0x51}}}}
	raw, err := spend.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	pool := mempool.New(10)
	pool.SetTipHeightFn(func() int64 { return 13 }) // entry height
	if err := pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	utxo.SetTipHeightForTest(14) // chain tip
	paths := &DataPaths{Utxo: utxo}
	id := txidToRPC(spend.TxHash())
	res, code, msg := execGetMempoolEntryPaths(pool, nil, nil, paths, []json.RawMessage{json.RawMessage(`"` + id + `"`)})
	if code != 0 {
		t.Fatalf("getmempoolentry: %d %s", code, msg)
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(raw))
	mod0 := size - (41 + 106)
	entry := float64(10e8) * 3 / float64(mod0)
	current := entry + 1*float64(10e8)/float64(mod0)
	for k, v := range map[string]float64{"startingpriority": entry, "currentpriority": current} {
		want := `"` + k + `":` + strconv.FormatFloat(v, 'g', 16, 64)
		if !strings.Contains(string(b), want) {
			t.Errorf("%s missing in %s", want, b)
		}
	}
	// getrawmempool verbose carries the same fields.
	all, code, msg := execGetRawMempoolPaths(pool, nil, nil, paths, []json.RawMessage{json.RawMessage(`true`)})
	if code != 0 {
		t.Fatalf("getrawmempool: %d %s", code, msg)
	}
	b, _ = json.Marshal(all)
	if !strings.Contains(string(b), `"startingpriority":`+strconv.FormatFloat(entry, 'g', 16, 64)) {
		t.Errorf("getrawmempool verbose startingpriority: %s", b)
	}
}

// Core GetPriority subtracts unsigned ints (txmempool.cpp:52): a height
// below the entry height wraps to 2^32 - 1 blocks, it does not go negative.
func TestTxPriorityAtUnsignedWrap(t *testing.T) {
	utxo := store.NewUtxoCache()
	fund := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{7}, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 10e8, PkScript: []byte{0x51}}}}
	for h := int64(0); h <= 10; h++ {
		var txs []*wire.Tx
		if h == 10 {
			txs = []*wire.Tx{fund}
		}
		if err := utxo.ApplyBlock(&wire.ParsedBlock{Txs: txs}, h); err != nil {
			t.Fatal(err)
		}
	}
	spend := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: fund.TxHash(), PrevIdx: 0, Sequence: 0xffffffff, Script: make([]byte, 106)}},
		Vout: []wire.TxOut{{Value: 10e8 - 1e6, PkScript: []byte{0x51}}}}
	view := consensus.AdmissionPrevOutViewWithUtxo(nil, utxo, nil, nil)
	size := int64(len(spend.SerializeForHash()))
	mod := float64(size - (41 + 106))
	entry := float64(10e8) * 3 / mod
	got := consensus.TxPriorityAt(spend, view, 13, 12, size)
	want := entry + float64(uint32(0xffffffff))*float64(10e8)/mod
	if got != want {
		t.Fatalf("priority below entry height %v, want %v", got, want)
	}
}

// Core getmempoolinfo reports mempool.GetMinFee(maxmempool) as
// mempoolminfee (rpc/blockchain.cpp:1405): the rolling floor, 0 while the
// pool has not evicted, not the min relay fee. A real Core node with an
// empty rolling floor answered 0.00000000.
func TestGetMempoolInfoMinFeeCore(t *testing.T) {
	pool := mempool.New(10)
	for _, rolling := range []uint64{0, 500_000} {
		res, code, msg := execGetMempoolInfo(pool, nil, nil, consensus.MinRelayTxFeePerKB(), 0, 0, 300*1000*1000, false, rolling, nil)
		if code != 0 {
			t.Fatalf("getmempoolinfo: %d %s", code, msg)
		}
		m := res.(map[string]interface{})
		if got, want := m["mempoolminfee"], float64(rolling)/1e8; got != want {
			t.Fatalf("rolling %d: mempoolminfee %v, want %v", rolling, got, want)
		}
	}
}
