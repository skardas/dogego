// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"

	"dogego/chain"
	"dogego/mempool"
	"dogego/secp256k1/ecdsa"
	"dogego/store"
	"dogego/wire"
)

func submitPkgEnv(t *testing.T, seed byte, values ...int64) (*mempool.Pool, *DataPaths, []*wire.Tx) {
	t.Helper()
	utxo := store.NewUtxoCache()
	_, _, pkScript := testP2PKHKeyMaterial()
	var coins []*wire.Tx
	for i, v := range values {
		coin := &wire.Tx{
			Version: 1,
			Vin:     []wire.TxIn{{PrevHash: [32]byte{seed, byte(i)}, PrevIdx: 0, Sequence: 0xffffffff}},
			Vout:    []wire.TxOut{{Value: v, PkScript: pkScript}},
		}
		coins = append(coins, coin)
	}
	if err := utxo.ApplyBlock(&wire.ParsedBlock{Txs: coins}, 0); err != nil {
		t.Fatal(err)
	}
	return mempool.New(100), &DataPaths{Utxo: utxo}, coins
}

func submitPkg(t *testing.T, pool *mempool.Pool, paths *DataPaths, txs ...*wire.Tx) map[string]interface{} {
	t.Helper()
	var hexes []string
	for _, tx := range txs {
		raw, err := tx.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		hexes = append(hexes, hex.EncodeToString(raw))
	}
	arr, _ := json.Marshal(hexes)
	res, code, msg := execSubmitPackage(pool, nil, nil, nil, paths, []json.RawMessage{arr, json.RawMessage(`0`)}, nil, false, chain.RebootTestnet)
	if code != 0 {
		t.Fatalf("%d %s", code, msg)
	}
	return res.(map[string]interface{})
}

func rowOf(m map[string]interface{}, tx *wire.Tx) map[string]interface{} {
	return m["tx-results"].(map[string]interface{})[txidToRPC(tx.WTxHash())].(map[string]interface{})
}

// Before this change a package whose second tx failed left the first one in
// the mempool. Now nothing is stored.
func TestSubmitPackageNoPartialInsert(t *testing.T) {
	pool, paths, coins := submitPkgEnv(t, 0x31, 1_000_000_000)
	priv, pubC, pkScript := testP2PKHKeyMaterial()
	parent := buildSignedSpendSubmit(coins[0], pkScript, priv, pubC, 990_000_000)
	child := buildSignedSpendSubmit(parent, pkScript, priv, pubC, 980_000_000)
	child.Vin[0].Script[10] ^= 1 // invalid signature
	m := submitPkg(t, pool, paths, parent, child)
	// Core submitpackage takes only a PSTB sweep and its child: a plain
	// parent is package-not-pstb-pair, and both rows carry the failure.
	if m["package_msg"] != "package-not-pstb-pair" || m["accepted"] != false {
		t.Fatalf("%#v", m)
	}
	if pool.Count() != 0 {
		t.Fatalf("partial package in the mempool: %d", pool.Count())
	}
	if rowOf(m, child)["error"] != "package-not-pstb-pair" {
		t.Fatalf("child row %#v", rowOf(m, child))
	}
	if rowOf(m, parent)["error"] != "package-not-pstb-pair" {
		t.Fatalf("parent row %#v", rowOf(m, parent))
	}
	if r, ok := m["replaced-transactions"].([]string); !ok || len(r) != 0 {
		t.Fatalf("replaced-transactions %#v", m["replaced-transactions"])
	}
}

// An unrelated low-fee tx may not ride on another tx's fee.
func TestSubmitPackageUnrelatedLowFeeRejected(t *testing.T) {
	pool, paths, coins := submitPkgEnv(t, 0x32, 1_000_000_000, 1_000_000_000)
	priv, pubC, pkScript := testP2PKHKeyMaterial()
	free := buildSignedSpendSubmit(coins[0], pkScript, priv, pubC, 1_000_000_000) // fee 0
	rich := buildSignedSpendSubmit(coins[1], pkScript, priv, pubC, 900_000_000)
	m := submitPkg(t, pool, paths, free, rich)
	if m["accepted"] != false || pool.Count() != 0 {
		t.Fatalf("unrelated zero-fee tx admitted: %#v count %d", m["package_msg"], pool.Count())
	}
	// Core CheckPSTBPackageTopology: the second tx does not spend the first.
	if m["package_msg"] != "package-topology" || rowOf(m, free)["error"] != "package-topology" {
		t.Fatalf("free row %#v", rowOf(m, free))
	}
}

// The package rule includes the soft dust penalty (Core GetDogecoinMinRelayFee).
func TestSubmitPackageDustPenalty(t *testing.T) {
	pool, paths, coins := submitPkgEnv(t, 0x33, 1_000_000_000)
	priv, pubC, pkScript := testP2PKHKeyMaterial()
	parent := buildSignedSpendSubmit(coins[0], pkScript, priv, pubC, 1_000_000_000) // fee 0
	// Child output below the 0.01 DOGE soft dust limit (above the hard limit):
	// the package must pay the min relay fee plus 0.01 DOGE.
	// 900_000 koinu fee: above the min relay fee, below min relay + 0.01 DOGE.
	dusty := signedSpendOuts(t, parent, pkScript, []wire.TxOut{{Value: 1_000_000_000 - 500_000 - 900_000, PkScript: pkScript}, {Value: 500_000, PkScript: pkScript}})
	// Core submitpackage: a plain (non-PSTB) parent is package-not-pstb-pair
	// before any fee rule, with or without the dust penalty paid.
	m := submitPkg(t, pool, paths, parent, dusty)
	if m["package_msg"] != "package-not-pstb-pair" || pool.Count() != 0 {
		t.Fatalf("plain pair: %#v", m["package_msg"])
	}
	dusty = signedSpendOuts(t, parent, pkScript, []wire.TxOut{{Value: 1_000_000_000 - 500_000 - 1_100_000, PkScript: pkScript}, {Value: 500_000, PkScript: pkScript}})
	m = submitPkg(t, pool, paths, parent, dusty)
	if m["package_msg"] != "package-not-pstb-pair" || pool.Count() != 0 || m["accepted"] != false {
		t.Fatalf("plain pair with dust penalty paid: %#v", m)
	}
	// The summary has only the txids: no size is known.
	pkg := m["package"].(map[string]interface{})
	if len(pkg) != 2 || pkg["parent_txid"] != txidToRPC(parent.TxHash()) || pkg["child_txid"] != txidToRPC(dusty.TxHash()) {
		t.Fatalf("summary %#v", pkg)
	}
	if rowOf(m, parent)["wtxid"] != txidToRPC(parent.WTxHash()) || rowOf(m, parent)["already_known"] != false {
		t.Fatalf("row keys %#v", rowOf(m, parent))
	}
	if _, ok := rowOf(m, parent)["fees"]; ok {
		t.Fatalf("fees without a known size %#v", rowOf(m, parent))
	}
}

// signedSpendOuts spends output 0 of funding to outs (P2PKH, SIGHASH_ALL).
func signedSpendOuts(t *testing.T, funding *wire.Tx, pkScript []byte, outs []wire.TxOut) *wire.Tx {
	t.Helper()
	priv, pubC, _ := testP2PKHKeyMaterial()
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: funding.TxHash(), Sequence: 0xffffffff}}, Vout: outs}
	digest, err := wire.CalcSignatureHashLegacy(pkScript, wire.SigHashAll, tx, 0)
	if err != nil {
		t.Fatal(err)
	}
	sig := append(ecdsa.Sign(priv, digest[:]).Serialize(), byte(wire.SigHashAll))
	script, err := concatPushes(sig, pubC)
	if err != nil {
		t.Fatal(err)
	}
	tx.Vin[0].Script = script
	return tx
}

// Two conflicting packages at once: one wins completely, the other leaves
// nothing behind.
func TestSubmitPackageConcurrentConflicts(t *testing.T) {
	priv, pubC, pkScript := testP2PKHKeyMaterial()
	for round := 0; round < 10; round++ {
		pool, paths, coins := submitPkgEnv(t, 0x34, 1_000_000_000)
		a := buildSignedSpendSubmit(coins[0], pkScript, priv, pubC, 990_000_000)
		ac := buildSignedSpendSubmit(a, pkScript, priv, pubC, 980_000_000)
		b := buildSignedSpendSubmit(coins[0], pkScript, priv, pubC, 991_000_000)
		bc := buildSignedSpendSubmit(b, pkScript, priv, pubC, 981_000_000)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				txs := []*wire.Tx{a, ac}
				if i%2 == 1 {
					txs = []*wire.Tx{b, bc}
				}
				var hexes []string
				for _, tx := range txs {
					raw, _ := tx.Serialize()
					hexes = append(hexes, hex.EncodeToString(raw))
				}
				arr, _ := json.Marshal(hexes)
				_, _, _ = execSubmitPackage(pool, nil, nil, nil, paths, []json.RawMessage{arr, json.RawMessage(`0`)}, nil, false, chain.RebootTestnet)
			}(i)
		}
		wg.Wait()
		has := func(tx *wire.Tx) bool { return pool.ContainsTxID(txidToRPC(tx.TxHash())) }
		hasA, hasB := has(a) && has(ac), has(b) && has(bc)
		// Core submitpackage: neither plain pair is a PSTB pair, so nothing
		// is stored and no package is left half in the mempool.
		if pool.Count() != 0 || hasA || hasB {
			t.Fatalf("round %d: count %d A %v B %v", round, pool.Count(), hasA, hasB)
		}
	}
}
