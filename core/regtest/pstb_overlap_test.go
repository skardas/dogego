//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"encoding/hex"
	"strings"
	"testing"

	"dogego/wire"
)

// TestPSTBOverlappingRecords follows the wallet recovery example in DIP-PSTB.
// Both records mature before ABC confirms. Only C overlaps.
func TestPSTBOverlappingRecords(t *testing.T) {
	const (
		wrongFirst  = "input 0 must be the record's first coin"
		changedBase = "signed transaction mismatch"
	)
	for _, tc := range []struct {
		name       string
		sharedKey  bool
		second     string
		wantErr    string // signing DE with the second record
		substitute bool
	}{
		{"same_key_C_first", true, "CDE", wrongFirst, false},
		{"different_keys_C_first", false, "CDE", wrongFirst, false},
		{"same_key_D_first", true, "DEC", changedBase, false},
		{"different_keys_D_first", false, "DEC", changedBase, false},
		{"different_keys_D_first_with_substitute", false, "DEC", changedBase, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := pstbNode(New(t))
			n.Start()
			miner := DeterministicKey(1)
			generatePSTBFunding(n, miner.Address)
			coins := "ABCDE"
			if tc.substitute {
				coins += "F"
			}
			var outs []Output
			keys := map[rune]*Key{}
			for i, label := range coins {
				k := DeterministicKey(21 + i)
				if tc.sharedKey && i > 0 {
					k = keys['A']
				}
				if label == 'F' {
					k = keys['C']
				}
				keys[label] = k
				outs = append(outs, Output{Value: 10 * coin, PkScript: k.PkScript()})
			}
			fund := fundOutputs(t, n, 1, miner, outs)
			mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
			id := TxIDHex(fund)
			batch := func(labels string) ([]map[string]any, []string) {
				var inputs []map[string]any
				var wifs []string
				seen := map[string]bool{}
				for _, label := range labels {
					inputs = append(inputs, outRef(id, uint32(strings.IndexRune(coins, label))))
					wif := keys[label].WIF
					if !seen[wif] {
						wifs = append(wifs, wif)
						seen[wif] = true
					}
				}
				return inputs, wifs
			}
			dest := newP2MRAddr(t, n, "D", true)
			record := func(labels string) string {
				t.Helper()
				inputs, wifs := batch(labels)
				return createRecord(t, n, inputs, wifs, newP2MRAddr(t, n, "B", false), map[string]any{dest: float64(10*len(labels)) - 0.1})["scriptPubKey"].(string)
			}

			toHeight(t, n, 130, miner.Address)
			first := publishRecord(t, n, 2, miner, record("ABC"))
			second := publishRecord(t, n, 3, miner, record(tc.second))
			mineOK(t, n, []*wire.Tx{first, second}, BlockOptions{})
			proof := func(txid string) string { return getProof(t, n, txid)["proof"].(string) }
			p1, p2 := proof(TxIDHex(first)), proof(TxIDHex(second))
			toHeight(t, n, 140, dest)
			sweep := func(labels, p string) (map[string]any, error) {
				inputs, wifs := batch(labels)
				return createSweep(t, n, inputs, map[string]any{dest: float64(10*len(labels)) - 0.1}, wifs, p, nil)
			}
			sign := func(labels, p string) string {
				t.Helper()
				res, err := sweep(labels, p)
				if err != nil {
					t.Fatal(err)
				}
				return res["hex"].(string)
			}
			confirm := func(raw string, want int64) {
				t.Helper()
				txid, err := n.SendRawTransaction(raw)
				if err != nil {
					t.Fatal(err)
				}
				n.Generate(1, dest)
				if !inBlock(t, n, n.BlockCount(), txid) {
					t.Fatal("sweep not mined")
				}
				out := getTxOut(t, n, txid, 0, false)
				if out == nil || int64(out.Value*1e8+0.5) != want {
					t.Fatalf("sweep output %+v, want %d base units", out, want)
				}
			}
			// Sign while C is still available, then test the original bytes after ABC.
			conflicting := sign(tc.second, p2)
			confirm(sign("ABC", p1), 30*coin-coin/10)
			sendExpectErr(t, n, conflicting, "bad-txns-inputs-spent", "overlap on C")
			for i, label := range coins {
				if unspent := getTxOut(t, n, id, i, false) != nil; unspent != (i >= 3) {
					t.Fatalf("%c unspent=%v after ABC", label, unspent)
				}
			}
			_, err := sweep("DE", p2)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("DE: got %v, want %q", err, tc.wantErr)
			}
			labels := "DE"
			if tc.substitute {
				labels = "DEF"
				if _, err := sweep(labels, p2); err == nil || !strings.Contains(err.Error(), "signed transaction mismatch") {
					t.Fatalf("same-key substitution: %v", err)
				}
			}
			// Publish in the next coinbase, without spending D or E.
			spk, err := hex.DecodeString(record(labels))
			if err != nil {
				t.Fatal(err)
			}
			mineOK(t, n, nil, BlockOptions{Mutate: func(txs []*wire.Tx) {
				txs[0].Vout = append(txs[0].Vout, wire.TxOut{PkScript: spk})
			}})
			h := n.BlockCount()
			raw := sign(labels, proof(blockAt(t, n, h).Tx[0]))
			toHeight(t, n, h+pstbDelay-2, dest)
			sendExpectErr(t, n, raw, "pstb-record-immature", "one block early")
			n.Generate(1, dest)
			confirm(raw, int64(len(labels))*10*coin-coin/10)
			for i, label := range coins {
				if getTxOut(t, n, id, i, false) != nil {
					t.Fatalf("%c still unspent", label)
				}
			}
		})
	}
}
