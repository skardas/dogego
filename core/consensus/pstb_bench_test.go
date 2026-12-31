// SPDX-License-Identifier: MIT

package consensus

import (
	"fmt"
	"testing"

	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Structural fixtures only. No signature verification is timed here.
func pstbBudgetFixture(n int) (*wire.Tx, []PrevOut) {
	key := make([]byte, pstb.PQKeySize)
	sig := make([]byte, shrincs.StatelessSignatureSize)
	sig[0] = shrincs.StatelessIndicator
	body := pstbTestBody(key, [32]byte{}, 10)
	tx := &wire.Tx{Version: 2, LockTime: 129, Vin: make([]wire.TxIn, n+1), Vout: []wire.TxOut{{Value: 1, PkScript: p2mr.ScriptPubKey([32]byte(body[40:]))}}}
	spent := make([]PrevOut, n+1)
	for i := 0; i < n; i++ {
		tx.Vin[i] = wire.TxIn{PrevHash: [32]byte{1}, PrevIdx: uint32(i), Sequence: 0xfffffffe, Script: pstbFramedScript()}
		spent[i] = PrevOut{Value: 1, Height: 100, PkScript: pstbP2PKHSpk(1)}
	}
	tx.Vin[n] = wire.TxIn{PrevHash: [32]byte{2}, Sequence: 10, Witness: [][]byte{key, sig, body, {pstb.Control}}}
	if n == 0 {
		tx.LockTime = 0
		tx.Vin[n].Sequence = 300
	}
	spent[n] = PrevOut{Value: 2, Height: 120, PkScript: pstbTestScript(key, [32]byte{}, 10)}
	return tx, spent
}

func BenchmarkPSTBVerificationCost(b *testing.B) {
	for _, n := range []int{0, 1, 100, 1000, 6700} {
		b.Run(fmt.Sprintf("legacy_%d", n), func(b *testing.B) {
			tx, spent := pstbBudgetFixture(n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				cost, err := TxVerificationCost(tx, spent, ScriptVerifyP2MR|ScriptVerifyPSTB)
				if err != nil || cost != int64(750+n) {
					b.Fatalf("cost=%d err=%v", cost, err)
				}
			}
		})
	}
}
