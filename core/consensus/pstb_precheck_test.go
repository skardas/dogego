// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"testing"

	"dogego/consensus/pstb"
)

func TestPSTBPrecheckIsolation(t *testing.T) {
	flags := ScriptVerifyP2MR | ScriptVerifyPSTB
	for _, n := range []int{0, 1, 1000} {
		tx, spent := pstbBudgetFixture(n)
		checked, cost, err := witnessPrecheck(tx, spent, flags)
		if !checked || err != nil || cost != int64(750+n) {
			t.Fatalf("%d inputs: checked=%v cost=%d err=%v", n, checked, cost, err)
		}
		w, err := checkedWitnessContext(tx, spent, witnessTestNet, checked)
		if err != nil || w.cache != nil || !w.pstbChecked {
			t.Fatalf("%d inputs: unexpected PSTB context: %v", n, err)
		}
		// The very same output before PSTB activation uses normal P2MR processing.
		normal, err := inspectWitness(tx, spent, ScriptVerifyP2MR)
		if err != nil || normal {
			t.Fatalf("P2MR-only context: %v %v", normal, err)
		}
		ordinary, err := checkedWitnessContext(tx, spent, witnessTestNet, normal)
		if err != nil || ordinary.cache == nil || ordinary.pstbChecked {
			t.Fatalf("missing P2MR cache: %v", err)
		}
		// A new view and a changed witness must both be checked from scratch.
		spent[n].PkScript[2] ^= 1
		if _, _, err := witnessPrecheck(tx, spent, flags); !errors.Is(err, pstb.ErrAnchor) {
			t.Fatalf("funding root: %v", err)
		}
		spent[n].PkScript[2] ^= 1
		// The key is in the body. Another key gives another funding root
		// (sweep) or another refund destination (refund).
		tx.Vin[n].Witness[1][40] ^= 1
		want := pstb.ErrAnchor
		if n == 0 {
			want = pstb.ErrRefund
		}
		if _, _, err := witnessPrecheck(tx, spent, flags); !errors.Is(err, want) {
			t.Fatalf("key mismatch: %v", err)
		}
		tx.Vin[n].Witness[1][40] ^= 1
		if n > 0 {
			tx.Vin[n-1].Script[9] = 0x02
			if _, _, err := witnessPrecheck(tx, spent, flags); !errors.Is(err, pstb.ErrScriptSig) {
				t.Fatalf("last legacy signature: %v", err)
			}
		}
	}
}
