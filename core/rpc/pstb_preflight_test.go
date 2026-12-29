// SPDX-License-Identifier: MIT
package rpc

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"dogego/consensus/pstb"
	"dogego/wire"
)

func TestPSTBRecoveryPlan(t *testing.T) {
	tx := &wire.Tx{Vin: make([]wire.TxIn, 696), Vout: []wire.TxOut{{PkScript: make([]byte, 34)}, {PkScript: pstb.AuthorizationScript([32]byte{})}}}
	if cost, err := checkRecovery(tx, 2363); err != nil || cost != 39726 {
		t.Fatalf("boundary: %d %v", cost, err)
	}
	if _, err := checkRecovery(tx, 2364); err == nil {
		t.Fatal("oversize proof")
	}
	tx.Vin = append(tx.Vin, wire.TxIn{})
	if _, err := checkRecovery(tx, 500); err == nil {
		t.Fatal("budget exceeded")
	}
	d, n := 12, 1963
	plan := recordSigner{BranchDepth: &d, CarrierBytes: &n}
	if _, err := recoveryPlan(&wire.Tx{Vin: make([]wire.TxIn, 2)}, plan); err != nil {
		t.Fatal(err)
	}
	n++
	if _, err := recoveryPlan(&wire.Tx{Vin: make([]wire.TxIn, 2)}, plan); err == nil {
		t.Fatal("oversize carrier")
	}
}
func TestPSTBProofSelectors(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	tx := &wire.Tx{Vout: []wire.TxOut{{PkScript: pstb.RecordScript(a)}, {PkScript: pstb.RecordScript(b)}}}
	args := []json.RawMessage{nil}
	if _, _, err := selectRecord(tx, args); err == nil {
		t.Fatal("ambiguous carrier")
	}
	for _, q := range []string{`{"vout":1}`, `{"record":"` + hex.EncodeToString(b[:]) + `"}`} {
		i, c, err := selectRecord(tx, append(args, json.RawMessage(q)))
		if err != nil || i != 1 || c != b {
			t.Fatalf("wrong selection: %v", err)
		}
	}
	for _, q := range []string{`{"vout":2}`, `{"vout":0,"record":"` + hex.EncodeToString(b[:]) + `"}`, `{"vout":-1}`, `{"bad":1}`} {
		if _, _, err := selectRecord(tx, append(args, json.RawMessage(q))); err == nil {
			t.Fatal("bad selector accepted")
		}
	}
}
