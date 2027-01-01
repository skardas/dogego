// SPDX-License-Identifier: MIT

package rpc

import (
	"testing"

	"dogego/chain"
	"dogego/wallet/lkms"
)

// A key watched with importpubkey: the wallet keeps only the script, the
// LKMS view keeps the public key, so the key is listed by its key id with
// its watch-only coin, not as an address-only key with unknown coverage.
func TestLKMSWatchedPubKeyIsKnown(t *testing.T) {
	e := newLKMSEnvT(t)
	w := lkmsKeyT(31)
	e.watch = [][]byte{lkms.P2PKHScript([20]byte(chain.Hash160(w.PubKey().SerializeCompressed())))}
	InvalidateLKMS()
	e.legacyCoin(w, 2e8, 3, false, false)
	row := func() map[string]any {
		info := e.must("getlegacymigrationinfo")
		keys := info["keys"].([]any)
		if len(keys) != 1 {
			t.Fatalf("keys: %v", keys)
		}
		return keys[0].(map[string]any)
	}
	if r := row(); r["key_id"] == pubHex(w) || r["coverage_status"] != "unknown" {
		t.Fatalf("before: %v", r)
	}
	lkmsRememberWatchPubKey(e.paths, pubHex(w))
	InvalidateLKMS()
	r := row()
	if r["key_id"] != pubHex(w) || r["total_utxos"] != 1.0 || r["coverage_status"] != "incomplete" {
		t.Fatalf("after: %v", r)
	}
	un := r["uncovered"].([]any)
	if len(un) != 1 || un[0].(map[string]any)["reason"] != lkms.ReasonWatchOnly {
		t.Fatalf("uncovered: %v", un)
	}
}
