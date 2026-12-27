// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package config

import "testing"

func TestRegtestNetworkDefaults(t *testing.T) {
	if got := DefaultRPCListenAddr("regtest"); got != "127.0.0.1:18332" {
		t.Fatalf("regtest rpc %s", got)
	}
	if got := DefaultP2PPort("regtest"); got != 18444 {
		t.Fatalf("regtest p2p %d", got)
	}
	// Explicit regtest listeners are never rewritten to another network's port.
	for _, a := range []string{"127.0.0.1:44555", "127.0.0.1:22555", "127.0.0.1:39001"} {
		if got := NormalizeRPCListenAddr("regtest", a); got != a {
			t.Fatalf("regtest normalize %s -> %s", a, got)
		}
	}
	// Mainnet/testnet normalisation is unchanged.
	if got := NormalizeRPCListenAddr("mainnet", "127.0.0.1:44555"); got != "127.0.0.1:22555" {
		t.Fatalf("mainnet normalize %s", got)
	}
	if got := NormalizeRPCListenAddr("testnet", "127.0.0.1:22555"); got != "127.0.0.1:44555" {
		t.Fatalf("testnet normalize %s", got)
	}
	f := File{Network: "regtest", DataDir: t.TempDir()}
	if err := ValidateAndNormalize(&f); err != nil {
		t.Fatalf("regtest config rejected: %v", err)
	}
	if err := ValidateUACommentTip("mnoHk78tJRqa34Ms4dmHH8PZznZrr1g5iF", "regtest"); err != nil {
		t.Fatalf("regtest tip address: %v", err)
	}
}
