// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package chain

import "testing"

func TestParseNetwork(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Network
	}{
		{"testnet", RebootTestnet},
		{"reboottestnet", RebootTestnet},
		{"mainnet", MainnetDogecoin},
		{"main", MainnetDogecoin},
		{"regtest", Regtest},
	} {
		got, err := ParseNetwork(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("%q: got %v want %v", tc.in, got, tc.want)
		}
	}
	if _, err := ParseNetwork("bogus"); err == nil {
		t.Fatal("expected error")
	}
}

func TestRegtestNetworkNames(t *testing.T) {
	if MainnetDogecoin != 1 || RebootTestnet != 0 || Regtest != 2 {
		t.Fatalf("network enum values changed")
	}
	if Regtest.Slug() != "regtest" || Regtest.RPCChainName() != "regtest" {
		t.Fatalf("regtest names %q %q", Regtest.Slug(), Regtest.RPCChainName())
	}
	if MainnetDogecoin.RPCChainName() != "main" || RebootTestnet.RPCChainName() != "test" {
		t.Fatalf("main/test rpc names changed")
	}
	if d, err := ChainDataDirName(Regtest); err != nil || d != "regtest" {
		t.Fatalf("regtest datadir %q %v", d, err)
	}
	if cps := HeaderCheckpointsFor(Regtest); len(cps) != 1 || cps[0].Height != 0 {
		t.Fatalf("regtest checkpoints %v", cps)
	}
	if MinimumChainWork(Regtest) != nil {
		t.Fatalf("regtest minimum chain work must be zero")
	}
}

func TestAcceptNonStdTxn(t *testing.T) {
	defer ResetAcceptNonStdTxn()
	if err := SetAcceptNonStdTxn(MainnetDogecoin, true); err == nil {
		t.Fatal("mainnet accepted -acceptnonstdtxn=1")
	}
	if !MainnetDogecoin.RequireStandard() {
		t.Fatal("mainnet relaxed")
	}
	if Regtest.RequireStandard() || RebootTestnet.RequireStandard() {
		t.Fatal("regtest/testnet must default to fRequireStandard=false")
	}
	if err := SetAcceptNonStdTxn(Regtest, false); err != nil {
		t.Fatal(err)
	}
	if !Regtest.RequireStandard() {
		t.Fatal("-acceptnonstdtxn=0 not applied")
	}
	if err := SetAcceptNonStdTxn(Regtest, true); err != nil {
		t.Fatal(err)
	}
	if Regtest.RequireStandard() || !MainnetDogecoin.RequireStandard() {
		t.Fatal("-acceptnonstdtxn=1 wrong")
	}
}
