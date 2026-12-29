// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package ui

import (
	"dogego/chain"
	"testing"
)

func TestNetworkFromUISlug(t *testing.T) {
	for _, s := range []string{"testnet", "Mainnet", "MAINNET"} {
		if _, err := networkFromUISlug(s); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if _, err := networkFromUISlug("foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestIsAllDecimalDigits(t *testing.T) {
	if !isAllDecimalDigits("12345") {
		t.Fatal()
	}
	if isAllDecimalDigits("12a") {
		t.Fatal()
	}
	if isAllDecimalDigits("") {
		t.Fatal()
	}
}

func TestIs64Hex(t *testing.T) {
	s := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if !is64Hex(s) {
		t.Fatal()
	}
	if is64Hex(s[:63]) {
		t.Fatal()
	}
	if is64Hex("gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg") {
		t.Fatal()
	}
}

func TestP2MRExplorerSearch(t *testing.T) {
	for _, net := range []chain.Network{chain.Regtest, chain.MainnetDogecoin, chain.RebootTestnet} {
		addr, err := chain.EncodeSegWitAddress(chain.Bech32HRP(net), 2, append([]byte{1}, make([]byte, 31)...))
		if err != nil {
			t.Fatal(err)
		}
		result, code, msg := ExplorerUniversalSearch(addr, net.Slug(), nil, nil, nil, nil, nil, 0, nil, nil, 0)
		if code != 0 || result["kind"] != "address" || result["address"] != addr {
			t.Fatalf("%s: %v %d %s", addr, result, code, msg)
		}
	}
}
