// SPDX-License-Identifier: MIT

package chain

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestBech32mVectors(t *testing.T) {
	valid := []struct {
		addr, hrp, spk string
	}{
		{"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bc", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
		{"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "bc", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"},
		{"BC1SW50QGDZ25J", "bc", "6002751e"},
		{"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "bc", "5210751e76e8199196d454941c45d1b3a323"},
		{"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "bc", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
	}
	for _, v := range valid {
		ver, prog, err := DecodeSegWitAddress(v.hrp, v.addr)
		if err != nil {
			t.Fatalf("%s: %v", v.addr, err)
		}
		if hex.EncodeToString(WitnessScriptPubKey(ver, prog)) != v.spk {
			t.Fatalf("%s: spk", v.addr)
		}
		enc, err := EncodeSegWitAddress(v.hrp, ver, prog)
		if err != nil || enc != strings.ToLower(v.addr) {
			t.Fatalf("%s: re-encode %s %v", v.addr, enc, err)
		}
	}
	invalid := []string{
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", // bech32 checksum on v1
		"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // bech32 checksum on v16
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",                     // bech32m checksum on v0
		"bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", // invalid character
		"BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", // version 17
		"bc1pw5dgrnzv",                                                   // program 1 byte
		"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs7",                          // checksum
		"bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",                     // mixed case
	}
	for _, a := range invalid {
		if _, _, err := DecodeSegWitAddress("bc", a); err == nil {
			t.Fatalf("%s accepted", a)
		}
	}
}

func TestP2MRAddressRoundTrip(t *testing.T) {
	root := bytes.Repeat([]byte{0xab}, 32)
	spk := WitnessScriptPubKey(2, root)
	for _, n := range []Network{MainnetDogecoin, RebootTestnet, Network(2)} {
		a := WitnessAddressFromScript(n, spk)
		if !strings.HasPrefix(a, Bech32HRP(n)+"1z") {
			t.Fatalf("address %s", a)
		}
		got, err := P2MRScriptFromAddress(n, a)
		if err != nil || !bytes.Equal(got, spk) {
			t.Fatalf("decode %v", err)
		}
	}
	if _, err := P2MRScriptFromAddress(MainnetDogecoin, WitnessAddressFromScript(RebootTestnet, spk)); err == nil {
		t.Fatal("cross-network address accepted")
	}
	v1 := WitnessAddressFromScript(MainnetDogecoin, WitnessScriptPubKey(1, root))
	if _, err := P2MRScriptFromAddress(MainnetDogecoin, v1); err == nil {
		t.Fatal("v1 accepted as P2MR")
	}
}
