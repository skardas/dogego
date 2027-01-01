// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus"
	"dogego/pow"
	"dogego/store"
)

func TestExecGenerateToAddressRejectsAuxHeight(t *testing.T) {
	p, err := chain.ParamsFor(chain.RebootTestnet)
	if err != nil {
		t.Fatal(err)
	}
	g80, err := pow.Header80FromParams(p)
	if err != nil {
		t.Fatal(err)
	}
	j := &memJournal{tip: 158100, count: 158101, hdrs: [][]byte{append([]byte(nil), g80[:]...)}}
	addr, _ := chain.RandomP2PKHAddress(p)
	addrJ, _ := json.Marshal(addr)
	_, code, msg := execGenerateToAddress(j, nil, nil, nil, nil, nil, "testnet", []json.RawMessage{
		json.RawMessage(`1`),
		addrJ,
		json.RawMessage(`1`),
	})
	if code != -1 || msg == "" {
		t.Fatalf("code=%d msg=%q", code, msg)
	}
}

func TestMineLegacyScryptPoWRebootTestnet(t *testing.T) {
	// The normal run mines a bounded range on real testnet headers.
	// Opt in to fresh blocks when testing live assembly or regenerating fixtures.
	regenerate := os.Getenv("DOGEGO_GEN_REBOOT_FIXTURES") == "1"
	live := regenerate || os.Getenv("DOGEGO_RUN_SCRYPT_MINE") == "1"
	p, err := chain.ParamsFor(chain.RebootTestnet)
	if err != nil {
		t.Fatal(err)
	}
	if p.RelaxedPoW {
		t.Fatal("reboot testnet uses real scrypt PoW (RelaxedPoW=false)")
	}
	g80, err := pow.Header80FromParams(p)
	if err != nil {
		t.Fatal(err)
	}
	j, err := store.OpenHeaderJournal(filepath.Join(t.TempDir(), "headers.bin"), g80[:])
	if err != nil {
		t.Fatal(err)
	}
	var h160 [20]byte
	if live {
		h160 = rebootTestnetMiningH160(t, p)
	}
	count := 2
	if regenerate {
		count = 3
	}
	blocks := make([][]byte, count)
	for i := range blocks {
		height := i + 1
		var payload []byte
		if live {
			_, payload, err = mineLegacyBlockToAddress(j, nil, nil, nil, nil, p, p.Net, h160, rebootTestnetGenerateMaxTries)
			if err != nil {
				t.Fatalf("mine height %d: %v", height, err)
			}
		} else {
			payload = mineRebootFixture(t, height)
		}
		blockTime := binary.LittleEndian.Uint32(payload[68:72])
		bits := binary.LittleEndian.Uint32(payload[72:76])
		want, err := consensus.NextBlockBits(j, p.Net, int64(height), blockTime)
		if err != nil {
			t.Fatal(err)
		}
		if bits != want {
			t.Fatalf("height %d nBits: got 0x%x want 0x%x", height, bits, want)
		}
		if err := pow.CheckScryptPoW(payload[:80], bits); err != nil {
			t.Fatalf("height %d PoW: %v", height, err)
		}
		if err := consensus.CheckBlockPayload(payload, pow.BlockHashLE(payload[:80]), int64(height), p.Net); err != nil {
			t.Fatalf("height %d payload: %v", height, err)
		}
		if _, err := consensus.ExtendHeadersFromPayload(j, nil, p, payload, int64(i), time.Now().Unix()); err != nil {
			t.Fatalf("extend height %d: %v", height, err)
		}
		blocks[i] = payload
	}
	if tip, err := j.TipHeight(); err != nil || tip != int64(count) {
		t.Fatalf("tip=%d want %d: %v", tip, count, err)
	}
	if regenerate {
		for i, payload := range blocks {
			writeRebootTestnetMinedFixture(t, i+1, payload)
		}
	}
}

// Exercise both sides of the search limit. Discard the stored nonce before
// searching so the fixture alone cannot satisfy the test.
func mineRebootFixture(t *testing.T, height int) []byte {
	t.Helper()
	payload, err := RebootTestnetMinedFixture(height)
	if err != nil {
		t.Fatal(err)
	}
	want := binary.LittleEndian.Uint32(payload[76:80])
	const preceding = 8
	if want < preceding {
		t.Fatalf("fixture %d has insufficient preceding nonces", height)
	}
	var header [80]byte
	copy(header[:76], payload[:76])
	if err := mineLegacyHeader(&header, int64(height), want-preceding, preceding, consensus.PowLimitHex); err == nil || !strings.Contains(err.Error(), "exceeded maxtries") {
		t.Fatalf("height %d: expected search to exhaust before nonce %d, got %v", height, want, err)
	}
	if err := mineLegacyHeader(&header, int64(height), want-preceding, preceding+1, consensus.PowLimitHex); err != nil {
		t.Fatalf("height %d: %v", height, err)
	}
	if got := binary.LittleEndian.Uint32(header[76:80]); got != want {
		t.Fatalf("height %d nonce=%d want %d", height, got, want)
	}
	copy(payload[:80], header[:])
	return payload
}

func writeRebootTestnetMinedFixture(t *testing.T, height int, payload []byte) {
	t.Helper()
	dir := filepath.Join("testdata", "reboottestnet_mined")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, fmt.Sprintf("block%d.hex", height))
	if err := os.WriteFile(path, []byte(hex.EncodeToString(payload)), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", path)
}
