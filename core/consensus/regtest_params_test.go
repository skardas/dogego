// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"encoding/binary"
	"fmt"
	"testing"

	"dogego/chain"
	"dogego/pow"
)

func TestRegtestGenesisAndPowLimit(t *testing.T) {
	p, err := chain.ParamsFor(chain.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	g80, err := pow.Header80FromParams(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := pow.BlockHashHex(g80[:]); got != "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5" {
		t.Fatalf("regtest genesis hash %s", got)
	}
	if p.Magic != [4]byte{0xfa, 0xbf, 0xb5, 0xda} || p.Port != 18444 {
		t.Fatalf("regtest magic/port %x %d", p.Magic, p.Port)
	}
	if p.PubkeyHashAddrID != 111 || p.ScriptHashAddrID != 196 || p.PrivKeyWIFVersion != 239 {
		t.Fatalf("regtest base58 prefixes %d/%d/%d", p.PubkeyHashAddrID, p.ScriptHashAddrID, p.PrivKeyWIFVersion)
	}
	if c := pow.PowLimitCompactFor(chain.Regtest); c != 0x207fffff {
		t.Fatalf("regtest pow limit compact 0x%x", c)
	}
	if c := pow.PowLimitCompactFor(chain.MainnetDogecoin); c != pow.DogePowLimitCompact() {
		t.Fatalf("mainnet pow limit changed: 0x%x", c)
	}
	// Genesis meets its own pow limit under the regtest limit, not under mainnet's.
	if err := pow.CheckProofOfWorkLE(pow.ScryptHashLE(g80[:]), p.GenesisBits, PowLimitHexFor(chain.Regtest)); err != nil {
		t.Fatalf("regtest genesis pow: %v", err)
	}
	if err := pow.CheckProofOfWorkLE(pow.ScryptHashLE(g80[:]), p.GenesisBits, PowLimitHexFor(chain.MainnetDogecoin)); err == nil {
		t.Fatalf("0x207fffff accepted under the mainnet pow limit")
	}
	if chain.Regtest.RequireStandard() || !chain.MainnetDogecoin.RequireStandard() {
		t.Fatalf("RequireStandard defaults: regtest=%v mainnet=%v", chain.Regtest.RequireStandard(), chain.MainnetDogecoin.RequireStandard())
	}
}

func TestRegtestConsensusSchedule(t *testing.T) {
	cases := []struct {
		h          int64
		digishield bool
		legacy     bool
		timespan   int64
	}{
		{0, false, true, 14400}, {9, false, true, 14400},
		{10, true, true, 1}, {19, true, true, 1},
		{20, true, false, 1}, {1000, true, false, 1},
	}
	for _, c := range cases {
		dc := LookupConsensus(chain.Regtest, c.h)
		if dc.Digishield != c.digishield || dc.AllowLegacyBlocks != c.legacy || dc.PowTargetTimespan != c.timespan {
			t.Fatalf("height %d: %+v", c.h, dc)
		}
		if dc.PowTargetSpacing != 1 || dc.CoinbaseMaturity != 60 || dc.AuxpowChainID != 0x62 || !dc.StrictChainID ||
			dc.BIP34Height != 100000000 || dc.BIP65Height != 1351 || dc.BIP66Height != 1251 || !dc.PowAllowMinDifficultyBlocks {
			t.Fatalf("height %d: %+v", c.h, dc)
		}
		if dc.PowLimit() != pow.RegtestPowLimitHex || !dc.CoreAuxpowParentRules {
			t.Fatalf("height %d pow limit %s", c.h, dc.PowLimit())
		}
		if CSVActiveAt(c.h, chain.Regtest) {
			t.Fatalf("CSV buried-active at regtest height %d (BIP9 only)", c.h)
		}
	}
	if AuxpowActivationHeight(chain.Regtest) != 20 {
		t.Fatalf("auxpow activation %d", AuxpowActivationHeight(chain.Regtest))
	}
	// Mainnet keeps the main/test limit and DogeGo's extra auxpow parent checks.
	if dc := LookupConsensus(chain.MainnetDogecoin, 400000); dc.PowLimit() != PowLimitHex || dc.CoreAuxpowParentRules {
		t.Fatalf("mainnet consensus changed: %+v", dc)
	}
}

func TestRegtestSubsidyAndVersionBits(t *testing.T) {
	var prev [32]byte
	for _, c := range []struct {
		h    int64
		doge int64
	}{{1, 500000}, {149, 500000}, {150, 250000}, {299, 250000}, {300, 125000}, {899, 15625}, {900, 10000}, {5000, 10000}} {
		if got := BlockSubsidy(c.h, prev, chain.Regtest); got != c.doge*KoinuPerCoin {
			t.Fatalf("regtest subsidy at %d = %d want %d DOGE", c.h, got, c.doge)
		}
	}
	p := BIP9ParamsForNetwork(chain.Regtest)
	if p.Period != 720 || p.Threshold != 540 || len(p.Deployments) != 3 {
		t.Fatalf("regtest BIP9 %+v", p)
	}
	if v := ComputeBlockVersion(nil, chain.Regtest, 30); v != 0x00620004 {
		t.Fatalf("regtest block version 0x%x", v)
	}
}

// memHeaders is an in-memory header chain for NextBlockBits.
type memHeaders struct{ h [][]byte }

func (m *memHeaders) TipHeight() (int64, error) { return int64(len(m.h) - 1), nil }
func (m *memHeaders) ReadHeaderAt(height int64) ([]byte, error) {
	if height < 0 || height >= int64(len(m.h)) {
		return nil, fmt.Errorf("oob %d", height)
	}
	return m.h[height], nil
}

func TestRegtestNextWorkStaysAtPowLimit(t *testing.T) {
	p, _ := chain.ParamsFor(chain.Regtest)
	g80, _ := pow.Header80FromParams(p)
	m := &memHeaders{h: [][]byte{g80[:]}}
	tm := p.GenesisTime
	for h := int64(1); h <= 40; h++ {
		// Alternate fast and slow blocks; regtest never retargets away from the limit.
		if h%3 == 0 {
			tm += 1000
		} else {
			tm++
		}
		bits, err := NextBlockBits(m, chain.Regtest, h, tm)
		if err != nil {
			t.Fatal(err)
		}
		if bits != 0x207fffff {
			t.Fatalf("height %d bits 0x%x", h, bits)
		}
		var hdr [80]byte
		binary.LittleEndian.PutUint32(hdr[0:4], RegtestBlockVersion)
		binary.LittleEndian.PutUint32(hdr[68:72], tm)
		binary.LittleEndian.PutUint32(hdr[72:76], bits)
		m.h = append(m.h, hdr[:])
	}
}
