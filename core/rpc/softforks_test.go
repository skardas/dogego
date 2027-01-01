// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"encoding/binary"
	"errors"
	"testing"

	"dogego/chain"
)

func TestBuildSoftforksForTipMainnetActive(t *testing.T) {
	soft, bip9 := BuildSoftforksForTip(nil, 5_000_000, chain.MainnetDogecoin)
	if len(soft) != 3 {
		t.Fatalf("softforks=%d", len(soft))
	}
	// Core never activates CSV on mainnet (BIP9 timed out, chainparams.cpp).
	// Without header data Go cannot read median time past, so it reports
	// the start state; with headers it reports Core's "failed".
	csv, ok := bip9["csv"].(map[string]interface{})
	if !ok || csv["status"] != "defined" {
		t.Fatalf("csv %#v", csv)
	}
}

// noWalkJournal is a mainnet-like header chain where no block signals a
// version bit (strict chain ID) and median time past passes the CSV timeout
// (May 1st, 2017). With noWalk set, any header read panics.
type noWalkJournal struct {
	tip    int64
	noWalk bool
}

func (j *noWalkJournal) TipHeight() (int64, error) { return j.tip, nil }
func (j *noWalkJournal) ReadHeaderAt(h int64) ([]byte, error) {
	if j.noWalk {
		panic("getblockchaininfo must not walk headers once the CSV state is known")
	}
	if h < 0 || h > j.tip {
		return nil, errors.New("height")
	}
	b := make([]byte, 80)
	binary.LittleEndian.PutUint32(b[0:4], 0x00620104)
	binary.LittleEndian.PutUint32(b[68:72], uint32(1_493_596_800-2*10_080*60+h*60))
	return b, nil
}
func (*noWalkJournal) HeightByDisplayHash(string) (int64, error) {
	return -1, nil
}

// Core: CSV on mainnet follows BIP9 (chainparams.cpp:104-106) and never
// activates (no block can signal under the strict chain ID), so the state
// is "failed". Like Core's versionbits cache, once the final state is known
// getblockchaininfo reads no header for it at a later tip.
func TestBuildSoftforksForTipDoesNotWalkHeadersWhenCSVBuried(t *testing.T) {
	j := &noWalkJournal{tip: 100_000}
	_, bip9 := BuildSoftforksForTip(j, j.tip, chain.MainnetDogecoin)
	first := bip9["csv"].(map[string]interface{})
	if first["status"] != "failed" || first["since"].(int64) <= 0 {
		t.Fatalf("csv %#v", first)
	}
	j.tip, j.noWalk = 5_000_000, true
	_, bip9 = BuildSoftforksForTip(j, j.tip, chain.MainnetDogecoin)
	csv := bip9["csv"].(map[string]interface{})
	if csv["status"] != "failed" || csv["since"] != first["since"] {
		t.Fatalf("csv %#v", csv)
	}
}

func TestBuildSoftforksForTipBeforeCSV(t *testing.T) {
	_, bip9 := BuildSoftforksForTip(nil, 100_000, chain.MainnetDogecoin)
	csv := bip9["csv"].(map[string]interface{})
	if csv["status"] != "defined" {
		t.Fatalf("status=%v", csv["status"])
	}
	if csv["bit"].(int) != 0 {
		t.Fatalf("bit %#v", csv["bit"])
	}
	if csv["startTime"].(int64) != 1462060800 {
		t.Fatalf("startTime %#v", csv["startTime"])
	}
	seg := bip9["segwit"].(map[string]interface{})
	if seg["status"] != "defined" {
		t.Fatalf("segwit status=%v", seg["status"])
	}
}
