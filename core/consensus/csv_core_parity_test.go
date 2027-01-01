// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"encoding/binary"
	"errors"
	"testing"

	"dogego/chain"
	"dogego/primitives"
	"dogego/wire"
)

// synthJournal is a header chain of tip+1 headers with the given version and
// one-minute spacing. It stores nothing, so a mainnet-height chain is cheap.
type synthJournal struct {
	tip     int64
	version uint32
	time0   uint32
}

func (j synthJournal) TipHeight() (int64, error) { return j.tip, nil }

func (j synthJournal) ReadHeaderAt(h int64) ([]byte, error) {
	if h < 0 || h > j.tip {
		return nil, errors.New("height")
	}
	b := make([]byte, 80)
	binary.LittleEndian.PutUint32(b[0:4], j.version)
	binary.LittleEndian.PutUint32(b[68:72], j.time0+uint32(h)*60)
	return b, nil
}

func (synthJournal) HeightByDisplayHash(string) (int64, error) { return 0, errors.New("height") }

// heightView is a prevout view that also knows confirmation heights.
type heightView map[[36]byte]PrevOut

func (v heightView) Lookup(h [32]byte, i uint32) (PrevOut, bool) {
	p, ok := v[outpointKey(h, i)]
	return p, ok
}

func (v heightView) UnspentHeight(h [32]byte, i uint32) (int64, bool) {
	p, ok := v[outpointKey(h, i)]
	return p.Height, ok
}

// coreCSVChain builds a header chain for net where, as on the real chain, no
// block signals a version-bits deployment.
func coreCSVChain(t *testing.T, net chain.Network, tip int64) synthJournal {
	t.Helper()
	ResetBIP9Cache()
	t.Cleanup(ResetBIP9Cache)
	j := synthJournal{tip: tip, version: 0x00620104, time0: 1386325540}
	if net == chain.RebootTestnet {
		j.time0 = chain.GenesisTime
	}
	p := BIP9ParamsForNetwork(net)
	for _, d := range p.Deployments {
		if d.Name != "csv" {
			continue
		}
		r, err := EvaluateBIP9AtTip(j, net, d, p.Period, p.Threshold)
		if err != nil || r.Status != ThresholdFailed {
			t.Fatalf("%v: csv BIP9 state %s err %v, want failed as in Core", net, r.Status, err)
		}
	}
	return j
}

func TestCSVNeverBuriedOnMainnetAndTestnet(t *testing.T) {
	for _, net := range []chain.Network{chain.MainnetDogecoin, chain.RebootTestnet} {
		for _, h := range []int64{0, 419328, 708658, 5_000_000} {
			if CSVActiveAt(h, net) {
				t.Fatalf("%v: CSV active at %d without a header chain; Core has no buried CSV height", net, h)
			}
			if ScriptFlagsForHeight(h, net)&ScriptVerifyCheckSequenceVerify != 0 {
				t.Fatalf("%v: CSV script flag at %d", net, h)
			}
			if BIP68ActiveAt(h, net) {
				t.Fatalf("%v: BIP68 active at %d", net, h)
			}
		}
	}
}

// relLockBlock connects a block at height whose only tx spends prev with the
// given version, sequence and scriptSig.
func relLockBlock(t *testing.T, net chain.Network, height int64, j HeaderChain, prevScript []byte, prevHeight int64, version int32, seq uint32) (*wire.Tx, heightView, error) {
	t.Helper()
	prevHash := [32]byte{0x42}
	view := heightView{outpointKey(prevHash, 0): {Value: 10_000_000_000, PkScript: prevScript, Height: prevHeight}}
	spend := &wire.Tx{
		Version: version,
		Vin:     []wire.TxIn{{PrevHash: prevHash, PrevIdx: 0, Sequence: seq}},
		Vout:    []wire.TxOut{{Value: 9_000_000_000, PkScript: []byte{0x51}}},
	}
	txs := []*wire.Tx{minimalCoinbaseWireTx(t), spend}
	hdr := primitives.BlockHeader{Version: 0x00620104, MerkleRoot: wire.BlockMerkleRoot(txs), Timestamp: 1747000000, Bits: 0x1e0ffff0}
	return spend, view, ConnectBlockTxs(txs, nil, hdr, height, net, view, nil, j)
}

// Core ConnectBlock enforces BIP68 only when VersionBitsState(pindex->pprev,
// DEPLOYMENT_CSV) is ACTIVE. It is never active on mainnet or testnet, so a
// block with an unmet relative lock is valid there.
func TestBlockAcceptsUnmetBIP68LockLikeCore(t *testing.T) {
	anyoneCanSpend := []byte{0x51}
	for _, net := range []chain.Network{chain.MainnetDogecoin, chain.RebootTestnet} {
		const height = 5_000_000
		j := coreCSVChain(t, net, height)
		// A 10-block relative lock on a coin confirmed one block earlier.
		spend, view, err := relLockBlock(t, net, height, j, anyoneCanSpend, height-1, 2, 10)
		if err != nil {
			t.Fatalf("%v: block with unmet BIP68 lock rejected, Core accepts it: %v", net, err)
		}
		// The lock really is unmet: enforcing BIP68 would fail.
		if SequenceLocks(spend, SequenceEvalBlock{Height: height}, []int{height - 1}, j, true) {
			t.Fatalf("%v: test tx does not have an unmet relative lock", net)
		}
		// Core's mempool still enforces BIP68 as policy (STANDARD_LOCKTIME_VERIFY_FLAGS).
		adm := MempoolAdmission{View: view, Journal: synthJournal{tip: height - 1, version: j.version, time0: j.time0}, Net: net}
		if err := adm.CheckSequenceLocks(spend); !errors.Is(err, ErrSequenceLock) || MempoolRejectReason(err) != "non-BIP68-final" {
			t.Fatalf("%v: mempool sequence check %v, want non-BIP68-final", net, err)
		}
	}
}

// Without an active CSV deployment Core treats OP_CHECKSEQUENCEVERIFY as
// OP_NOP3 in blocks. A version 1 tx with a final sequence fails every CSV
// check, so it is valid only while the opcode is a NOP.
func TestBlockTreatsCSVAsNOPLikeCore(t *testing.T) {
	csvScript := []byte{0x01, 0x64, opCheckSequenceVerify, 0x75, 0x51} // <100> OP_CSV OP_DROP OP_TRUE
	for _, net := range []chain.Network{chain.MainnetDogecoin, chain.RebootTestnet} {
		const height = 5_000_000
		j := coreCSVChain(t, net, height)
		spend, view, err := relLockBlock(t, net, height, j, csvScript, height-1, 1, 0xffffffff)
		if err != nil {
			t.Fatalf("%v: block with OP_CSV spend rejected, Core runs OP_CSV as a NOP: %v", net, err)
		}
		if f := ScriptFlagsForChain(height, net, j); f&ScriptVerifyCheckSequenceVerify != 0 {
			t.Fatalf("%v: CSV flag set for blocks", net)
		}
		// With the CSV flag the same spend fails, so the NOP path was taken.
		if err := VerifyScriptFlags(spend, view, ScriptVerifyCheckSequenceVerify); err == nil {
			t.Fatalf("%v: spend passes with the CSV flag; test is not meaningful", net)
		}
	}
}

// BIP113 is part of the CSV deployment: without it Core uses the block time,
// not the median time past, as the time-lock cutoff in blocks.
func TestBlockTimeLockUsesBlockTimeWithoutCSV(t *testing.T) {
	const height = 5_000_000
	j := coreCSVChain(t, chain.MainnetDogecoin, height)
	ctx, err := LockTimeContextAtBlock(j, height, CSVActiveForBlock(height, chain.MainnetDogecoin, j))
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(j.time0) + height*60; ctx.BlockTime != want {
		t.Fatalf("cutoff %d, want block time %d", ctx.BlockTime, want)
	}
}
