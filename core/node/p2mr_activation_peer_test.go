// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"net"
	"testing"

	"dogego/chain"
	"dogego/consensus"
	"dogego/rpc"
	"dogego/wire"
)

// p2mrTipChain is a HeaderChain stub that only reports its tip height.
type p2mrTipChain struct{ tip int64 }

func (c p2mrTipChain) TipHeight() (int64, error)                 { return c.tip, nil }
func (c p2mrTipChain) ReadHeaderAt(int64) ([]byte, error)        { return nil, errors.New("no headers") }
func (c p2mrTipChain) HeightByDisplayHash(string) (int64, error) { return 0, errors.New("no headers") }

const p2mrPeerTestH = int64(120)

func withRegtestP2MRHeight(t *testing.T, h int64) {
	t.Helper()
	old := consensus.P2MRActivationHeight(chain.Regtest)
	if err := consensus.SetRegtestP2MRHeight(h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = consensus.SetRegtestP2MRHeight(old) })
}

func p2mrWitnessTxPayload(t *testing.T, n byte) []byte {
	t.Helper()
	tx := &wire.Tx{Version: 1}
	tx.Vin = []wire.TxIn{{PrevHash: [32]byte{n, 1}, Sequence: 0xffffffff, Witness: [][]byte{{0x01}, {0xd2}}}}
	tx.Vout = []wire.TxOut{{Value: 1_000_000, PkScript: append([]byte{0x76, 0xa9, 0x14}, append(make([]byte, 20), 0x88, 0xac)...)}}
	b, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestP2MRWitnessGateFollowsNextBlock pins the relay gate to the rules of the
// next block: witness txs are accepted for relay exactly when the block on
// top of the current tip enforces P2MR.
func TestP2MRWitnessGateFollowsNextBlock(t *testing.T) {
	withRegtestP2MRHeight(t, p2mrPeerTestH)
	for _, c := range []struct {
		tip  int64
		want bool
	}{
		{p2mrPeerTestH - 3, false},
		{p2mrPeerTestH - 2, false},
		{p2mrPeerTestH - 1, true},
		{p2mrPeerTestH, true},
	} {
		if got := witnessAcceptedForNextBlock(p2mrTipChain{c.tip}, chain.Regtest); got != c.want {
			t.Fatalf("tip %d: witness accepted=%v want %v", c.tip, got, c.want)
		}
	}
	// Unscheduled networks never accept witness relay.
	if witnessAcceptedForNextBlock(p2mrTipChain{1 << 40}, chain.MainnetDogecoin) {
		t.Fatal("mainnet accepted witness relay")
	}
}

// TestP2MRWitnessTxOneBlockEarlyNotMisbehavior: a peer one block ahead of us
// (its next block is H) relays a P2MR witness tx while our tip is H-2. That
// is honest behaviour at the activation edge; this node even asks for
// witness serializations (MSG_WITNESS_TX) from NODE_WITNESS peers as soon as
// P2MR is scheduled, so the reply to our own getdata arrives here as well.
// Core answers such txs with DoS 0 ("no-witness-yet"): reject, never score.
func TestP2MRWitnessTxOneBlockEarlyNotMisbehavior(t *testing.T) {
	t.Skip("BUG: witness tx from a peer one block ahead of activation scores misbehaviour 20 (node/p2p_tx.go:30 via :59); five such txs ban an honest peer")
	withRegtestP2MRHeight(t, p2mrPeerTestH)
	bans := rpc.NewMemoryBanManager()
	mb := NewMisbehaviorTracker(bans)
	const peer = "203.0.113.77:18444"
	j := p2mrTipChain{p2mrPeerTestH - 2}
	for i := 0; i < 6; i++ {
		err := AdmitInboundTx(p2mrWitnessTxPayload(t, byte(i)), peer, nil, mb, nil, nil, nil, nil, nil, j, chain.Regtest, 0, false, consensus.StandardPolicy{}, consensus.MempoolRelayLimits{})
		if !errors.Is(err, ErrWitnessTxRejected) {
			t.Fatalf("tx %d: err=%v, want ErrWitnessTxRejected", i, err)
		}
	}
	if s := mb.Score(peer); s != 0 {
		t.Fatalf("misbehaviour score %d for witness txs one block before activation, want 0", s)
	}
	if bans.IsBanned(net.ParseIP("203.0.113.77")) {
		t.Fatal("peer banned for relaying witness txs one block before activation")
	}
}

// TestP2MRWitnessTxPreActivationRejectedWithoutPool checks the gate itself:
// before the edge the witness tx never reaches the mempool (nil pool is safe)
// and a legacy tx is not caught by it.
func TestP2MRWitnessTxPreActivationRejectedWithoutPool(t *testing.T) {
	withRegtestP2MRHeight(t, p2mrPeerTestH)
	j := p2mrTipChain{p2mrPeerTestH - 2}
	err := AdmitInboundTx(p2mrWitnessTxPayload(t, 9), "", nil, nil, nil, nil, nil, nil, nil, j, chain.Regtest, 0, false, consensus.StandardPolicy{}, consensus.MempoolRelayLimits{})
	if !errors.Is(err, ErrWitnessTxRejected) {
		t.Fatalf("err=%v, want ErrWitnessTxRejected", err)
	}
	// After the edge the gate lets the tx through to admission (which needs
	// a pool, so stop at the gate predicate).
	if !witnessAcceptedForNextBlock(p2mrTipChain{p2mrPeerTestH - 1}, chain.Regtest) {
		t.Fatal("gate closed at H-1")
	}
}
