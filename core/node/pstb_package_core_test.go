// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"testing"

	"dogego/consensus"
	"dogego/mempool"
	"dogego/wire"
)

// Core pstbrelay.cpp and LoadMempoolTx call AcceptPSTBPackage(pool, parent,
// child, res) with nAbsurdFee = 0 and maxFeeRate = 0, and AcceptInner
// requires PSTBPhaseAt(tip + 1) == MANDATORY (pstbpackage.cpp AcceptInner
// step 3).
func TestPSTBPackageOptionsCore(t *testing.T) {
	opt := pstbPackageOptions(mempool.New(10))
	if !opt.RequirePSTBPhase {
		t.Fatal("the node's package admission must require the MANDATORY phase")
	}
	if opt.MaxPackageFee >= 0 {
		t.Fatalf("a peer package has no fee limit (Core nAbsurdFee = 0), got %d", opt.MaxPackageFee)
	}
	if opt.MaxFeeRatePerKB != 0 {
		t.Fatalf("a peer package has no feerate limit, got %d", opt.MaxFeeRatePerKB)
	}
}

// Core PSTBPackageResult parentDoS/childDoS: the DoS of the failing member's
// own state; a package failure on fee, conflict or topology scores nobody.
func TestPackageMemberDoS(t *testing.T) {
	inv := func(reason string, dos int) error {
		return &consensus.MempoolReject{Reason: reason, Code: consensus.RejectCodeInvalid, DoS: dos}
	}
	cases := []struct {
		err           error
		parent, child int
	}{
		{&consensus.PackageError{Reason: "child-invalid:bad-txns-in-belowout", Err: inv("bad-txns-in-belowout", 100)}, 0, 100},
		{&consensus.PackageError{Reason: "child-invalid:bad-txns-vin-empty", Err: inv("bad-txns-vin-empty", 10)}, 0, 10},
		{&consensus.PackageError{Reason: "parent-invalid:mandatory-script-verify-flag-failed (x)", Err: inv("mandatory-script-verify-flag-failed (x)", 100)}, 100, 0},
		{&consensus.PackageError{Reason: "parent-invalid:bad-dip-spend", Err: inv("bad-dip-spend", 0)}, 0, 0},
		{&consensus.PackageError{Reason: "child-invalid:non-mandatory-script-verify-flag (x)", Err: &consensus.MempoolReject{Reason: "non-mandatory-script-verify-flag (x)", Code: consensus.RejectCodeNonstandard}}, 0, 0},
		// A wrapper with a wrong score under a non-member reason is ignored.
		{&consensus.PackageError{Reason: "package-conflict", Err: inv("mandatory-script-verify-flag-failed (y)", 100)}, 0, 0},
		{&consensus.PackageError{Reason: "package-fee-too-low", Err: errors.New("1 < 2")}, 0, 0},
		{errors.New("plain"), 0, 0},
	}
	for _, c := range cases {
		p, ch, _ := packageMemberDoS(c.err)
		if p != c.parent || ch != c.child {
			t.Errorf("%v: parentDoS %d childDoS %d, want %d %d", c.err, p, ch, c.parent, c.child)
		}
	}
}

// Core IsFeeFloorReject: REJECT_INSUFFICIENTFEE with one of the three fee
// floor reasons. "mempool full", "insufficient fee" (replacement) and a
// reorg re-add (no ErrMinRelayFee in the chain) are not.
func TestIsFeeFloorReject(t *testing.T) {
	fee := func(reason string, inner error) error {
		return &consensus.MempoolReject{Reason: reason, Code: wire.RejectInsufficientFee, Err: inner}
	}
	for _, r := range []string{"mempool min fee not met", "insufficient priority", "rate limited free transaction"} {
		if !isFeeFloorReject(fee(r, consensus.ErrMinRelayFee)) {
			t.Errorf("%q must be a fee floor reject", r)
		}
		if isFeeFloorReject(fee(r, errors.New(r))) {
			t.Errorf("%q without ErrMinRelayFee (reorg source) must not be rescued", r)
		}
	}
	for _, e := range []error{
		fee("mempool full", mempool.ErrMempoolFull),
		fee("insufficient fee", consensus.ErrRBFInsufficientFee),
		&consensus.MempoolReject{Reason: "dust", Code: wire.RejectNonstandard, Err: consensus.ErrMinRelayFee},
		nil,
	} {
		if isFeeFloorReject(e) {
			t.Errorf("%v must not be a fee floor reject", e)
		}
	}
}

// Each admission path has an explicit source: a relayed tx is SourcePeer
// with the package paths, a reorg re-add is SourceReorg with none.
func TestAdmitPeerTxMode(t *testing.T) {
	if s, m := admitPeerTxMode(consensus.ReorgPeerAddr, true); s != consensus.SourceReorg || m != pkgNone {
		t.Fatalf("reorg: source %v mode %d", s, m)
	}
	if s, m := admitPeerTxMode(consensus.ReorgPeerAddr, false); s != consensus.SourceReorg || m != pkgNone {
		t.Fatalf("reorg without relay: source %v mode %d", s, m)
	}
	if s, m := admitPeerTxMode("1.2.3.4:22556", true); s != consensus.SourcePeer || m != pkgFull {
		t.Fatalf("peer: source %v mode %d", s, m)
	}
	if s, m := admitPeerTxMode("dgr-client", false); s != consensus.SourcePeer || m != pkgChildOnly {
		t.Fatalf("dgr: source %v mode %d", s, m)
	}
}
