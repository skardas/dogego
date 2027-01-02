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

// Core PSTBPackageResult parentError/parentDoS and childError/childDoS: a
// member failed when its error is set, whatever the shared reason is, and
// its DoS is the score of its own state (pstbpackage.cpp AcceptInner:
// ParentCheapChecks sets parentError for "package-conflict" too, and a
// failing AddOne sets parentError/childError and DoSOf(state) for every
// reason, lines 405-416). With no member error, a package failure on fee,
// conflict or topology scores nobody.
func TestPackageMemberDoS(t *testing.T) {
	inv := func(reason string, dos int) error {
		return &consensus.MempoolReject{Reason: reason, Code: consensus.RejectCodeInvalid, DoS: dos}
	}
	parent := func(e string) consensus.PackageResult { return consensus.PackageResult{ParentError: e} }
	child := func(e string) consensus.PackageResult { return consensus.PackageResult{ChildError: e} }
	cases := []struct {
		res           consensus.PackageResult
		err           error
		pFail, cFail  bool
		parent, child int
	}{
		{child("bad-txns-in-belowout"), &consensus.PackageError{Reason: "child-invalid:bad-txns-in-belowout", Err: inv("bad-txns-in-belowout", 100)}, false, true, 0, 100},
		{child("bad-txns-vin-empty"), &consensus.PackageError{Reason: "child-invalid:bad-txns-vin-empty", Err: inv("bad-txns-vin-empty", 10)}, false, true, 0, 10},
		{parent("mandatory-script-verify-flag-failed (x)"), &consensus.PackageError{Reason: "parent-invalid:mandatory-script-verify-flag-failed (x)", Err: inv("mandatory-script-verify-flag-failed (x)", 100)}, true, false, 100, 0},
		{parent("bad-dip-spend"), &consensus.PackageError{Reason: "parent-invalid:bad-dip-spend", Err: inv("bad-dip-spend", 0)}, true, false, 0, 0},
		{child("non-mandatory-script-verify-flag (x)"), &consensus.PackageError{Reason: "child-invalid:non-mandatory-script-verify-flag (x)", Err: &consensus.MempoolReject{Reason: "non-mandatory-script-verify-flag (x)", Code: consensus.RejectCodeNonstandard}}, false, true, 0, 0},
		// No member error: a wrapper with a score under a non-member reason is ignored.
		{consensus.PackageResult{}, &consensus.PackageError{Reason: "package-conflict", Err: inv("mandatory-script-verify-flag-failed (y)", 100)}, false, false, 0, 0},
		{consensus.PackageResult{}, &consensus.PackageError{Reason: "package-fee-too-low", Err: errors.New("1 < 2")}, false, false, 0, 0},
		{consensus.PackageResult{}, errors.New("plain"), false, false, 0, 0},
		// A member error under a shared reason: the member failed, with its own DoS.
		{parent("package-conflict"), &consensus.PackageError{Reason: "package-conflict", Err: errors.New("parent input 0 is spent in the mempool")}, true, false, 0, 0},
		{child("bad-txns-spends-conflicting-tx"), &consensus.PackageError{Reason: "package-conflict", Err: inv("bad-txns-spends-conflicting-tx", 10)}, false, true, 0, 10},
		{child("insufficient priority"), &consensus.PackageError{Reason: "package-fee-too-low", Err: &consensus.MempoolReject{Reason: "insufficient priority", Code: wire.RejectInsufficientFee}}, false, true, 0, 0},
	}
	for _, c := range cases {
		pf, p, cf, ch := packageMemberFailure(c.res, c.err)
		if pf != c.pFail || cf != c.cFail || p != c.parent || ch != c.child {
			t.Errorf("%v: parent %v/%d child %v/%d, want %v/%d %v/%d", c.err, pf, p, cf, ch, c.pFail, c.parent, c.cFail, c.child)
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
