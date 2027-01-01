// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"errors"
	"testing"

	"dogego/chain"
	"dogego/mempool"
	"dogego/wire"
)

// heightStubView is a prevout view with confirmed heights.
type heightStubView struct {
	mempoolStubPrevOutView
	heights map[[36]byte]int64
}

func (v heightStubView) UnspentHeight(h [32]byte, i uint32) (int64, bool) {
	x, ok := v.heights[outpointKey(h, i)]
	return x, ok
}

func oneInputTx(prev [32]byte, out int64, pk []byte) *wire.Tx {
	return &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: prev, PrevIdx: 0, Sequence: 0xffffffff, Script: make([]byte, 24)}},
		Vout:    []wire.TxOut{{Value: out, PkScript: pk}},
	}
}

// Core GetVirtualTransactionSize: max(weight, sigops * bytespersigop) / 4.
func TestMempoolTxSizeCountsSigOps(t *testing.T) {
	t.Cleanup(func() { SetBytesPerSigOp(DefaultBytesPerSigOp) })
	many := make([]byte, 20)
	for i := range many {
		many[i] = 0xac // OP_CHECKSIG
	}
	tx := oneInputTx([32]byte{1}, 1, many)
	view := mempoolStubPrevOutView{}
	w, _ := wire.TransactionWeight(tx)
	sig := GetTransactionSigOpCost(tx, view)
	if sig != 80 {
		t.Fatalf("sigop cost %d", sig)
	}
	if got, want := MempoolTxSize(tx, view), (sig*DefaultBytesPerSigOp+3)/4; int64(w) >= sig*DefaultBytesPerSigOp || got != want {
		t.Fatalf("vsize %d want %d (weight %d)", got, want, w)
	}
	SetBytesPerSigOp(0)
	if got := MempoolTxSize(tx, view); got != int64((w+3)/4) {
		t.Fatalf("bytespersigop=0: vsize %d weight %d", got, w)
	}
}

// Core AllowFree is strict: priority > COIN * 144 / 250.
func TestAllowFreeThreshold(t *testing.T) {
	if AllowFree(AllowFreeThreshold) || !AllowFree(AllowFreeThreshold+1) {
		t.Fatal("AllowFree must be strictly above the threshold")
	}
}

// Core GetDogecoinMinRelayFee: 0 with a positive prioritisetransaction delta,
// else the relay fee plus the soft dust fee.
func TestDogecoinMinRelayFeeDeltaAndDust(t *testing.T) {
	pk := fixtureP2PKHScript()
	tx := oneInputTx([32]byte{2}, SoftDustLimitKoinu()-1, pk)
	base := FeeForVSize(MinRelayTxFeePerKB(), 200)
	if got := DogecoinMinRelayFee(tx, 200, false, 0); got != base+SoftDustLimitKoinu() {
		t.Fatalf("fee %d want %d", got, base+SoftDustLimitKoinu())
	}
	if got := DogecoinMinRelayFee(tx, 200, false, 1); got != 0 {
		t.Fatalf("positive delta: %d", got)
	}
	if got := DogecoinMinRelayFee(tx, 200, true, 0); got != 0 {
		t.Fatalf("allow free small tx: %d", got)
	}
}

// Core coin-age priority: value * age / modified size.
func TestTxPriorityCoreFormula(t *testing.T) {
	prev := [32]byte{3}
	pk := fixtureP2PKHScript()
	tx := oneInputTx(prev, 900_000_000, pk)
	view := heightStubView{
		mempoolStubPrevOutView: mempoolStubPrevOutView{outpointKey(prev, 0): {Value: 1_000_000_000, PkScript: pk}},
		heights:                map[[36]byte]int64{outpointKey(prev, 0): 100},
	}
	size := MempoolTxSize(tx, view)
	got := TxPriority(tx, view, 200, size)
	want := 1e9*100/float64(CalculateModifiedSize(tx, 0)) + 1e9/float64(CalculateModifiedSize(tx, size))
	if got != want {
		t.Fatalf("priority %v want %v", got, want)
	}
	// A mempool parent (no height) gives no priority.
	if p := TxPriority(tx, mempoolStubPrevOutView{outpointKey(prev, 0): {Value: 1e9, PkScript: pk}}, 200, size); p != 0 {
		t.Fatalf("unconfirmed input priority %v", p)
	}
}

// The fee checks of Core AcceptToMemoryPoolWorker, by source.
func TestCorePriorityAndFeeChecksBySource(t *testing.T) {
	t.Cleanup(func() { SetRelayPriority(DefaultRelayPriority); SetLimitFreeRelay(DefaultLimitFreeRelay) })
	tx := oneInputTx([32]byte{4}, 1_000_000_000, fixtureP2PKHScript())
	const size = 200
	high, low := AllowFreeThreshold*2, 0.0
	local := MempoolAdmission{Source: SourceLocal}
	peer := MempoolAdmission{Source: SourcePeer}
	reorg := MempoolAdmission{Source: SourceReorg}

	// Zero fee, high priority: local accepts (fLimitFree = false).
	if err := local.corePriorityAndFeeChecks(tx, size, 0, 0, high); err != nil {
		t.Fatalf("local high priority: %v", err)
	}
	// A peer hits the free-relay limiter (-limitfreerelay=0).
	err := peer.corePriorityAndFeeChecks(tx, size, 0, 0, high)
	if MempoolRejectReason(err) != "rate limited free transaction" || MempoolRejectCode(err) != RejectCodeInsufficientFee || MempoolRejectDoS(err) != 0 {
		t.Fatalf("peer: %v", err)
	}
	// Low priority: insufficient priority from every source.
	for _, a := range []MempoolAdmission{local, peer, reorg} {
		err := a.corePriorityAndFeeChecks(tx, size, 0, 0, low)
		if MempoolRejectReason(err) != "insufficient priority" || MempoolRejectCode(err) != RejectCodeInsufficientFee {
			t.Fatalf("source %d: %v", a.Source, err)
		}
		if got := errors.Is(err, ErrMinRelayFee); got != (a.Source != SourceReorg) {
			t.Fatalf("source %d: ErrMinRelayFee in chain = %v", a.Source, got)
		}
	}
	// -relaypriority=0 turns the priority check off.
	SetRelayPriority(false)
	if err := local.corePriorityAndFeeChecks(tx, size, 0, 0, low); err != nil {
		t.Fatalf("relaypriority=0: %v", err)
	}
	SetRelayPriority(true)
	// A positive fee delta (prioritisetransaction) passes the peer limiter.
	if err := peer.corePriorityAndFeeChecks(tx, size, 0, 1, high); err != nil {
		t.Fatalf("peer with delta: %v", err)
	}
}

// Core IsDust: value below -harddustlimit, unless the script is unspendable.
func TestHardDustCoreRule(t *testing.T) {
	pol := DefaultStandardPolicy()
	pk := fixtureP2PKHScript()
	if !IsOutputDustEffective(wire.TxOut{Value: HardDustLimitKoinu - 1, PkScript: pk}, pol, DefaultMinRelayTxFeePerKB) {
		t.Fatal("below hard limit must be dust")
	}
	if IsOutputDustEffective(wire.TxOut{Value: HardDustLimitKoinu, PkScript: pk}, pol, DefaultMinRelayTxFeePerKB) {
		t.Fatal("at hard limit is not dust")
	}
	big := make([]byte, MaxStandardScriptSize+1)
	if IsOutputDustEffective(wire.TxOut{Value: 0, PkScript: big}, pol, DefaultMinRelayTxFeePerKB) {
		t.Fatal("a script over 10000 bytes is unspendable, not dust")
	}
	if !IsUnspendableScript(big) || IsUnspendableScript(make([]byte, MaxStandardScriptSize)) {
		t.Fatal("Core IsUnspendable: size > MAX_SCRIPT_SIZE")
	}
}

// Core IsPushOnly counts OP_RESERVED (0x50) as a push.
func TestPolicyPushOnlyAcceptsOpReserved(t *testing.T) {
	if !isPushOnlyCore([]byte{0x50, 0x51}) || isPushOnlyCore([]byte{0x61}) {
		t.Fatal("isPushOnlyCore")
	}
	tx := oneInputTx([32]byte{5}, HardDustLimitKoinu+1_000_000, fixtureP2PKHScript())
	tx.Vin[0].Script = []byte{0x50}
	if err := IsStandardTx(tx, DefaultStandardPolicy(), DustRelayFeePerKB); err != nil {
		t.Fatalf("OP_RESERVED scriptSig: %v", err)
	}
	// OP_RETURN followed by OP_RESERVED is null data (Core TX_NULL_DATA).
	tx.Vin[0].Script = []byte{0x51}
	tx.Vout = append(tx.Vout, wire.TxOut{Value: 0, PkScript: []byte{0x6a, 0x50}})
	if err := IsStandardTx(tx, DefaultStandardPolicy(), DustRelayFeePerKB); err != nil {
		t.Fatalf("OP_RETURN OP_RESERVED: %v", err)
	}
}

// Core IsStandard: v0 key-hash and script-hash outputs are standard once
// witness (DIP-P2MR) is enabled, and not before.
func TestWitnessV0OutputStandardAfterActivation(t *testing.T) {
	p2wpkh := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	p2wsh := append([]byte{0x00, 0x20}, make([]byte, 32)...)
	v3 := append([]byte{0x53, 0x20}, make([]byte, 32)...)
	for _, c := range []struct {
		pk   []byte
		on   bool
		want bool
	}{
		{p2wpkh, true, true}, {p2wsh, true, true}, {p2wpkh, false, false}, {p2wsh, false, false}, {v3, true, false},
	} {
		pol := DefaultStandardPolicy()
		pol.P2MR = c.on
		tx := oneInputTx([32]byte{6}, HardDustLimitKoinu+1_000_000, c.pk)
		tx.Vin[0].Script = []byte{0x51}
		if got := IsStandardTx(tx, pol, DustRelayFeePerKB) == nil; got != c.want {
			t.Fatalf("%x active=%v: standard=%v", c.pk[:2], c.on, got)
		}
	}
}

// Core STANDARD_SCRIPT_VERIFY_FLAGS at every height, without SIGPUSHONLY.
func TestMempoolScriptFlagsAreCoreStandard(t *testing.T) {
	for _, h := range []int64{1, 100_000, 5_000_000} {
		f := ScriptFlagsForMempool(h, chain.MainnetDogecoin, nil)
		if f&ScriptVerifySigPushOnly != 0 {
			t.Fatal("SIGPUSHONLY is not a Core standard flag")
		}
		need := ScriptVerifyCheckSequenceVerify | ScriptVerifyCheckLockTimeVerify | ScriptVerifyDERSig | ScriptVerifyCleanStack | ScriptVerifyNullFail | ScriptVerifyLowS
		if f&need != need {
			t.Fatalf("height %d flags %x", h, f)
		}
	}
}

// Core CheckInputs: a failure only under standard flags is non-mandatory
// (REJECT_NONSTANDARD, DoS 0); a failure under the mandatory flags too is
// mandatory (REJECT_INVALID, DoS 100).
func TestMandatoryScriptFailureSplit(t *testing.T) {
	fix, err := buildDiscourageNopRejectFixture()
	if err != nil {
		t.Fatal(err)
	}
	tx, adm, err := mempoolAdmissionFromFixture(fix)
	if err != nil {
		t.Fatal(err)
	}
	err = AcceptMempoolTxAdmission(tx, adm)
	if MempoolRejectReason(err) != "non-mandatory-script-verify-flag (NOPx reserved for soft-fork upgrades)" ||
		MempoolRejectCode(err) != RejectCodeNonstandard || MempoolRejectDoS(err) != 0 {
		t.Fatalf("non-mandatory: %v", err)
	}

	// A P2SH redeem script that leaves false fails under P2SH (mandatory).
	redeem := []byte{0x00}
	pool := mempool.New(10)
	funding := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0x71}, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 1_000_000_000, PkScript: fixtureP2SHScript(redeem)}}}
	raw, _ := funding.Serialize()
	if err := pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	spend := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: funding.TxHash(), Sequence: 0xffffffff, Script: []byte{0x01, 0x00}}},
		Vout: []wire.TxOut{{Value: 900_000_000, PkScript: fixtureP2PKHScript()}}}
	err = AcceptMempoolTxAdmission(spend, MempoolAdmission{View: &MempoolPrevOutView{Pool: pool}, Pool: pool, Source: SourceLocal})
	if MempoolRejectReason(err) != "mandatory-script-verify-flag-failed (Script evaluated without error but finished with a false/empty top stack element)" ||
		MempoolRejectCode(err) != RejectCodeInvalid || MempoolRejectDoS(err) != 100 {
		t.Fatalf("mandatory: %v", err)
	}
}

// Core: nAbsurdFee is only passed by sendrawtransaction and the wallet.
func TestAbsurdFeeOnlyForLocalSource(t *testing.T) {
	fix, err := buildAbsurdFeeRejectFixture()
	if err != nil {
		t.Fatal(err)
	}
	tx, adm, err := mempoolAdmissionFromFixture(fix)
	if err != nil {
		t.Fatal(err)
	}
	adm.Source = SourcePeer
	adm.MaxAbsurdFeeKoinu = DefaultMaxAbsurdTxFeeKoinu
	if err := CheckMempoolTxAdmission(tx, adm); err != nil {
		t.Fatalf("peer: %v", err)
	}
	adm.Source = SourceLocal
	err = CheckMempoolTxAdmission(tx, adm)
	if MempoolRejectReason(err) != "absurdly-high-fee" || MempoolRejectCode(err) != RejectCodeHighFee {
		t.Fatalf("local: %v", err)
	}
	adm.MaxAbsurdFeeKoinu = -1 // allowhighfees
	if err := CheckMempoolTxAdmission(tx, adm); err != nil {
		t.Fatalf("allowhighfees: %v", err)
	}
	if code, msg := SendRawTransactionRPCError(reject(RejectCodeHighFee, 0, "absurdly-high-fee", "", ErrAbsurdlyHighFee)); code != -26 || msg != "256: absurdly-high-fee" {
		t.Fatalf("rpc %d %q", code, msg)
	}
}

// Core -mempoolreplacement=0: every conflict is txn-mempool-conflict.
func TestMempoolReplacementOption(t *testing.T) {
	t.Cleanup(func() { SetMempoolReplacement(DefaultMempoolReplacement) })
	if !ParseMempoolReplacement("1") || ParseMempoolReplacement("0") || !ParseMempoolReplacement("fee,-optin") || ParseMempoolReplacement("-optin") {
		t.Fatal("ParseMempoolReplacement")
	}
	raw, prep, view, err := BuildRBFSufficientFeeDifferentialFixture()
	if err != nil {
		t.Fatal(err)
	}
	pool := mempool.New(100)
	if err := prep(pool); err != nil {
		t.Fatal(err)
	}
	tx, _ := wire.DeserializeTx(raw)
	adm := MempoolAdmission{View: view, Pool: pool, RBFPool: pool}
	SetMempoolReplacement(false)
	if err := AcceptMempoolTxPolicy(tx, adm); MempoolRejectReason(err) != "txn-mempool-conflict" {
		t.Fatalf("replacement off: %v", err)
	}
}

// Reorg re-adds never wrap ErrMinRelayFee (no PSTB package rescue).
func TestReorgSourceFromPeerAddr(t *testing.T) {
	pool := mempool.New(10)
	orphans := mempool.NewOrphanPool(10)
	tx := oneInputTx([32]byte{0x72}, 1, []byte{0x51})
	raw, _ := tx.Serialize()
	// The inputs are missing; only the source matters for this check.
	err := AcceptMempoolTxWithOrphans(raw, tx, pool, orphans, MempoolAdmission{View: &MempoolPrevOutView{Pool: pool}, Pool: pool, AcceptNonStandard: true}, ReorgPeerAddr)
	if err == nil {
		t.Fatal("expected a reject")
	}
	a := MempoolAdmission{Source: SourceReorg}
	if errors.Is(a.feeSentinel(errMempoolMinFee), ErrMinRelayFee) {
		t.Fatal("reorg fee reject must not match ErrMinRelayFee")
	}
	if !errors.Is(MempoolAdmission{}.feeSentinel(errMempoolMinFee), ErrMinRelayFee) {
		t.Fatal("peer fee reject must match ErrMinRelayFee")
	}
}

// The fee-only failure cache is bounded and starts again on a new tip.
func TestFeeOnlyFailureCache(t *testing.T) {
	var c feeOnlyCache
	c.add("tip1", "a")
	if !c.has("tip1", "a") || c.has("tip2", "a") {
		t.Fatal("cache per tip")
	}
	c.add("tip2", "b")
	if c.has("tip2", "a") || !c.has("tip2", "b") {
		t.Fatal("a new tip clears the cache")
	}
	for i := 0; i < maxFeeOnlyFailures+5; i++ {
		c.add("tip2", string(rune(i)))
	}
	if len(c.ids) > maxFeeOnlyFailures {
		t.Fatalf("cache size %d", len(c.ids))
	}
}

// Core BlockAssembler limits from -blockmaxweight / -blockmaxsize.
func TestBlockAssemblerLimitsLikeCore(t *testing.T) {
	t.Cleanup(func() { SetBlockAssemblerOptions(0, 0, -1) })
	SetBlockAssemblerOptions(0, 0, -1)
	l := CurrentBlockAssemblerLimits()
	if l.MaxWeight != 3_000_000 || l.MaxSize != 750_000 || l.PrioritySize != 27_000 || !l.SizeAccounting {
		t.Fatalf("defaults %+v", l)
	}
	SetBlockAssemblerOptions(2_000_000, 0, -1)
	if l := CurrentBlockAssemblerLimits(); l.MaxWeight != 2_000_000 || l.MaxSize != MaxBlockSerializedSize-1000 || l.SizeAccounting {
		t.Fatalf("weight only %+v", l)
	}
	SetBlockAssemblerOptions(0, 500_000, 0)
	if l := CurrentBlockAssemblerLimits(); l.MaxWeight != 2_000_000 || l.MaxSize != 500_000 || l.PrioritySize != 0 {
		t.Fatalf("size only %+v", l)
	}
	SetBlockAssemblerOptions(0, 10_000, -1)
	if l := CurrentBlockAssemblerLimits(); l.PrioritySize != 10_000 {
		t.Fatalf("priority area is at most the size %+v", l)
	}
}

// A DoS 0 REJECT_NONSTANDARD reject is a policy reject (ErrNonStandardTx);
// a mandatory failure (REJECT_INVALID, DoS 100) is not.
func TestNonMandatoryRejectIsPolicy(t *testing.T) {
	nm := reject(RejectCodeNonstandard, 0, "non-mandatory-script-verify-flag (unknown error)", "", errors.New("script"))
	if !errors.Is(nm, ErrNonStandardTx) {
		t.Fatal("non-mandatory must match ErrNonStandardTx")
	}
	m := reject(RejectCodeInvalid, 100, "mandatory-script-verify-flag-failed (unknown error)", "", errors.New("script"))
	if errors.Is(m, ErrNonStandardTx) {
		t.Fatal("mandatory must not match ErrNonStandardTx")
	}
}
