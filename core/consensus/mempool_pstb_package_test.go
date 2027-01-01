// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/pqcrypto/shrincs"
	"dogego/secp256k1"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

// pkgView is a map UTXO view for package tests.
type pkgView map[[36]byte]PrevOut

func (v pkgView) Lookup(h [32]byte, i uint32) (PrevOut, bool) {
	o, ok := v[outpointKey(h, i)]
	return o, ok
}

func pkgHash(parts ...any) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprint(parts...)))
}

var pkgRoot = pkgHash("migration-root")

func pkgLegacyScript(t testing.TB) []byte {
	t.Helper()
	priv, pub := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{7}, 32))
	d := pkgHash("digest")
	sig := append(ecdsa.Sign(priv, d[:]).Serialize(), pstb.LegacyHash)
	pk := pub.SerializeCompressed()
	out := append([]byte{byte(len(sig))}, sig...)
	return append(append(out, byte(len(pk))), pk...)
}

// pkgSweep builds a transaction with the PSTB frame (invalid signatures): one
// legacy input and the commitment input, one P2MR output. The coins go in v.
func pkgSweep(t testing.TB, v pkgView, seed string, legacy, commitment, out int64) *wire.Tx {
	t.Helper()
	lh, ch := pkgHash(seed, "legacy"), pkgHash(seed, "commitment")
	v[outpointKey(lh, 0)] = PrevOut{Value: legacy, PkScript: append([]byte{0x76, 0xa9, 0x14}, append(bytes.Repeat([]byte{1}, 20), 0x88, 0xac)...), Height: 50}
	v[outpointKey(ch, 0)] = PrevOut{Value: commitment, PkScript: p2mr.ScriptPubKey(pkgHash(seed, "anchor")), Height: 60}
	sig := make([]byte, shrincs.StatelessSignatureSize)
	sig[0] = shrincs.StatelessIndicator
	tx := &wire.Tx{
		Version:  2,
		LockTime: 129,
		Vin: []wire.TxIn{
			{PrevHash: lh, PrevIdx: 0, Script: pkgLegacyScript(t), Sequence: pstb.LegacySequence},
			{PrevHash: ch, PrevIdx: 0, Sequence: 10, Witness: [][]byte{sig, make([]byte, 80), {pstb.Control}}},
		},
		Vout: []wire.TxOut{{Value: out, PkScript: p2mr.ScriptPubKey(pkgRoot)}},
	}
	if err := pstb.CheckFrame(tx); err != nil {
		t.Fatalf("fixture frame: %v", err)
	}
	return tx
}

func pkgChild(parent *wire.Tx, fee int64) *wire.Tx {
	return &wire.Tx{
		Version: 2,
		Vin:     []wire.TxIn{{PrevHash: parent.TxHash(), PrevIdx: 0, Sequence: 0xfffffffd, Witness: [][]byte{bytes.Repeat([]byte{9}, 64), {0xc1}}}},
		Vout:    []wire.TxOut{{Value: parent.Vout[0].Value - fee, PkScript: p2mr.ScriptPubKey(pkgRoot)}},
	}
}

// pkgChildDust is pkgChild with a second output below the default soft dust limit.
func pkgChildDust(parent *wire.Tx, fee int64) *wire.Tx {
	c := pkgChild(parent, fee)
	c.Vout[0].Value -= 100_000
	c.Vout = append(c.Vout, wire.TxOut{Value: 100_000, PkScript: p2mr.ScriptPubKey(pkgRoot)})
	return c
}

func pkgRaw(t testing.TB, tx *wire.Tx) []byte {
	t.Helper()
	b, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// coreGetFee is CFeeRate::GetFee written out independently.
func coreGetFee(perK int64, size int64) int64 {
	fee := perK * size / 1000
	if fee == 0 && size != 0 && perK > 0 {
		fee = 1
	}
	return fee
}

// coreRequired is the spec fee rule written out independently.
func coreRequired(pol PackageFeePolicy, size int64, vouts ...[]wire.TxOut) int64 {
	req := coreGetFee(int64(pol.MinRelayFeePerKB), size)
	for _, vo := range vouts {
		for _, o := range vo {
			if o.Value < pol.SoftDustLimit {
				req += pol.SoftDustLimit
			}
		}
	}
	if d := coreGetFee(int64(pol.DynamicMinFeePerKB), size); d > req {
		req = d
	}
	return req
}

func TestCorePolicyVSize(t *testing.T) {
	v := pkgView{}
	sw := pkgSweep(t, v, "vsize", 10*KoinuPerCoin, KoinuPerCoin/100, 10*KoinuPerCoin)
	w, _ := wire.TransactionWeight(sw)
	if got := CorePolicyVSize(sw, v); got != (w+3)/4 || got != TxPolicySize(sw) {
		t.Fatalf("witness vsize %d, weight %d, dogego %d", got, w, TxPolicySize(sw))
	}
	legacy := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: pkgHash("l"), Script: []byte{0x51}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if got := CorePolicyVSize(legacy, v); got != len(legacy.SerializeForHash()) {
		t.Fatalf("legacy size %d", got)
	}
	// Many bare CHECKSIG outputs: the sigop term (20 bytes per sigop) decides.
	heavy := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: pkgHash("h"), Script: []byte{0x51}}}}
	for i := 0; i < 50; i++ {
		heavy.Vout = append(heavy.Vout, wire.TxOut{Value: 1, PkScript: []byte{0xac}})
	}
	sigops := GetTransactionSigOpCost(heavy, v)
	want := int((sigops*DefaultBytesPerSigOp + 3) / 4)
	if got := CorePolicyVSize(heavy, v); got != want || got <= TxPolicySize(heavy) {
		t.Fatalf("sigop size %d want %d (dogego standalone %d)", got, want, TxPolicySize(heavy))
	}
}

func TestPackageFeeRuleThreshold(t *testing.T) {
	cases := []struct {
		name string
		pol  PackageFeePolicy
		out  int64 // sweep output value
		dust bool
	}{
		{"static", PackageFeePolicy{MinRelayFeePerKB: 100_000, SoftDustLimit: KoinuPerCoin / 100}, 10 * KoinuPerCoin, false},
		{"odd_rate_rounding", PackageFeePolicy{MinRelayFeePerKB: 123_457, SoftDustLimit: KoinuPerCoin / 100}, 10 * KoinuPerCoin, false},
		{"dynamic_dominates", PackageFeePolicy{MinRelayFeePerKB: 100_000, DynamicMinFeePerKB: 900_001, SoftDustLimit: KoinuPerCoin / 100}, 10 * KoinuPerCoin, false},
		// The child has an output below the soft dust limit: its penalty counts.
		{"child_dust_penalty", PackageFeePolicy{MinRelayFeePerKB: 100_000, SoftDustLimit: KoinuPerCoin / 100}, 10 * KoinuPerCoin, true},
		{"dynamic_above_dust", PackageFeePolicy{MinRelayFeePerKB: 100_000, DynamicMinFeePerKB: KoinuPerCoin, SoftDustLimit: KoinuPerCoin / 100}, 10 * KoinuPerCoin, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := pkgView{}
			// The sweep pays 1 koinu: legacy 'out' plus a 0.01 DOGE commitment.
			sw := pkgSweep(t, v, tc.name, tc.out, KoinuPerCoin/100, tc.out+KoinuPerCoin/100-1)
			// Find the threshold with the real child (its change may be dust).
			mk := pkgChild
			if tc.dust {
				mk = pkgChildDust
			}
			fee := int64(1)
			var req int64
			for i := 0; i < 4; i++ {
				c := mk(sw, fee)
				f, err := ComputePackageFees([]*wire.Tx{sw, c}, v, tc.pol)
				if err != nil {
					t.Fatal(err)
				}
				req = coreRequired(tc.pol, int64(f.PackageSize), sw.Vout, c.Vout)
				if f.RequiredFee != req {
					t.Fatalf("required %d, independent formula %d", f.RequiredFee, req)
				}
				if fee == req-1 {
					break
				}
				fee = req - 1
			}
			at, below := mk(sw, fee), mk(sw, fee-1)
			if tc.dust && DogecoinDustFee(at.Vout, tc.pol.SoftDustLimit) != tc.pol.SoftDustLimit {
				t.Fatal("fixture child has no soft dust output")
			}
			fAt, err := ComputePackageFees([]*wire.Tx{sw, at}, v, tc.pol)
			if err != nil {
				t.Fatal(err)
			}
			fBelow, err := ComputePackageFees([]*wire.Tx{sw, below}, v, tc.pol)
			if err != nil {
				t.Fatal(err)
			}
			if fAt.PackageFee != req || fAt.RequiredFee != req || fBelow.RequiredFee != req {
				t.Fatalf("package fee %d required %d/%d want %d", fAt.PackageFee, fAt.RequiredFee, fBelow.RequiredFee, req)
			}
			if err := CheckPSTBPairFees(fAt); err != nil {
				t.Fatalf("threshold rejected: %v", err)
			}
			if err := CheckPSTBPairFees(fBelow); PackageRejectReason(err) != PackageReasonFeeTooLow {
				t.Fatalf("threshold-1: %v", err)
			}
			if fAt.FeeRatePerKB != fAt.PackageFee*1000/int64(fAt.PackageSize) {
				t.Fatal("feerate")
			}
			if fAt.Fees[0] >= fAt.StandaloneReq[0] {
				t.Fatal("fixture sweep is not below the floor")
			}
			t.Logf("package %d vB, required %d koinu, parent fee %d, child fee %d", fAt.PackageSize, req, fAt.Fees[0], fAt.Fees[1])
		})
	}
}

func TestPackageChildFloorThreshold(t *testing.T) {
	pol := PackageFeePolicy{MinRelayFeePerKB: 100_000, SoftDustLimit: KoinuPerCoin / 100}
	v := pkgView{}
	// The parent pays a lot, so only the child's own floor matters.
	sw := pkgSweep(t, v, "childfloor", 10*KoinuPerCoin, KoinuPerCoin, 10*KoinuPerCoin)
	probe := pkgChild(sw, 1)
	f0, _ := ComputePackageFees([]*wire.Tx{sw, probe}, v, pol)
	floor := coreGetFee(int64(pol.MinRelayFeePerKB), int64(f0.Sizes[1]))
	if f0.StandaloneReq[1] != floor {
		t.Fatalf("child floor %d want %d", f0.StandaloneReq[1], floor)
	}
	fOK, _ := ComputePackageFees([]*wire.Tx{sw, pkgChild(sw, floor)}, v, pol)
	fLow, _ := ComputePackageFees([]*wire.Tx{sw, pkgChild(sw, floor-1)}, v, pol)
	if err := CheckPSTBPairFees(fOK); err != nil {
		t.Fatal(err)
	}
	if r := PackageRejectReason(CheckPSTBPairFees(fLow)); r != "child-invalid:mempool min fee not met" {
		t.Fatalf("reason %q", r)
	}
}

func TestPackageFeeOverflow(t *testing.T) {
	pol := PackageFeePolicy{MinRelayFeePerKB: 100_000}
	v := pkgView{}
	sw := pkgSweep(t, v, "overflow", MaxMoney, 1, 1)
	if _, err := ComputePackageFees([]*wire.Tx{sw, pkgChild(sw, 0)}, v, pol); err == nil {
		t.Fatal("input sum above MAX_MONEY accepted")
	}
	v2 := pkgView{}
	sw2 := pkgSweep(t, v2, "overflow2", MaxMoney+1, 1, 1)
	if _, err := CheckedTxFee(sw2, v2); err == nil {
		t.Fatal("input above MAX_MONEY accepted")
	}
	neg := pkgSweep(t, v2, "neg", 5, 5, 20)
	if _, err := CheckedTxFee(neg, v2); err == nil {
		t.Fatal("outputs above inputs accepted")
	}
	if got := feeForSizeChecked(^uint64(0), 1000); got != MaxMoney {
		t.Fatalf("overflowing rate %d", got)
	}
	if FeeForSize(1, 999) != 1 || FeeForSize(1, 1000) != 1 || FeeForSize(1, 2000) != 2 || FeeForSize(0, 100) != 0 {
		t.Fatal("GetFee rounding")
	}
	if got := (PackageFeePolicy{MinRelayFeePerKB: 1, SoftDustLimit: MaxMoney}).DogecoinMinRelayFee(100, []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}, {Value: 1, PkScript: []byte{0x51}}}); got != MaxMoney {
		t.Fatalf("GetDogecoinMinRelayFee cap %d", got)
	}
}

func TestCheckPSTBPairShape(t *testing.T) {
	v := pkgView{}
	sw := pkgSweep(t, v, "shape", 10*KoinuPerCoin, KoinuPerCoin/100, 10*KoinuPerCoin)
	child := pkgChild(sw, 1000)
	twoIn := pkgChild(sw, 1000)
	twoIn.Vin = append(twoIn.Vin, wire.TxIn{PrevHash: pkgHash("x"), Sequence: 1})
	vout1 := pkgChild(sw, 1000)
	vout1.Vin[0].PrevIdx = 1
	unrelated := pkgChild(pkgSweep(t, v, "other", 1, 1, 1), 0)
	twoOut := pkgSweep(t, v, "twoout", 10*KoinuPerCoin, 1, 1)
	twoOut.Vout = append(twoOut.Vout, wire.TxOut{Value: 1, PkScript: p2mr.ScriptPubKey(pkgRoot)})
	notSweep := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: pkgHash("n")}}, Vout: []wire.TxOut{{Value: 1}}}
	for _, tc := range []struct {
		name          string
		parent, child *wire.Tx
		want          string
	}{
		{"ok", sw, child, ""},
		{"not_sweep", notSweep, pkgChild(notSweep, 0), PackageReasonNotPSTBPair},
		{"duplicate", sw, sw, PackageReasonDuplicate},
		{"unrelated", sw, unrelated, PackageReasonTopology},
		{"reversed", child, sw, PackageReasonNotPSTBPair},
		{"two_inputs", sw, twoIn, PackageReasonNotPSTBPair},
		{"wrong_output", sw, vout1, PackageReasonNotPSTBPair},
		{"two_outputs", twoOut, pkgChild(twoOut, 0), PackageReasonNotPSTBPair},
	} {
		err := CheckPSTBPairShape(tc.parent, tc.child)
		if got := ""; err != nil {
			got = PackageRejectReason(err)
			if got != tc.want {
				t.Fatalf("%s: %q want %q", tc.name, got, tc.want)
			}
		} else if tc.want != "" {
			t.Fatalf("%s: accepted", tc.name)
		}
	}
	dupIn := pkgSweep(t, v, "dupin", 10*KoinuPerCoin, 1, 10*KoinuPerCoin)
	dupIn.Vin = append([]wire.TxIn{dupIn.Vin[0]}, dupIn.Vin...)
	if r := PackageRejectReason(CheckPSTBPairShape(dupIn, pkgChild(dupIn, 1))); r != PackageReasonDuplicate {
		t.Fatalf("same input twice: %q", r)
	}
}

// pkgEnv is a pool and admission over a map UTXO view.
type pkgEnv struct {
	v    pkgView
	pool *mempool.Pool
	adm  MempoolAdmission
	pol  PSTBPackageOptions
}

func newPkgEnv(max int) *pkgEnv {
	e := &pkgEnv{v: pkgView{}, pool: mempool.New(max)}
	e.adm = MempoolAdmission{
		View:              MultiPrevOutView{&MempoolPrevOutView{Pool: e.pool}, e.v},
		Pool:              e.pool,
		Net:               chain.Regtest,
		AcceptNonStandard: true,
	}
	e.pol = PSTBPackageOptions{Fee: PackageFeePolicy{MinRelayFeePerKB: 100_000, SoftDustLimit: KoinuPerCoin / 100}}
	return e
}

func (e *pkgEnv) pair(t testing.TB, seed string, childFee int64) (PackageTx, PackageTx) {
	sw := pkgSweep(t, e.v, seed, 10*KoinuPerCoin, KoinuPerCoin/100, 10*KoinuPerCoin+KoinuPerCoin/100-1)
	c := pkgChild(sw, childFee)
	return PackageTx{Raw: pkgRaw(t, sw), Tx: sw}, PackageTx{Raw: pkgRaw(t, c), Tx: c}
}

func (e *pkgEnv) threshold(t testing.TB, p PackageTx) int64 {
	f, err := ComputePackageFees([]*wire.Tx{p.Tx, pkgChild(p.Tx, 1)}, e.v, e.pol.Fee)
	if err != nil {
		t.Fatal(err)
	}
	return f.RequiredFee - f.Fees[0]
}

func TestAcceptPSTBPackageCheapRejections(t *testing.T) {
	e := newPkgEnv(100)
	p, _ := e.pair(t, "cheap", 1)
	need := e.threshold(t, p)
	childAt := PackageTx{Tx: pkgChild(p.Tx, need)}
	childAt.Raw = pkgRaw(t, childAt.Tx)
	childBelow := PackageTx{Tx: pkgChild(p.Tx, need-1)}
	childBelow.Raw = pkgRaw(t, childBelow.Tx)

	// One koinu below the threshold and at the threshold: Core checks the
	// sweep without signatures (dip::Check in ParentCheapChecks) before the
	// package fee, and the fixture's sweep witness does not match its root.
	if _, err := AcceptPSTBPackage(e.pool, p, childBelow, e.adm, e.pol); PackageRejectReason(err) != PackageReasonParentInvalid+":bad-dip-spend" {
		t.Fatalf("threshold-1: %v", err)
	}
	_, err := AcceptPSTBPackage(e.pool, p, childAt, e.adm, e.pol)
	if err == nil || PackageRejectReason(err) == PackageReasonFeeTooLow || !strings.HasPrefix(PackageRejectReason(err), PackageReasonParentInvalid) {
		t.Fatalf("threshold: %v", err)
	}
	if e.pool.Count() != 0 {
		t.Fatal("rejected package left members")
	}

	// Missing inputs.
	miss := newPkgEnv(100)
	mp, mc := miss.pair(t, "missing", need)
	delete(miss.v, outpointKey(mp.Tx.Vin[0].PrevHash, 0))
	if _, err := AcceptPSTBPackage(miss.pool, mp, mc, miss.adm, miss.pol); PackageRejectReason(err) != PackageReasonMissingInputs {
		t.Fatalf("missing: %v", err)
	}

	// Conflict: a pooled tx spends a legacy input of the sweep.
	conf := newPkgEnv(100)
	cp, cc := conf.pair(t, "conflict", need)
	spender := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: cp.Tx.Vin[0].PrevHash, PrevIdx: 0, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if err := conf.pool.Add(pkgRaw(t, spender)); err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptPSTBPackage(conf.pool, cp, cc, conf.adm, conf.pol); PackageRejectReason(err) != PackageReasonConflict {
		t.Fatalf("conflict: %v", err)
	}

	// Parent of the parent in the mempool.
	top := newPkgEnv(100)
	tp, _ := top.pair(t, "topology", need)
	funding := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: pkgHash("fund"), Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 10 * KoinuPerCoin, PkScript: []byte{0x51}}}}
	if err := top.pool.Add(pkgRaw(t, funding)); err != nil {
		t.Fatal(err)
	}
	tp.Tx.Vin[0].PrevHash = funding.TxHash()
	tp.Raw = pkgRaw(t, tp.Tx)
	tc := PackageTx{Tx: pkgChild(tp.Tx, need)}
	tc.Raw = pkgRaw(t, tc.Tx)
	if _, err := AcceptPSTBPackage(top.pool, tp, tc, top.adm, top.pol); PackageRejectReason(err) != PackageReasonTopology {
		t.Fatalf("unconfirmed parent input: %v", err)
	}

	// Package fee above the absurd-fee limit.
	hi := newPkgEnv(100)
	hp, hc := hi.pair(t, "absurd", 5*KoinuPerCoin)
	hi.adm.MaxAbsurdFeeKoinu = KoinuPerCoin
	// Core: the parent checks (dip::Check) come before -maxtxfee.
	if _, err := AcceptPSTBPackage(hi.pool, hp, hc, hi.adm, hi.pol); PackageRejectReason(err) != PackageReasonParentInvalid+":bad-dip-spend" {
		t.Fatalf("absurd: %v", err)
	}
	// maxfeerate.
	mr := newPkgEnv(100)
	rp, rc := mr.pair(t, "maxrate", need*10)
	mr.pol.MaxFeeRatePerKB = 100_000
	// Core: the parent checks (dip::Check) come before maxfeerate.
	if _, err := AcceptPSTBPackage(mr.pool, rp, rc, mr.adm, mr.pol); PackageRejectReason(err) != PackageReasonParentInvalid+":bad-dip-spend" {
		t.Fatalf("maxfeerate: %v", err)
	}

	// Too large: a member above the standard weight, then the sum.
	big := newPkgEnv(100)
	bp, bc := big.pair(t, "big", need)
	bc.Tx.Vin[0].Witness = [][]byte{make([]byte, 400_001)}
	bc.Raw = pkgRaw(t, bc.Tx)
	// Core: a member above MAX_STANDARD_TX_WEIGHT is package-too-large.
	if _, err := AcceptPSTBPackage(big.pool, bp, bc, big.adm, big.pol); PackageRejectReason(err) != PackageReasonTooLarge {
		t.Fatalf("big child: %v", err)
	}
	bigParent := pkgSweep(t, big.v, "bigparent", 10*KoinuPerCoin, 1, 10*KoinuPerCoin)
	// Sum above 101,000 vB: child 99,750 vB of witness plus the sweep.
	sum := pkgChild(bigParent, 1)
	sum.Vin[0].Witness = [][]byte{make([]byte, 399_000)}
	if _, err := AcceptPSTBPackage(big.pool, PackageTx{Raw: pkgRaw(t, bigParent), Tx: bigParent}, PackageTx{Raw: pkgRaw(t, sum), Tx: sum}, big.adm, big.pol); PackageRejectReason(err) != PackageReasonTooLarge {
		t.Fatalf("sum too large: %v", err)
	}
}

// stubValidation makes every pair valid (fees computed, no scripts), so the
// commit step can be tested alone.
func stubValidation(t *testing.T, hook func()) {
	t.Helper()
	old := validatePSTBPairFn
	validatePSTBPairFn = func(pool *mempool.Pool, parent, child PackageTx, adm MempoolAdmission, _ PrevOutView, opt PSTBPackageOptions, _ *PackageResult) (PackageFees, error) {
		if hook != nil {
			hook()
		}
		return ComputePackageFees([]*wire.Tx{parent.Tx, child.Tx}, adm.View, opt.Fee)
	}
	t.Cleanup(func() { validatePSTBPairFn = old })
}

// movingTip reports a new tip on every read after `after` reads.
type movingTip struct {
	n     atomic.Int64
	after int64
}

func (m *movingTip) TipHeight() (int64, error) {
	c := m.n.Add(1)
	if c <= m.after {
		return 100, nil
	}
	return 100 + c, nil
}
func (m *movingTip) ReadHeaderAt(h int64) ([]byte, error) { return []byte(fmt.Sprint(h)), nil }
func (m *movingTip) HeightByDisplayHash(string) (int64, error) {
	return 0, errors.New("n/a")
}

func TestAcceptPSTBPackageCommit(t *testing.T) {
	stubValidation(t, nil)
	t.Run("success_notifies_after_both", func(t *testing.T) {
		e := newPkgEnv(100)
		p, c := e.pair(t, "ok", 0)
		c = PackageTx{Tx: pkgChild(p.Tx, e.threshold(t, p))}
		c.Raw = pkgRaw(t, c.Tx)
		var seen sync.Map
		var both atomic.Bool
		pid, cid := mempool.TxIDDisplayHex(p.Tx.TxHash()), mempool.TxIDDisplayHex(c.Tx.TxHash())
		done := make(chan struct{}, 2)
		e.pool.SetOnAdd(func(raw []byte) {
			seen.Store(len(raw), true)
			if e.pool.ContainsTxID(pid) && e.pool.ContainsTxID(cid) {
				both.Store(true)
			}
			done <- struct{}{}
		})
		res, err := AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol)
		if err != nil || !res.Accepted || !res.Txs[0].Added || !res.Txs[1].Added || !e.pool.IsDependentParent(pid) {
			t.Fatalf("res %+v err %v", res, err)
		}
		for i := 0; i < 2; i++ {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("missing notification")
			}
		}
		if !both.Load() {
			t.Fatal("a notification ran before the whole package was stored")
		}
		// Again: already known, no double counting.
		res, err = AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol)
		if err != nil || !res.Txs[0].AlreadyKnown || !res.Txs[1].AlreadyKnown || e.pool.Count() != 2 {
			t.Fatalf("already known: %+v %v", res, err)
		}
	})
	t.Run("mempool_full_rolls_back", func(t *testing.T) {
		e := newPkgEnv(1)
		p, _ := e.pair(t, "full", 0)
		c := PackageTx{Tx: pkgChild(p.Tx, e.threshold(t, p))}
		c.Raw = pkgRaw(t, c.Tx)
		seq := e.pool.ChangeSequence()
		if _, err := AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol); PackageRejectReason(err) != PackageReasonMempoolFull {
			t.Fatal(err)
		}
		if e.pool.Count() != 0 || e.pool.ChangeSequence() != seq {
			t.Fatal("partial insert")
		}
	})
	t.Run("eviction_during_admission", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			otherFee int64
			want     string
		}{{"cheaper_pooled_tx_evicted", 1, ""}, {"better_pooled_tx_kept", 5 * KoinuPerCoin, PackageReasonMempoolFull}} {
			e := newPkgEnv(2)
			op := pkgHash(tc.name, "other")
			e.v[outpointKey(op, 0)] = PrevOut{Value: 5*KoinuPerCoin + 1000, PkScript: []byte{0x51}}
			other := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: op, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 5*KoinuPerCoin + 1000 - tc.otherFee, PkScript: []byte{0x51}}}}
			if err := e.pool.Add(pkgRaw(t, other)); err != nil {
				t.Fatal(err)
			}
			p, _ := e.pair(t, tc.name, 0)
			c := PackageTx{Tx: pkgChild(p.Tx, e.threshold(t, p)+10_000)}
			c.Raw = pkgRaw(t, c.Tx)
			_, err := AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol)
			oid := mempool.TxIDDisplayHex(other.TxHash())
			pooled := e.pool.ContainsTxID(mempool.TxIDDisplayHex(p.Tx.TxHash())) && e.pool.ContainsTxID(mempool.TxIDDisplayHex(c.Tx.TxHash()))
			if tc.want == "" && (err != nil || !pooled || e.pool.ContainsTxID(oid)) {
				t.Fatalf("%s: err %v pooled %v", tc.name, err, pooled)
			}
			if tc.want != "" && (PackageRejectReason(err) != tc.want || e.pool.Count() != 1 || !e.pool.ContainsTxID(oid)) {
				t.Fatalf("%s: err %v count %d", tc.name, err, e.pool.Count())
			}
		}
	})
	t.Run("tip_change_during_validation", func(t *testing.T) {
		e := newPkgEnv(100)
		e.adm.Journal = &movingTip{}
		p, _ := e.pair(t, "tip", 0)
		c := PackageTx{Tx: pkgChild(p.Tx, e.threshold(t, p))}
		c.Raw = pkgRaw(t, c.Tx)
		if _, err := AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol); PackageRejectReason(err) != PackageReasonConflict || e.pool.Count() != 0 {
			t.Fatalf("moving tip: %v count %d", err, e.pool.Count())
		}
		// The tip moves once, then settles: the second attempt succeeds.
		e2 := newPkgEnv(100)
		mt := &movingTip{}
		e2.adm.Journal = mt
		p2, _ := e2.pair(t, "tip2", 0)
		c2 := PackageTx{Tx: pkgChild(p2.Tx, e2.threshold(t, p2))}
		c2.Raw = pkgRaw(t, c2.Tx)
		calls := 0
		stubValidation(t, func() {
			calls++
			if calls == 1 {
				mt.after = 1 << 40
			}
		})
		if _, err := AcceptPSTBPackage(e2.pool, p2, c2, e2.adm, e2.pol); err != nil || e2.pool.Count() != 2 || calls != 2 {
			t.Fatalf("settled tip: %v count %d calls %d", err, e2.pool.Count(), calls)
		}
		stubValidation(t, nil)
	})
	t.Run("parent_pooled_child_fails_keeps_parent", func(t *testing.T) {
		e := newPkgEnv(100)
		p, c := e.pair(t, "pooledparent", 50_000_000)
		if err := e.pool.Add(p.Raw); err != nil {
			t.Fatal(err)
		}
		res, err := AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol)
		if err == nil || !res.Standalone || !res.Txs[0].AlreadyKnown || !e.pool.ContainsTxID(mempool.TxIDDisplayHex(p.Tx.TxHash())) || e.pool.Count() != 1 {
			t.Fatalf("res %+v err %v", res, err)
		}
		if !strings.HasPrefix(PackageRejectReason(err), PackageReasonChildInvalid) && PackageRejectReason(err) != PackageReasonMissingInputs {
			t.Fatalf("reason %q", PackageRejectReason(err))
		}
	})
	t.Run("concurrent_conflicting_submissions", func(t *testing.T) {
		for round := 0; round < 20; round++ {
			e := newPkgEnv(100)
			a, _ := e.pair(t, "race", 0)
			ac := PackageTx{Tx: pkgChild(a.Tx, e.threshold(t, a))}
			ac.Raw = pkgRaw(t, ac.Tx)
			// b spends the same coins with another output value.
			bt := pkgSweep(t, e.v, "race", 10*KoinuPerCoin, KoinuPerCoin/100, 10*KoinuPerCoin+KoinuPerCoin/100-2)
			b := PackageTx{Tx: bt, Raw: pkgRaw(t, bt)}
			bc := PackageTx{Tx: pkgChild(bt, e.threshold(t, b))}
			bc.Raw = pkgRaw(t, bc.Tx)
			var wg sync.WaitGroup
			var okA, okB atomic.Int32
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					// Each submission decodes its own copy, as a peer message does.
					fresh := func(m PackageTx) PackageTx {
						tx, err := wire.DeserializeTx(m.Raw)
						if err != nil {
							panic(err)
						}
						return PackageTx{Raw: m.Raw, Tx: tx}
					}
					if i%2 == 0 {
						if _, err := AcceptPSTBPackage(e.pool, fresh(a), fresh(ac), e.adm, e.pol); err == nil {
							okA.Add(1)
						}
					} else if _, err := AcceptPSTBPackage(e.pool, fresh(b), fresh(bc), e.adm, e.pol); err == nil {
						okB.Add(1)
					}
				}(i)
			}
			wg.Wait()
			has := func(m PackageTx) bool { return e.pool.ContainsTxID(mempool.TxIDDisplayHex(m.Tx.TxHash())) }
			hasA, hasB := has(a) && has(ac), has(b) && has(bc)
			if e.pool.Count() != 2 || hasA == hasB || (hasA && okB.Load() > 0) || (hasB && okA.Load() > 0) {
				t.Fatalf("round %d: count %d A %v B %v okA %d okB %d", round, e.pool.Count(), hasA, hasB, okA.Load(), okB.Load())
			}
		}
	})
}

func TestPSTBParentFeeOnlyRejectsNonSweeps(t *testing.T) {
	e := newPkgEnv(10)
	plain := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: pkgHash("p")}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	if PSTBParentFeeOnly(plain, e.adm) {
		t.Fatal("plain tx treated as a PSTB parent")
	}
	p, _ := e.pair(t, "feeonly", 0)
	// PSTB is not active on this admission (no journal): never cached.
	if PSTBParentFeeOnly(p.Tx, e.adm) {
		t.Fatal("inactive PSTB")
	}
}
