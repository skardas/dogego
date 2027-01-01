// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// benchPair is a parent (from a fresh coin) and its child, both signed.
func (f *admissionCostFixture) benchPair(tb testing.TB, n uint32, parentFee, childFee int64) (PackageTx, PackageTx) {
	tb.Helper()
	ptx, praw := f.spend(tb, f.coin(n), 10*KoinuPerCoin-parentFee, 0xffffffff)
	ctx, craw := f.spend(tb, ptx.TxHash(), 10*KoinuPerCoin-parentFee-childFee, 0xffffffff)
	return PackageTx{Raw: praw, Tx: ptx}, PackageTx{Raw: craw, Tx: ctx}
}

var benchPkgPolicy = PackageFeePolicy{MinRelayFeePerKB: DefaultMinRelayTxFeePerKB, SoftDustLimit: KoinuPerCoin / 100}

// BenchmarkPackageAdmission compares one parent and child admitted one at a
// time with the same pair admitted as one package, on a pool of 2000 txs
// (the BenchmarkMempoolAdmission2000 setup). scriptinputs/op counts script
// (signature) verifications; every input is verified once.
func BenchmarkPackageAdmission(b *testing.B) {
	run := func(b *testing.B, parentFee int64, admit func(f *admissionCostFixture, p, c PackageTx) error) {
		f := newAdmissionCostFixture(b)
		f.fill(b, 2000)
		var checks uint64
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			p, c := f.benchPair(b, uint32(20_000+i), parentFee, KoinuPerCoin)
			before := mempoolScriptInputs.Load()
			b.StartTimer()
			if err := admit(f, p, c); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			checks += mempoolScriptInputs.Load() - before
			b.StartTimer()
		}
		b.ReportMetric(float64(checks)/float64(b.N), "scriptinputs/op")
	}
	standalone := func(f *admissionCostFixture, p, c PackageTx) error {
		if err := AcceptMempoolTxWithOrphans(p.Raw, p.Tx, f.pool, nil, f.adm, ""); err != nil {
			return err
		}
		return AcceptMempoolTxWithOrphans(c.Raw, c.Tx, f.pool, nil, f.adm, "")
	}
	pkg := func(f *admissionCostFixture, p, c PackageTx) error {
		_, err := AcceptPackageAtomic(f.pool, []PackageTx{p, c}, f.adm, GeneralPackageOptions{Fee: benchPkgPolicy})
		return err
	}
	b.Run("standalone_pair", func(b *testing.B) { run(b, KoinuPerCoin, standalone) })
	b.Run("package_pair", func(b *testing.B) { run(b, KoinuPerCoin, pkg) })
	b.Run("package_zero_fee_parent", func(b *testing.B) { run(b, 0, pkg) })
}

// BenchmarkPackageDuplicate is the cost of a package or tx that is already in
// the mempool (no script checks may run).
func BenchmarkPackageDuplicate(b *testing.B) {
	f := newAdmissionCostFixture(b)
	f.fill(b, 2000)
	p, c := f.benchPair(b, 30_000, 0, KoinuPerCoin)
	if _, err := AcceptPackageAtomic(f.pool, []PackageTx{p, c}, f.adm, GeneralPackageOptions{Fee: benchPkgPolicy}); err != nil {
		b.Fatal(err)
	}
	b.Run("package", func(b *testing.B) {
		before := mempoolScriptInputs.Load()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			res, err := AcceptPackageAtomic(f.pool, []PackageTx{p, c}, f.adm, GeneralPackageOptions{Fee: benchPkgPolicy})
			if err != nil || !res.Txs[0].AlreadyKnown || !res.Txs[1].AlreadyKnown {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(mempoolScriptInputs.Load()-before)/float64(b.N), "scriptinputs/op")
	})
	b.Run("single_tx", func(b *testing.B) {
		before := mempoolScriptInputs.Load()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := AcceptMempoolTxWithOrphans(c.Raw, c.Tx, f.pool, nil, f.adm, ""); err == nil {
				b.Fatal("duplicate accepted")
			}
		}
		b.ReportMetric(float64(mempoolScriptInputs.Load()-before)/float64(b.N), "scriptinputs/op")
	})
}

// fixedTip is a header chain whose tip never moves. Header n is 80 bytes
// with the time 1_600_000_000 + 60*n (for the median time past).
type fixedTip int64

func (h fixedTip) TipHeight() (int64, error) { return int64(h), nil }
func (h fixedTip) ReadHeaderAt(n int64) ([]byte, error) {
	if n < 0 || n > int64(h) {
		return nil, fmt.Errorf("no header at %d", n)
	}
	hdr := make([]byte, 80)
	binary.LittleEndian.PutUint32(hdr[68:72], uint32(1_600_000_000+60*n))
	return hdr, nil
}
func (h fixedTip) HeightByDisplayHash(string) (int64, error) { return 0, errors.New("n/a") }

// validSweepBench is a fully valid PSTB sweep and its signing key, built as
// TestPSTBRedTeam builds the honest sweep: P2MR at 98, PSTB commitments at
// 99, the mandatory phase at 110, three legacy coins signed with
// ALL|ANYONECANPAY, a commitment mined at 111 with delay 10, and a SHRINCS
// release signature. The next block is 130, so the sweep is mature.
type validSweepBench struct {
	env    *pkgEnv
	parent PackageTx
	signer *p2mr.SHRINCSSigner
}

const benchSweepTip = 129

func newValidSweepBench(tb testing.TB) *validSweepBench {
	tb.Helper()
	oldP2MR, oldPSTB := regtestP2MRHeight.Load(), regtestPSTB.Load()
	tb.Cleanup(func() { regtestP2MRHeight.Store(oldP2MR); regtestPSTB.Store(oldPSTB) })
	regtestP2MRHeight.Store(98)
	if err := SetRegtestPSTBHeights(99, 110); err != nil {
		tb.Fatal(err)
	}
	net := witnessTestNet
	e := newPkgEnv(0)
	e.adm.Net = net
	e.adm.Journal = fixedTip(benchSweepTip)
	e.adm.AcceptNonStandard = false
	e.pol.RequirePSTBPhase = true

	_, sk, err := shrincs.GenerateKey(bytes.Repeat([]byte{7}, 48))
	if err != nil {
		tb.Fatal(err)
	}
	signer := &p2mr.SHRINCSSigner{Key: sk}
	pq := [pstb.PQKeySize]byte(signer.PublicKey())
	root, err := pstb.MigrationRoot(pq)
	if err != nil {
		tb.Fatal(err)
	}
	// T0: three legacy coins, one output to the migration root.
	var coins []rtCoin
	t0 := &wire.Tx{Version: 2, LockTime: rtLock}
	for i := byte(1); i <= 3; i++ {
		c := rtCoin{prev: [32]byte{0xb0, i}, vout: uint32(i), height: int64(i), value: 50 * rtFunding, key: dsecp.PrivKeyFromBytes([]byte{i})}
		coins = append(coins, c)
		e.v[outpointKey(c.prev, c.vout)] = PrevOut{Height: c.height, Value: c.value, PkScript: c.script()}
		t0.Vin = append(t0.Vin, wire.TxIn{PrevHash: c.prev, PrevIdx: c.vout, Sequence: pstb.LegacySequence})
	}
	// The sweep pays the legacy value and the commitment (0.01 DOGE) less
	// one koinu: the parent fee is 1 koinu, below its own floor, as in
	// pkgEnv.pair.
	const commitValue = KoinuPerCoin / 100
	t0.Vout = []wire.TxOut{{Value: 150*rtFunding + commitValue - 1, PkScript: p2mr.ScriptPubKey(root)}}
	for i, c := range coins {
		h, err := wire.CalcSignatureHashLegacy(c.script(), pstb.LegacyHash, t0, i)
		if err != nil {
			tb.Fatal(err)
		}
		sig := append(decdsa.Sign(c.key, h[:]).Serialize(), pstb.LegacyHash)
		t0.Vin[i].Script = append(append(append([]byte{byte(len(sig))}, sig...), byte(len(c.pub()))), c.pub()...)
	}
	body := pstb.FundingBody(pstb.Record(GenesisWire(net), pstb.SignedID(t0)), pq)
	at := [32]byte{0xb1}
	commitment := PrevOut{Height: 111, Value: commitValue, PkScript: p2mr.ScriptPubKey(p2mr.LeafHash(pstb.LeafVersion, body))}
	e.v[outpointKey(at, 0)] = commitment
	sw := *t0
	sw.Vin = append(append([]wire.TxIn(nil), t0.Vin...), wire.TxIn{PrevHash: at, PrevIdx: 0, Sequence: rtDelay, Witness: [][]byte{nil, body, {pstb.Control}}})
	spent := make([]pstb.SpentOutput, len(sw.Vin))
	for i, in := range sw.Vin {
		o := e.v[outpointKey(in.PrevHash, in.PrevIdx)]
		spent[i] = pstb.SpentOutput{Height: o.Height, Value: o.Value, PkScript: o.PkScript}
	}
	if sw.Vin[3].Witness[0], err = signer.Sign(pstb.PaymentDigest(GenesisWire(net), &sw, spent)); err != nil {
		tb.Fatal(err)
	}
	return &validSweepBench{env: e, parent: PackageTx{Raw: pkgRaw(tb, &sw), Tx: &sw}, signer: signer}
}

// child is the signed P2MR spend of the sweep output that pays fee.
func (s *validSweepBench) child(tb testing.TB, fee int64) PackageTx {
	tb.Helper()
	out := s.parent.Tx.Vout[0]
	c := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: s.parent.Tx.TxHash(), Sequence: 0xfffffffd}},
		Vout: []wire.TxOut{{Value: out.Value - fee, PkScript: out.PkScript}}}
	cache, err := p2mr.NewSigHashCache(c, []p2mr.SpentOutput{{Value: out.Value, PkScript: out.PkScript}})
	if err != nil {
		tb.Fatal(err)
	}
	if c.Vin[0].Witness, err = p2mr.SignInput(c, 0, cache, GenesisWire(s.env.adm.Net), []p2mr.KeySigner{s.signer}); err != nil {
		tb.Fatal(err)
	}
	return PackageTx{Raw: pkgRaw(tb, c), Tx: c}
}

// BenchmarkPSTBPackageRejection is the cost of restricted pair rejections
// that happen before any signature check.
//
// fee_rule_threshold_minus_1: a fully valid sweep (the same pair one koinu
// higher passes every check, signatures included) whose package pays one
// koinu below the fee rule. Core's order runs the parent and child checks
// without signatures first (dip::Check included), then the fee rule.
//
// member_policy_before_signatures: a sweep frame whose witness does not match
// its commitment, so the parent's dip::Check fails before the fee rule.
//
// A real sweep that passes adds its signature checks: one SHRINCS
// verification (BenchmarkVerifyStateless in pqcrypto/shrincs) plus the
// legacy ECDSA inputs, and the child's signature.
func BenchmarkPSTBPackageRejection(b *testing.B) {
	fill := func(pool *mempool.Pool) {
		for i := 0; i < 2000; i++ {
			tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: pkgHash("fill", i), Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
			raw, _ := tx.Serialize()
			_ = pool.Add(raw)
		}
	}
	run := func(b *testing.B, e *pkgEnv, p, c PackageTx, want string) {
		fill(e.pool)
		before := mempoolScriptInputs.Load()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := AcceptPSTBPackage(e.pool, p, c, e.adm, e.pol)
			if r := PackageRejectReason(err); !strings.HasPrefix(r, want) {
				b.Fatalf("reason %q", r)
			}
		}
		b.ReportMetric(float64(mempoolScriptInputs.Load()-before)/float64(b.N), "scriptinputs/op")
	}

	sweep := newValidSweepBench(b)
	probe := sweep.child(b, 1)
	f, err := ComputePackageFees([]*wire.Tx{sweep.parent.Tx, probe.Tx}, sweep.env.v, sweep.env.pol.Fee)
	if err != nil {
		b.Fatal(err)
	}
	need := f.RequiredFee - f.Fees[0]
	at, below := sweep.child(b, need), sweep.child(b, need-1)
	// The fixture is valid: at the threshold the pair passes every check,
	// signatures included.
	if _, err := DryRunPSTBPackage(sweep.env.pool, sweep.parent, at, sweep.env.adm, sweep.env.pol); err != nil {
		b.Fatalf("valid sweep at the threshold: %v", err)
	}
	if _, err := AcceptPSTBPackage(sweep.env.pool, sweep.parent, below, sweep.env.adm, sweep.env.pol); PackageRejectReason(err) != PackageReasonFeeTooLow {
		b.Fatalf("threshold-1: %v", err)
	}
	b.Run("fee_rule_threshold_minus_1", func(b *testing.B) {
		run(b, sweep.env, sweep.parent, below, PackageReasonFeeTooLow)
	})
	b.Run("member_policy_before_signatures", func(b *testing.B) {
		e := newPkgEnv(0)
		p, _ := e.pair(b, "bench", 0)
		c := PackageTx{Tx: pkgChild(p.Tx, e.threshold(b, p))}
		c.Raw = pkgRaw(b, c.Tx)
		run(b, e, p, c, PackageReasonParentInvalid+":bad-dip-spend")
	})
}
