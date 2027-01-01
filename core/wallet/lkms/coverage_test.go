// SPDX-License-Identifier: MIT

package lkms

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// testKey is a key from a fixed test seed. No real user keys.
func testKey(t testing.TB, n int) Key {
	t.Helper()
	seed := sha256.Sum256([]byte(fmt.Sprintf("lkms-test-key-%d", n)))
	k, err := KeyFromPubKey(secp256k1.PrivKeyFromBytes(seed[:]).PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func op(n int, vout uint32) Outpoint {
	return Outpoint{Txid: fmt.Sprintf("%064x", n), Vout: vout}
}

func baseFacts() Facts {
	return Facts{Tip: 200, Synced: true, ScanComplete: true, CoinbaseMaturity: 30}
}

func TestKeyBothForms(t *testing.T) {
	k := testKey(t, 1)
	seed := sha256.Sum256([]byte("lkms-test-key-1"))
	unc := secp256k1.PrivKeyFromBytes(seed[:]).PubKey().SerializeUncompressed()
	k2, err := KeyFromPubKey(unc)
	if err != nil || !reflect.DeepEqual(k, k2) {
		t.Fatal("the 65-byte form must give the same key", err)
	}
	if len(k.Hashes) != 2 || k.Hashes[0] == k.Hashes[1] || len(k.Addresses(0x1e)) != 2 {
		t.Fatal("a key covers two addresses")
	}
	if _, err := KeyFromPubKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("bad key accepted")
	}
	a := KeyFromAddress("addrX", k.Hashes[0])
	if !a.Unknown() || a.ID != "addr:addrX" || len(a.Addresses(0x1e)) != 1 {
		t.Fatal(a)
	}
	if got := DedupKeys([]Key{a, k, k}); len(got) != 1 || got[0].ID != k.ID {
		t.Fatal("address-only key of a known key must be dropped", got)
	}
}

func TestParseOutpoint(t *testing.T) {
	o := op(7, 3)
	p, ok := ParseOutpoint(o.String())
	if !ok || p != o {
		t.Fatal(p, ok)
	}
	for _, bad := range []string{"", "x:1", o.Txid + ":", o.Txid + ":-1", o.Txid + ":4294967296", o.Txid[:10] + ":1"} {
		if _, ok := ParseOutpoint(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
}

// Compressed and uncompressed coins of one key, one plan covers both.
func TestCoverageCompleteBothForms(t *testing.T) {
	k := testKey(t, 1)
	f := baseFacts()
	f.Keys = []Key{k}
	f.Coins = []Coin{{Outpoint: op(1, 0), Value: 10, Height: 5, Hash: k.Hashes[0]}, {Outpoint: op(2, 1), Value: 20, Height: 6, Hash: k.Hashes[1]}}
	f.Plans = []Plan{{ID: "p1", Outpoints: []Outpoint{op(1, 0), op(2, 1)}, Active: true}}
	r := Coverage(f, Scope{})
	if r.CoverageStatus != CoverageComplete || r.TotalUTXOs != 2 || r.CoveredUTXOs != 2 || r.CoveredAmount != 30 || r.CoveragePercent() != 100 {
		t.Fatalf("%+v", r)
	}
	// Without the uncompressed coin in the plan: incomplete, exact list.
	f.Plans[0].Outpoints = f.Plans[0].Outpoints[:1]
	r = Coverage(f, Scope{})
	if r.CoverageStatus != CoverageIncomplete || len(r.Keys[0].Uncovered) != 1 || r.Keys[0].Uncovered[0].Outpoint != op(2, 1).String() || r.Keys[0].Uncovered[0].Reason != ReasonNotInPlan {
		t.Fatalf("%+v", r.Keys[0])
	}
	// Amount based, rounded down: 10 of 30.
	if r.CoveragePercent() != 33 {
		t.Fatal(r.CoveragePercent())
	}
}

// Overlapping plans and alternative commitments count each coin once.
func TestCoverageCountsOutpointsOnce(t *testing.T) {
	k := testKey(t, 2)
	f := baseFacts()
	f.Keys = []Key{k}
	f.Coins = []Coin{{Outpoint: op(1, 0), Value: 7, Height: 5, Hash: k.Hashes[0]}, {Outpoint: op(1, 0), Value: 7, Height: 5, Hash: k.Hashes[0]}}
	f.Plans = []Plan{{ID: "a", Outpoints: []Outpoint{op(1, 0)}, Active: true}, {ID: "b", Outpoints: []Outpoint{op(1, 0)}, Active: true}}
	r := Coverage(f, Scope{})
	if r.TotalUTXOs != 1 || r.CoveredUTXOs != 1 || r.CoveredAmount != 7 {
		t.Fatalf("%+v", r)
	}
	// A target scope that holds plan a: covered, not by another plan.
	r = Coverage(f, Scope{Plans: map[string]bool{"a": true}})
	if r.CoverageStatus != CoverageComplete || r.Keys[0].CoveredByOtherPlans != 0 {
		t.Fatalf("%+v", r.Keys[0])
	}
	// Target with neither plan: still covered (any active plan covers),
	// counted in covered_by_other_plans.
	r = Coverage(f, Scope{Plans: map[string]bool{"c": true}})
	if r.CoverageStatus != CoverageComplete || r.Keys[0].CoveredByOtherPlans != 1 {
		t.Fatalf("%+v", r.Keys[0])
	}
	// An inactive plan (cancelled or partly spent) covers nothing.
	f.Plans = []Plan{{ID: "a", Outpoints: []Outpoint{op(1, 0)}, Active: false}}
	if Coverage(f, Scope{}).CoverageStatus != CoverageIncomplete {
		t.Fatal("inactive plan counted")
	}
}

func TestCoverageUnknownNeverComplete(t *testing.T) {
	k := testKey(t, 3)
	for name, mod := range map[string]func(*Facts){
		"not synced":  func(f *Facts) { f.Synced = false },
		"scanning":    func(f *Facts) { f.ScanComplete = false },
		"pruned":      func(f *Facts) { f.Pruned = true },
		"not wallet":  func(f *Facts) { f.KeyUnknown = map[string][]string{k.ID: {UnknownScanIncomplete}} },
		"global note": func(f *Facts) { f.UnknownReasons = []string{"imported without rescan"} },
	} {
		f := baseFacts()
		f.Keys = []Key{k}
		f.Coins = []Coin{{Outpoint: op(1, 0), Value: 1, Height: 5, Hash: k.Hashes[0]}}
		f.Plans = []Plan{{ID: "a", Outpoints: []Outpoint{op(1, 0)}, Active: true}}
		mod(&f)
		r := Coverage(f, Scope{})
		if r.CoverageStatus != CoverageUnknown || len(r.Keys[0].UnknownReasons) == 0 {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// Watch-only address without a public key.
	f := baseFacts()
	a := KeyFromAddress("addr", k.Hashes[0])
	f.Keys = []Key{a}
	r := Coverage(f, Scope{})
	if r.CoverageStatus != CoverageUnknown || r.Keys[0].UnknownReasons[0] != UnknownNoPubKey {
		t.Fatalf("%+v", r)
	}
	if r := Coverage(baseFacts(), Scope{}); r.CoverageStatus != CoverageComplete || r.TotalUTXOs != 0 || r.CoveragePercent() != 100 {
		t.Fatal("no keys: nothing to cover")
	}
}

// Multi-key, watch-only, external signer, immature coinbase, user locks,
// pending receive and spend, explicit exclusion.
func TestCoverageCoinStates(t *testing.T) {
	k1, k2 := testKey(t, 4), testKey(t, 5)
	f := baseFacts()
	f.Keys = []Key{k1, k2}
	f.Coins = []Coin{
		{Outpoint: op(1, 0), Value: 1, Height: 5, Hash: k1.Hashes[0]},
		{Outpoint: op(2, 0), Value: 2, Height: 190, Coinbase: true, Hash: k1.Hashes[0]},
		{Outpoint: op(3, 0), Value: 3, Height: 5, Hash: k1.Hashes[1], UserLocked: true},
		{Outpoint: op(4, 0), Value: 4, Height: 5, Hash: k2.Hashes[0], WatchOnly: true},
		{Outpoint: op(5, 0), Value: 5, Height: 5, Hash: k2.Hashes[0], WatchOnly: true, ExternalSigner: true},
		{Outpoint: op(6, 0), Value: 6, Hash: k2.Hashes[0], PendingReceive: true},
		{Outpoint: op(7, 0), Value: 7, Height: 5, Hash: k2.Hashes[1], PendingSpend: fmt.Sprintf("%064x", 99)},
		{Outpoint: op(8, 0), Value: 8, Height: 5, Hash: k2.Hashes[1]},
	}
	f.Excluded = map[Outpoint]string{op(8, 0): "dust"}
	f.Plans = []Plan{{ID: "p", Outpoints: []Outpoint{op(1, 0), op(7, 0)}, Active: true}}
	r := Coverage(f, Scope{})
	if r.CoverageStatus != CoverageIncomplete || r.TotalUTXOs != 8 || r.CoveredUTXOs != 2 || r.UncoveredUTXOs != 6 {
		t.Fatalf("%+v", r)
	}
	reasons := map[string]string{}
	for _, kc := range r.Keys {
		for _, u := range kc.Uncovered {
			reasons[u.Outpoint[60:64]] = u.Reason + u.Note
		}
	}
	want := map[string]string{"0002": ReasonNotInPlan, "0003": ReasonUserLocked, "0004": ReasonWatchOnly, "0005": ReasonNotInPlan, "0006": ReasonUnconfirmed, "0008": ReasonExcluded + "dust"}
	if !reflect.DeepEqual(reasons, want) {
		t.Fatalf("reasons %v", reasons)
	}
	k1c, k2c := r.Keys[0], r.Keys[1]
	if len(k1c.ImmatureCoinbase) != 1 || len(k1c.LockedByUser) != 1 || len(k2c.WatchOnly) != 1 || len(k2c.Pending) != 2 || len(k2c.Conflicted) != 0 {
		t.Fatalf("%+v %+v", k1c, k2c)
	}
	// A pending spend by a transaction that is no plan leaves the count;
	// a conflicted coin too.
	f.Plans[0].Outpoints = f.Plans[0].Outpoints[:1]
	f.Coins[7].Conflicted = true
	r = Coverage(f, Scope{})
	if r.TotalUTXOs != 6 || len(r.Keys[1].Conflicted) != 1 || len(r.Keys[1].Pending) != 2 {
		t.Fatalf("%+v", r.Keys[1])
	}
	// The coinbase coin matures at height 220 (tip+1-190 >= 30).
	f.Tip = 218
	if len(Coverage(f, Scope{}).Keys[0].ImmatureCoinbase) != 1 {
		t.Fatal("immature at 218")
	}
	f.Tip = 219
	if len(Coverage(f, Scope{}).Keys[0].ImmatureCoinbase) != 0 {
		t.Fatal("mature for block 220")
	}
	if c := (Coin{Coinbase: true, Height: 190}); !c.Mature(219, 30) || c.Mature(218, 30) {
		t.Fatal("coinbase maturity boundary")
	}
}

func TestSelectInputs(t *testing.T) {
	k := testKey(t, 6)
	other := testKey(t, 7)
	f := baseFacts()
	f.Keys = []Key{k, other}
	f.Coins = []Coin{
		{Outpoint: op(1, 0), Value: 1, Height: 5, Hash: k.Hashes[0]},
		{Outpoint: op(2, 0), Value: 2, Height: 6, Hash: k.Hashes[1]},
		{Outpoint: op(3, 0), Value: 3, Height: 7, Hash: k.Hashes[0], UserLocked: true},
		{Outpoint: op(4, 0), Value: 4, Height: 8, Hash: k.Hashes[0], WatchOnly: true},
		{Outpoint: op(5, 0), Value: 5, Height: 9, Hash: k.Hashes[0], WatchOnly: true, ExternalSigner: true},
		{Outpoint: op(6, 0), Value: 6, Height: 190, Coinbase: true, Hash: k.Hashes[0]},
		{Outpoint: op(7, 0), Value: 7, Hash: k.Hashes[0], PendingReceive: true},
		{Outpoint: op(8, 0), Value: 8, Height: 5, Hash: k.Hashes[0]},
		{Outpoint: op(9, 0), Value: 9, Height: 5, Hash: other.Hashes[0]},
	}
	f.Plans = []Plan{{ID: "p", Outpoints: []Outpoint{op(8, 0)}, Active: true}}
	// The user picked one coin: the wallet offers all coins of that key.
	keys := KeysOfCoins(f, []Outpoint{op(2, 0)})
	if len(keys) != 1 || keys[0].ID != k.ID {
		t.Fatal(keys)
	}
	sel := SelectInputs(f, keys)
	var got []string
	for _, c := range sel.Eligible {
		got = append(got, c.Txid[63:])
	}
	// Batch order: (height, txid, vout).
	if !reflect.DeepEqual(got, []string{"1", "2", "5", "6"}) {
		t.Fatal("eligible", got)
	}
	if len(sel.Skipped) != 3 || len(sel.AlreadyCovered) != 1 || sel.Skipped[0].Reason != ReasonUnconfirmed {
		t.Fatalf("%+v", sel)
	}
	cands := Candidates(sel.Eligible, keys)
	if cands[1].Uncompressed != true || cands[0].Uncompressed {
		t.Fatal("pubkey form of candidates")
	}
}

func TestExposureStatus(t *testing.T) {
	if ExposureStatus(ExposureFacts{Exposed: true, HistoryIncomplete: true}) != ExposureKnown {
		t.Fatal("known evidence wins")
	}
	if ExposureStatus(ExposureFacts{HistoryIncomplete: true}) != ExposureUnknown || ExposureStatus(ExposureFacts{}) != ExposureNone {
		t.Fatal()
	}
	if GroupExposure(nil) != ExposureNone || GroupExposure([]string{ExposureNone, ExposureUnknown}) != ExposureUnknown ||
		GroupExposure([]string{ExposureUnknown, ExposureKnown}) != ExposureKnown || GroupExposure([]string{ExposureNone}) != ExposureNone {
		t.Fatal()
	}
}
