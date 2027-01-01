// SPDX-License-Identifier: MIT

package lkms

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// The shared fixture from Core (wallet-vectors/coverage/pstb-coverage.json). The
// Go code must give every expected value exactly.
const fixturePath = "../../../wallet-vectors/coverage/pstb-coverage.json"

type fxFile struct {
	Network struct {
		P2PKHVersion byte `json:"p2pkh_version"`
	} `json:"network"`
	Keys map[string]struct {
		Seed      string   `json:"seed"`
		KeyID     string   `json:"key_id"`
		PubUnc    string   `json:"pubkey_uncompressed"`
		Addresses []string `json:"addresses"`
	} `json:"keys"`
	BatchParams map[string]fxParams `json:"batch_params"`
	Cases       []fxCase            `json:"cases"`
	Synthetic   []struct {
		Count       int             `json:"count"`
		BatchParams string          `json:"batch_params"`
		Expected    json.RawMessage `json:"expected"`
	} `json:"synthetic_partitions"`
}

type fxParams struct {
	MaxWeight     int   `json:"max_weight"`
	MaxCost       int64 `json:"max_cost"`
	ReleaseCost   int64 `json:"release_cost"`
	ReleaseWit    int   `json:"release_witness_bytes"`
	MaxSigops     int64 `json:"max_sigops_cost"`
	InputSigops   int64 `json:"input_sigops_cost"`
	InputComp     int   `json:"input_bytes_compressed"`
	InputUnc      int   `json:"input_bytes_uncompressed"`
	FeeRate       int64 `json:"fee_rate"`
	MinCommitment int64 `json:"min_commitment"`
	Dust          int64 `json:"dust"`
}

type fxCase struct {
	Name             string `json:"name"`
	Tip              int64  `json:"tip"`
	ActivationHeight int64  `json:"activation_height"`
	CommitHeight     int64  `json:"commit_height"`
	Delay            int64  `json:"delay"`
	CoinbaseMaturity int64  `json:"coinbase_maturity"`
	Facts            struct {
		Synced       bool `json:"synced"`
		ScanComplete bool `json:"scan_complete"`
		Pruned       bool `json:"pruned_history"`
	} `json:"facts"`
	Keys []struct {
		Ref             string `json:"ref"`
		PubKeyKnown     *bool  `json:"pubkey_known"`
		HistoryComplete *bool  `json:"history_complete"`
		Evidence        []struct {
			Txid string `json:"txid"`
		} `json:"exposure_evidence"`
	} `json:"keys"`
	UTXOs []struct {
		Outpoint   string  `json:"outpoint"`
		Key        string  `json:"key"`
		Form       string  `json:"form"`
		Value      int64   `json:"value"`
		Height     int64   `json:"height"`
		Coinbase   bool    `json:"coinbase"`
		UserLocked bool    `json:"user_locked"`
		WatchOnly  bool    `json:"watch_only"`
		Signer     string  `json:"signer"`
		Pending    *string `json:"pending"`
		Conflicted bool    `json:"conflicted"`
	} `json:"utxos"`
	Plans []struct {
		ID     string   `json:"id"`
		Inputs []string `json:"inputs"`
		Active bool     `json:"active"`
	} `json:"plans"`
	TargetPlans *[]string `json:"target_plans"`
	Exclusions  []struct {
		Outpoint string `json:"outpoint"`
		Reason   string `json:"reason"`
	} `json:"exclusions"`
	Group *struct {
		Cancelled         bool  `json:"cancelled"`
		ReorgPending      bool  `json:"reorg_pending"`
		MaxFee            int64 `json:"max_fee"`
		Stateful          bool  `json:"stateful"`
		SizedForStateful  bool  `json:"sized_for_stateful"`
		StatefulRemaining int64 `json:"stateful_remaining"`
		Batches           []struct {
			PlanID   string `json:"plan_id"`
			Fundings []struct {
				Outpoint string `json:"outpoint"`
				Amount   int64  `json:"amount"`
				Height   int64  `json:"height"`
				State    string `json:"state"`
				Chosen   bool   `json:"chosen"`
			} `json:"fundings"`
			OutputValue          int64   `json:"output_value"`
			Sweep                *string `json:"sweep"`
			TemplateValid        *bool   `json:"template_valid"`
			LegacySpentElsewhere bool    `json:"legacy_spent_elsewhere"`
		} `json:"batches"`
	} `json:"group"`
	BatchParams string          `json:"batch_params"`
	Expected    json.RawMessage `json:"expected"`
}

func loadFixture(t testing.TB) fxFile {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(fixturePath))
	if os.IsNotExist(err) {
		t.Skip("wallet-vectors/coverage/pstb-coverage.json not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	var f fxFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// seedKey is the fixture's key rule: secret = SHA256("lkms-fixture/" ||
// seed) mod n.
func seedKey(seed string) Key {
	h := sha256.Sum256([]byte("lkms-fixture/" + seed))
	var s secp256k1.ModNScalar
	s.SetByteSlice(h[:])
	k, err := KeyFromPubKey(secp256k1.NewPrivateKey(&s).PubKey().SerializeCompressed())
	if err != nil {
		panic(err)
	}
	return k
}

// planParams maps the fixture's batch parameters onto the planner. The
// release signature size is the one whose witness has the given size.
func planParams(t testing.TB, fp fxParams) PlanParams {
	t.Helper()
	sig := -1
	for s := 1; s < 10000; s++ {
		if ReleaseWitnessBytes(s) == fp.ReleaseWit {
			sig = s
			break
		}
	}
	if sig < 0 {
		t.Fatalf("no signature size for witness %d", fp.ReleaseWit)
	}
	return PlanParams{SigSize: sig, Q: fp.ReleaseCost, MaxWeight: fp.MaxWeight + 1, MaxTxCost: fp.MaxCost, MaxInputCost: p2mr.MaxInputCost,
		MaxSigOpsCost: fp.MaxSigops, FeeRatePerKB: uint64(fp.FeeRate), MinCommitment: fp.MinCommitment, Dust: fp.Dust}
}

// The fixture's sizes agree with the real Go transaction weight and the
// real release signature sizes.
func TestFixtureParamsMatchGo(t *testing.T) {
	fx := loadFixture(t)
	for name, fp := range fx.BatchParams {
		p := planParams(t, fp)
		w1, _ := consensus.TransactionWeight(SyntheticSweep([]bool{false}, p.SigSize))
		w2, _ := consensus.TransactionWeight(SyntheticSweep([]bool{false, false}, p.SigSize))
		w3, _ := consensus.TransactionWeight(SyntheticSweep([]bool{false, true}, p.SigSize))
		// Each legacy input adds its bytes (x4) and one empty witness byte.
		if w2-w1 != 4*fp.InputComp+1 || w3-w1 != 4*fp.InputUnc+1 {
			t.Fatalf("%s: input bytes %d/%d, Go %d/%d", name, fp.InputComp, fp.InputUnc, (w2-w1)/4, (w3-w1)/4)
		}
		if int64(consensus.GetLegacySigOpCount(SyntheticSweep([]bool{true}, p.SigSize)))*consensus.WitnessScaleFactor != fp.InputSigops {
			t.Fatalf("%s: input sigops", name)
		}
		if fp.ReleaseCost != p2mr.CostSHRINCSStateless && fp.ReleaseCost != p2mr.CostSHRINCSStateful {
			t.Fatalf("%s: release cost %d", name, fp.ReleaseCost)
		}
		switch fp.ReleaseCost {
		case p2mr.CostSHRINCSStateless:
			if p.SigSize != shrincs.StatelessSignatureSize {
				t.Fatalf("%s: stateless signature %d, Go %d", name, p.SigSize, shrincs.StatelessSignatureSize)
			}
		case p2mr.CostSHRINCSStateful:
			// A stateful signature's size depends on its tree depth: the
			// fixture's size must be one of the real sizes.
			ok := false
			for b := 0; b < 255; b++ {
				ok = ok || shrincs.SignatureSize(byte(b)) == p.SigSize
			}
			if !ok {
				t.Fatalf("%s: %d is not a stateful signature size", name, p.SigSize)
			}
		}
	}
}

func TestFixtureKeys(t *testing.T) {
	fx := loadFixture(t)
	for name, k := range fx.Keys {
		got := seedKey(k.Seed)
		pub, _ := secp256k1.ParsePubKey(got.Pub)
		if got.ID != k.KeyID || hex.EncodeToString(pub.SerializeUncompressed()) != k.PubUnc ||
			!reflect.DeepEqual(got.Addresses(fx.Network.P2PKHVersion), k.Addresses) {
			t.Fatalf("key %s", name)
		}
	}
}

// normalize turns any value into plain JSON values for comparison.
func normalize(t testing.TB, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFixtureCases(t *testing.T) {
	fx := loadFixture(t)
	ver := fx.Network.P2PKHVersion
	if len(fx.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range fx.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var exp map[string]json.RawMessage
			if err := json.Unmarshal(c.Expected, &exp); err != nil {
				t.Fatal(err)
			}
			got := runCase(t, fx, c, ver)
			for field, want := range exp {
				var w any
				_ = json.Unmarshal(want, &w)
				g, ok := got[field]
				if !ok {
					t.Errorf("%s: no value", field)
					continue
				}
				if gn := normalize(t, g); !reflect.DeepEqual(gn, w) {
					gb, _ := json.MarshalIndent(gn, "", " ")
					t.Errorf("%s:\n got %s\nwant %s", field, gb, want)
				}
			}
			for field := range got {
				if _, ok := exp[field]; !ok && field != "partition" {
					t.Errorf("%s: not expected by the fixture", field)
				}
			}
		})
	}
}

func runCase(t *testing.T, fx fxFile, c fxCase, ver byte) map[string]any {
	keyByRef := map[string]Key{}
	f := Facts{Tip: c.Tip, Synced: c.Facts.Synced, ScanComplete: c.Facts.ScanComplete, Pruned: c.Facts.Pruned, CoinbaseMaturity: c.CoinbaseMaturity,
		PKHVersion: ver, Excluded: map[Outpoint]string{}, Exposure: map[string]ExposureFacts{}}
	for _, k := range c.Keys {
		var key Key
		if len(k.Ref) > 5 && k.Ref[:5] == "addr:" {
			_, h, err := chain.Base58CheckDecode(k.Ref[5:])
			if err != nil {
				t.Fatal(err)
			}
			key = KeyFromAddress(k.Ref[5:], h)
		} else {
			if k.PubKeyKnown != nil && !*k.PubKeyKnown {
				t.Fatal("a key with a seed and an unknown public key is not modelled")
			}
			key = seedKey(fx.Keys[k.Ref].Seed)
		}
		keyByRef[k.Ref] = key
		f.Keys = append(f.Keys, key)
		ef := ExposureFacts{HistoryIncomplete: k.HistoryComplete != nil && !*k.HistoryComplete}
		if len(k.Evidence) > 0 {
			ef.Exposed, ef.FirstTxid = true, k.Evidence[0].Txid
		}
		f.Exposure[key.ID] = ef
	}
	coins := map[string]Coin{}
	for _, u := range c.UTXOs {
		op, ok := ParseOutpoint(u.Outpoint)
		if !ok {
			t.Fatal("bad outpoint", u.Outpoint)
		}
		key, ok := keyByRef[u.Key]
		if !ok {
			t.Fatalf("coin %s of an unlisted key", u.Outpoint)
		}
		h := key.Hashes[0]
		if u.Form == "uncompressed" {
			h = key.Hashes[1]
		}
		coin := Coin{Outpoint: op, Value: u.Value, Height: u.Height, Coinbase: u.Coinbase, Hash: h, UserLocked: u.UserLocked,
			WatchOnly: u.WatchOnly, ExternalSigner: u.Signer != "none", Conflicted: u.Conflicted}
		if u.Pending != nil {
			switch *u.Pending {
			case "receive":
				coin.PendingReceive = true
			case "spend":
				coin.PendingSpend = "pending-spend"
			}
		}
		f.Coins = append(f.Coins, coin)
		coins[u.Outpoint] = coin
	}
	planInputs := map[string][]string{}
	for _, p := range c.Plans {
		pl := Plan{ID: p.ID, Active: p.Active}
		for _, s := range p.Inputs {
			o, _ := ParseOutpoint(s)
			pl.Outpoints = append(pl.Outpoints, o)
		}
		planInputs[p.ID] = p.Inputs
		f.Plans = append(f.Plans, pl)
	}
	for _, x := range c.Exclusions {
		o, _ := ParseOutpoint(x.Outpoint)
		f.Excluded[o] = x.Reason
	}
	scope := Scope{}
	switch {
	case c.Group != nil:
		scope.Plans = map[string]bool{}
		for _, b := range c.Group.Batches {
			scope.Plans[b.PlanID] = true
		}
	case c.TargetPlans != nil:
		scope.Plans = map[string]bool{}
		for _, id := range *c.TargetPlans {
			scope.Plans[id] = true
		}
	}
	rep := Coverage(f, scope)
	out := map[string]any{"keys": rep.Keys, "coverage_status": rep.CoverageStatus, "exposure_status": rep.ExposureStatus}
	var ready *Readiness
	if g := c.Group; g != nil {
		in := ReadinessInput{Tip: c.Tip, Synced: f.Synced, ScanComplete: f.ScanComplete, Pruned: f.Pruned, PubKeyUnknown: rep.HasUnknownPubKey(),
			Coverage: rep.CoverageStatus, ActivationHeight: c.ActivationHeight, CommitHeight: c.CommitHeight, Cancelled: g.Cancelled,
			ReorgPending: g.ReorgPending, MaxFee: g.MaxFee, Stateful: g.Stateful, SizedForStateful: g.SizedForStateful, StatefulRemaining: g.StatefulRemaining}
		for _, b := range g.Batches {
			bs := BatchState{PlanID: b.PlanID, OutputValue: b.OutputValue, TemplateValid: b.TemplateValid == nil || *b.TemplateValid,
				LegacyConflicted: b.LegacySpentElsewhere}
			for _, s := range planInputs[b.PlanID] {
				coin, ok := coins[s]
				if !ok {
					continue // spent: not a known coin any more
				}
				bs.Outpoints = append(bs.Outpoints, coin.Outpoint)
				bs.LegacyTotal += coin.Value
				if bs.LegacyMinBirth == 0 || coin.Height < bs.LegacyMinBirth {
					bs.LegacyMinBirth = coin.Height
				}
				bs.LegacyMaxBirth = max(bs.LegacyMaxBirth, coin.Height)
				if coin.Coinbase && coin.Height > 0 && !coin.Mature(c.Tip, c.CoinbaseMaturity) {
					bs.ImmatureCoinbase = true
				}
			}
			for _, fd := range b.Fundings {
				o, _ := ParseOutpoint(fd.Outpoint)
				bs.Fundings = append(bs.Fundings, FundingState{Txid: o.Txid, Vout: o.Vout, Amount: fd.Amount, Height: fd.Height,
					MaturityHeight: fd.Height + c.Delay, Unspent: fd.State == FundingUnspent, UserChosen: fd.Chosen})
			}
			if b.Sweep != nil {
				switch *b.Sweep {
				case "mempool":
					bs.SweepBroadcast = true
				case "confirmed":
					bs.SweepConfirmed = true
				case "conflicted":
					bs.SweepConflicted = true
				default:
					t.Fatalf("sweep state %q", *b.Sweep)
				}
			}
			in.Batches = append(in.Batches, bs)
		}
		r := Evaluate(in)
		ready = &r
		var batches []any
		for i, br := range r.Batches {
			var chosen any
			if br.Chosen >= 0 {
				chosen = in.Batches[i].Fundings[br.Chosen].Outpoint()
			}
			batches = append(batches, map[string]any{"plan_id": br.PlanID, "chosen_funding": chosen, "funded": br.Funded,
				"mature": br.Mature, "ready": br.Ready, "fee": br.Fee})
		}
		out["batches"] = batches
	}
	out["summary"] = Summarize(rep, f, ready)
	sel := SelectInputs(f, f.Keys)
	eligible := []string{}
	for _, e := range sel.Eligible {
		eligible = append(eligible, e.String())
	}
	out["eligible"] = eligible
	if c.BatchParams != "" {
		fp, ok := fx.BatchParams[c.BatchParams]
		if !ok {
			t.Fatal("unknown batch params", c.BatchParams)
		}
		pb, err := PlanBatches(Candidates(sel.Eligible, f.Keys), planParams(t, fp))
		if err != nil {
			t.Fatal(err)
		}
		part := []any{}
		for _, b := range pb {
			ops := []string{}
			for _, o := range b.Outpoints {
				ops = append(ops, o.String())
			}
			part = append(part, map[string]any{"outpoints": ops, "legacy_total": b.LegacyTotal, "weight": b.Weight, "vsize": b.VSize,
				"cost": b.Cost, "est_fee": b.EstFee})
		}
		out["partition"] = part
	}
	return out
}

// fixtureSyntheticCoins is the fixture's synthetic rule: coin i has txid
// SHA256("lkms-utxo/" || i), vout i mod 3, height 1 + (i*7919) mod 5000,
// value 1e8 + i, uncompressed if i mod 5 == 0.
func fixtureSyntheticCoins(n int) []Candidate {
	out := make([]Candidate, n)
	for i := range out {
		h := sha256.Sum256([]byte(fmt.Sprintf("lkms-utxo/%d", i)))
		out[i] = Candidate{Outpoint: Outpoint{Txid: hex.EncodeToString(h[:]), Vout: uint32(i % 3)}, Height: 1 + int64(i*7919%5000),
			Value: 100000000 + int64(i), Uncompressed: i%5 == 0}
	}
	return out
}

func TestFixtureSyntheticPartitions(t *testing.T) {
	fx := loadFixture(t)
	if len(fx.Synthetic) == 0 {
		t.Fatal("no synthetic partitions")
	}
	for _, s := range fx.Synthetic {
		t.Run(fmt.Sprintf("%d-%s", s.Count, s.BatchParams), func(t *testing.T) {
			pb, err := PlanBatches(fixtureSyntheticCoins(s.Count), planParams(t, fx.BatchParams[s.BatchParams]))
			if err != nil {
				t.Fatal(err)
			}
			sizes := []int{}
			for _, b := range pb {
				sizes = append(sizes, len(b.Outpoints))
			}
			got := map[string]any{"batch_sizes": sizes, "first_batch_weight": pb[0].Weight, "last_batch_first_outpoint": pb[len(pb)-1].Outpoints[0].String()}
			var want any
			_ = json.Unmarshal(s.Expected, &want)
			if g := normalize(t, got); !reflect.DeepEqual(g, want) {
				t.Fatalf("got %v\nwant %s", g, s.Expected)
			}
		})
	}
}
