// SPDX-License-Identifier: MIT

package rpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/lkms"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Legacy Key Migration Safety RPCs (wallet policy only):
//
//	getlegacymigrationinfo
//	inspectpstbcoverage {keys|inputs[,plan,migration_address,exclude,max_inputs]}
//	preparepstbgroup "migration_address" {keys|inputs|records[,exclude,group_id,max_fee_koinu,confirm_fee]}
//	listpstbgroups
//	getpstbgroup "group_id"
//	releasepstbgroup "group_id" {dry_run,auto,allow_incomplete,confirm_fee,max_fee_koinu}
//	cancelpstbgroup "group_id"
//
// The migration lock and these checks live only in this wallet. They do
// not stop another wallet that holds the same key.

// LKMSWarning is shown when a migration does not cover every known coin.
const LKMSWarning = "This migration does not cover all known coins controlled by the same legacy key. Releasing it may expose the remaining coins."

// LKMSLockNote documents what the migration lock does not do.
const LKMSLockNote = "The migration lock is local to this wallet. It does not stop another wallet that holds the same key."

// One group operation at a time: release and cancel must not pass each other.
var lkmsGroupMu sync.Mutex

// ---------------------------------------------------------------------------
// Single-sweep checks (createpstbsweep, schedulepstbsweeps, createpstbrefund)

type lkmsCheck struct {
	override bool
	blocked  bool
	report   lkms.Report
	exposure map[string]lkmsExposure
	reasons  []string
	warnings []string
}

func (c lkmsCheck) result() map[string]any {
	keys := []any{}
	for _, k := range c.report.Keys {
		row := map[string]any{"key_id": k.KeyID, "coverage_status": k.CoverageStatus, "total_utxos": k.TotalUTXOs, "covered_utxos": k.CoveredUTXOs,
			"covered_by_other_plans": k.CoveredByOtherPlans, "uncovered": k.Uncovered, "unknown_reasons": k.UnknownReasons}
		if ex, ok := c.exposure[k.KeyID]; ok {
			row["exposure_status"] = ex.Status
		}
		keys = append(keys, row)
	}
	out := map[string]any{"checked": true, "override": c.override, "coverage_status": c.report.CoverageStatus, "keys": keys,
		"blocking_reasons": nonNil(c.reasons), "warnings": nonNil(c.warnings)}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// checkKeys applies the default wallet check. The wallet blocks when a
// key it tracks is not complete: known coins are outside the plans of
// the scope, or its own facts are not reliable (not synced, scanning).
// For a key that is not in this wallet it has no other coins to check:
// coverage is unknown and it only warns, so external signer flows work.
func (e *lkmsEnv) checkKeys(keys []lkms.Key, scope lkms.Scope, extra []lkms.Plan) lkmsCheck {
	f := e.facts(keys, false, nil)
	f.Plans = append(f.Plans, extra...)
	c := lkmsCheck{}
	c.report, c.exposure = e.coverage(&f, scope)
	for _, k := range c.report.Keys {
		wallet := len(f.KeyUnknown[k.KeyID]) == 0
		switch {
		case k.CoverageStatus == lkms.CoverageComplete:
		case wallet && k.CoverageStatus == lkms.CoverageIncomplete:
			c.blocked = true
			c.reasons = append(c.reasons, fmt.Sprintf("key %s: %d known coin(s) are in no active plan", k.KeyID, len(k.Uncovered)))
		case wallet:
			c.blocked = true
			c.reasons = append(c.reasons, fmt.Sprintf("key %s: coverage unknown (%s)", k.KeyID, strings.Join(k.UnknownReasons, ", ")))
		default:
			c.warnings = append(c.warnings, fmt.Sprintf("key %s is not in this wallet: other coins of this key cannot be checked", k.KeyID))
		}
		if k.CoveredByOtherPlans > 0 {
			c.warnings = append(c.warnings, fmt.Sprintf("key %s: %d coin(s) are covered by other plans, not by this release: release those plans too", k.KeyID, k.CoveredByOtherPlans))
		}
		if ex := c.exposure[k.KeyID]; ex.Status == lkms.ExposureKnown {
			c.warnings = append(c.warnings, fmt.Sprintf("key %s was already shown (%s)", k.KeyID, ex.Evidence.Source))
		}
	}
	if c.blocked {
		c.warnings = append(c.warnings, LKMSWarning)
	}
	return c
}

func (c lkmsCheck) errorText(method string) string {
	return method + ": " + strings.Join(c.reasons, "; ") + `. ` + LKMSWarning + ` To go on anyway pass {"allow_incomplete":true}`
}

// takeAllowIncomplete removes allow_incomplete from an options object.
func takeAllowIncomplete(raw json.RawMessage) (json.RawMessage, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return raw, false, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return raw, false, errors.New("bad options object")
	}
	v, ok := m["allow_incomplete"]
	if !ok {
		return raw, false, nil
	}
	var allow bool
	if err := json.Unmarshal(v, &allow); err != nil {
		return raw, false, errors.New("allow_incomplete must be a boolean")
	}
	delete(m, "allow_incomplete")
	b, _ := json.Marshal(m)
	return b, allow, nil
}

func lkmsKeysFromHex(pubs []string) ([]lkms.Key, error) {
	var out []lkms.Key
	for _, p := range pubs {
		b, err := hex.DecodeString(p)
		if err != nil {
			return nil, err
		}
		k, err := lkms.KeyFromPubKey(b)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// execCreatePSTBSweepLKMS is the RPC entry for createpstbsweep: the
// default wallet check runs before anything is signed.
func execCreatePSTBSweepLKMS(chainName string, paths *DataPaths, j HeaderJournal, pool *mempool.Pool, ix *store.TxIndex, params []json.RawMessage) (any, int, string) {
	params = slices.Clone(params)
	allow := false
	if len(params) > 3 {
		raw, a, err := takeAllowIncomplete(params[3])
		if err != nil {
			return nil, -8, "createpstbsweep: " + err.Error()
		}
		params[3], allow = raw, a
	}
	var check *lkmsCheck
	if len(params) >= 3 {
		var req struct {
			PublicKeys []string `json:"pubkeys"`
		}
		_ = json.Unmarshal(params[1], &req)
		net, err := networkFromRPCChainName(chainName)
		keys, kerr := lkmsKeysFromHex(req.PublicKeys)
		if err == nil && kerr == nil && len(keys) > 0 {
			if e, err := newLKMSEnv(net, paths, j, pool, ix); err == nil {
				c := e.checkKeys(keys, lkms.Scope{}, nil)
				c.override = allow
				if c.blocked && !allow {
					return nil, -8, c.errorText("createpstbsweep")
				}
				check = &c
			}
		}
	}
	res, code, msg := execCreatePSTBSweep(chainName, paths, j, params)
	if code == 0 && check != nil {
		if m, ok := res.(map[string]any); ok {
			m["lkms"] = check.result()
		}
	}
	return res, code, msg
}

// lkmsSweepPlan derives the plan (record hash and legacy outpoints) of a
// signed sweep: the sweep without its last input is T0.
func lkmsSweepPlan(net chain.Network, tx *wire.Tx) lkms.Plan {
	t0 := &wire.Tx{Version: tx.Version, LockTime: tx.LockTime, Vout: tx.Vout}
	for _, in := range tx.Vin[:len(tx.Vin)-1] {
		t0.Vin = append(t0.Vin, wire.TxIn{PrevHash: in.PrevHash, PrevIdx: in.PrevIdx, Script: in.Script, Sequence: in.Sequence})
	}
	c := pstb.Record(consensus.GenesisWire(net), pstb.SignedID(t0))
	p := lkms.Plan{ID: hex.EncodeToString(c[:]), Active: true}
	for _, in := range t0.Vin {
		p.Outpoints = append(p.Outpoints, lkms.Outpoint{Txid: txidToRPC(in.PrevHash), Vout: in.PrevIdx})
	}
	return p
}

// checkScheduledGroup runs the default check for a schedule group. The
// scope is the group: a wallet key's coins must all be in its sweeps.
func (e *lkmsEnv) checkScheduledGroup(g *pstbrecords.Group) lkmsCheck {
	var keys []lkms.Key
	for _, k := range g.LegacyKeys() {
		if kk, err := lkms.KeyFromPubKey(k[:]); err == nil {
			keys = append(keys, kk)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })
	scope := lkms.Scope{Plans: map[string]bool{}}
	var extra []lkms.Plan
	for _, tx := range g.Sweeps {
		p := lkmsSweepPlan(e.net, tx)
		scope.Plans[p.ID] = true
		extra = append(extra, p)
	}
	return e.checkKeys(keys, scope, extra)
}

// execCreatePSTBRefundLKMS is the RPC entry for createpstbrefund. The
// refund never shows a legacy key, but it can end a migration: refuse a
// funding whose sweep is in the mempool, or the chosen funding of an
// active group, unless allow_incomplete is set (fourth parameter).
func execCreatePSTBRefundLKMS(chainName string, paths *DataPaths, j HeaderJournal, pool *mempool.Pool, ix *store.TxIndex, params []json.RawMessage) (any, int, string) {
	allow := false
	if len(params) == 4 {
		raw, a, err := takeAllowIncomplete(params[3])
		if err != nil {
			return nil, -8, "createpstbrefund: " + err.Error()
		}
		var rest map[string]any
		if json.Unmarshal(raw, &rest) != nil || len(rest) != 0 {
			return nil, -8, `createpstbrefund: the options object takes only "allow_incomplete"`
		}
		allow = a
		params = params[:3]
		if string(bytes.TrimSpace(params[2])) == "null" {
			params = params[:2]
		}
	}
	var reasons []string
	net, err := networkFromRPCChainName(chainName)
	if err == nil && len(params) >= 2 {
		if ref, c, _, _, _, ferr := resolveFunding(paths, net, params[0]); ferr == nil {
			reasons = lkmsRefundBlockers(net, paths, j, pool, ix, hex.EncodeToString(c[:]), ref.Txid, *ref.Vout)
		}
	}
	if len(reasons) > 0 && !allow {
		return nil, -8, "createpstbrefund: " + strings.Join(reasons, "; ") + `. To refund anyway pass {"allow_incomplete":true} as the fourth parameter`
	}
	res, code, msg := execCreatePSTBRefund(chainName, paths, params)
	if code == 0 {
		if m, ok := res.(map[string]any); ok {
			m["lkms"] = map[string]any{"checked": true, "override": allow, "blocking_reasons": nonNil(reasons)}
		}
	}
	return res, code, msg
}

func lkmsRefundBlockers(net chain.Network, paths *DataPaths, j HeaderJournal, pool *mempool.Pool, ix *store.TxIndex, record, txid string, vout uint32) []string {
	var out []string
	if st, err := pstbRecordStore(paths); err == nil {
		if rec, ok := st.Get(record); ok {
			for _, f := range rec.Fundings {
				if f.Same(txid, vout) && f.SweepTxid != "" && pool != nil && pool.ContainsTxID(f.SweepTxid) {
					out = append(out, "the sweep "+f.SweepTxid+" of this funding is in the mempool and has shown the legacy keys")
				}
			}
		}
	}
	e, err := newLKMSEnv(net, paths, j, pool, ix)
	if err != nil {
		return out
	}
	for _, g := range e.ls.Groups() {
		if g.Cancelled || g.GroupStatus == lkms.GroupCompleted || !slices.Contains(g.Plans, record) {
			continue
		}
		gs := e.groupState(g, false)
		for i, b := range gs.states {
			if b.PlanID != record {
				continue
			}
			r := gs.ready.Batches[i]
			if r.Chosen >= 0 && b.Fundings[r.Chosen].Txid == txid && b.Fundings[r.Chosen].Vout == vout {
				out = append(out, "this funding is the chosen funding of batch "+b.BatchID+" in active group "+g.GroupID+": cancel the group first (cancelpstbgroup)")
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Groups

type lkmsGroupState struct {
	meta     pstbrecords.GroupMeta
	facts    lkms.Facts
	cov      lkms.Report
	exp      map[string]lkmsExposure
	states   []lkms.BatchState
	plans    []*lkmsPlan
	ready    lkms.Readiness
	signer   *p2mr.SHRINCSSigner
	newCoins []string
	changed  bool
}

func lkmsGroupKeys(p chain.Params, gk []pstbrecords.GroupKey) []lkms.Key {
	var out []lkms.Key
	for _, k := range gk {
		if strings.HasPrefix(k.KeyID, "addr:") {
			if h, ok := lkmsAddressHash(p, strings.TrimPrefix(k.KeyID, "addr:")); ok {
				out = append(out, lkms.KeyFromAddress(strings.TrimPrefix(k.KeyID, "addr:"), h))
			}
			continue
		}
		if b, err := hex.DecodeString(k.KeyID); err == nil {
			if kk, err := lkms.KeyFromPubKey(b); err == nil {
				out = append(out, kk)
			}
		}
	}
	return out
}

func (e *lkmsEnv) planByID(id string) *lkmsPlan {
	for i := range e.plans {
		if e.plans[i].rec.C == id {
			return &e.plans[i]
		}
	}
	return nil
}

// finalSweepSize is the stateless worst case of the exact signed T0 plus
// the commitment input.
func finalSweepSize(t0 *wire.Tx, body []byte) (vsize int, weight int, costOK bool) {
	final := &wire.Tx{Version: t0.Version, LockTime: t0.LockTime, Vin: slices.Clone(t0.Vin), Vout: t0.Vout}
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	final.Vin = append(final.Vin, wire.TxIn{Sequence: 1, Witness: [][]byte{frame, body, {pstb.Control}}})
	w, err := wire.TransactionWeight(final)
	if err != nil {
		return 0, 0, false
	}
	_, cerr := checkRecovery(final)
	return (w + 3) / 4, w, cerr == nil && w < consensus.MaxStandardTxWeight
}

func (e *lkmsEnv) walletMaxFee() int64 {
	if e.paths.MempoolLimits != nil {
		if l := e.paths.MempoolLimits(); l.MaxTxFeeKoinu > 0 {
			return l.MaxTxFeeKoinu
		}
	}
	return consensus.DefaultMaxAbsurdTxFeeKoinu
}

// groupState reads the live state of a group. With persist, changed
// status, exposure and pause facts are saved.
func (e *lkmsEnv) groupState(meta pstbrecords.GroupMeta, persist bool) *lkmsGroupState {
	gs := &lkmsGroupState{meta: meta}
	keys := lkmsGroupKeys(e.params, meta.Keys)
	excl := map[lkms.Outpoint]string{}
	for _, x := range meta.Excluded {
		if o, ok := lkms.ParseOutpoint(x.Outpoint); ok {
			excl[o] = x.Reason
		}
	}
	gs.facts = e.facts(keys, false, excl)
	scope := lkms.Scope{Plans: map[string]bool{}}
	for _, p := range meta.Plans {
		scope.Plans[p] = true
	}
	gs.cov, gs.exp = e.coverage(&gs.facts, scope)
	// §9: a coin of a key that the group did not know pauses release.
	known := map[string]bool{}
	for _, c := range meta.KnownCoins {
		known[c] = true
	}
	inGroup := map[string]bool{}
	for _, b := range meta.Batches {
		for _, o := range b.Outpoints {
			inGroup[o] = true
		}
	}
	uncovered := map[string]bool{}
	for _, k := range gs.cov.Keys {
		for _, u := range k.Uncovered {
			uncovered[u.Outpoint] = true
		}
	}
	for _, c := range gs.facts.Coins {
		if !known[c.String()] && !inGroup[c.String()] && uncovered[c.String()] {
			gs.newCoins = append(gs.newCoins, c.String())
		}
	}
	sort.Strings(gs.newCoins)
	// §9: the pause lasts while a new coin is uncovered. It shows as
	// coverage_incomplete in the blocking reasons.
	paused := ""
	if len(gs.newCoins) > 0 && !gs.meta.Cancelled {
		paused = "new coin(s) for a key of this group after the commitment: " + strings.Join(gs.newCoins, ", ") + ". Add a batch (preparepstbgroup with group_id) or exclude them"
	}
	if paused != gs.meta.Paused {
		gs.meta.Paused = paused
		gs.changed = true
	}
	tip := e.tip()
	if addr := meta.MigrationAddress; addr != "" {
		if _, _, s, code, _ := pstbMigrationKey(e.paths, e.net, addr); code == 0 {
			gs.signer = s
		}
	}
	relay := localMinRelayFeeFromPaths(e.paths)
	maxFee := e.walletMaxFee()
	commitH, actH := consensus.PSTBCommitHeight(e.net), consensus.PSTBActivationHeight(e.net)
	for i := range gs.meta.Batches {
		b := &gs.meta.Batches[i]
		p := e.planByID(b.PlanID)
		gs.plans = append(gs.plans, p)
		bs := lkms.BatchState{BatchID: b.BatchID, PlanID: b.PlanID, OutputValue: b.OutputValue, LegacyTotal: b.LegacyTotal}
		for _, s := range b.Outpoints {
			if o, ok := lkms.ParseOutpoint(s); ok {
				bs.Outpoints = append(bs.Outpoints, o)
			}
		}
		var vsize int
		if b.SweepTxid != "" {
			bs.SweepConfirmed = txConfirmed(e.ix, b.SweepTxid)
			bs.SweepBroadcast = !bs.SweepConfirmed && e.pool != nil && e.pool.ContainsTxID(b.SweepTxid)
		}
		if p != nil && p.t0 != nil && p.valid {
			bs.TemplateValid = slices.Equal(sortedOutpointStrings(p.outpoints), sortedOutpointStrings(bs.Outpoints))
			legacyUnspent := true
			for _, in := range p.t0.Vin {
				ent, ok := e.paths.Utxo.LookupOutpoint(in.PrevHash, in.PrevIdx)
				if !ok {
					legacyUnspent = false
					continue
				}
				if bs.LegacyMinBirth == 0 || ent.Height < bs.LegacyMinBirth {
					bs.LegacyMinBirth = ent.Height
				}
				bs.LegacyMaxBirth = max(bs.LegacyMaxBirth, ent.Height)
				if ent.Coinbase && ent.Height > 0 && tip+1-ent.Height < gs.facts.CoinbaseMaturity {
					bs.ImmatureCoinbase = true
				}
				if sp := e.pscan.spender[fmt.Sprintf("%s:%d", txidToRPC(in.PrevHash), in.PrevIdx)]; sp != "" && sp != b.SweepTxid {
					bs.LegacyConflicted = true
				}
			}
			// Our sweep may be confirmed under a txid this wallet copy never
			// saw (another copy of the wallet, or a restored backup). A
			// confirmed commitment output of this record that is spent
			// before its refund height can only have been spent by this
			// record's sweep, which also spends the legacy coins.
			if !legacyUnspent && !bs.SweepConfirmed && e.paths.Utxo != nil {
				for _, f := range p.rec.Fundings {
					if _, live := e.paths.Utxo.Lookup(f.Txid, f.Vout); live || f.Height <= 0 || !txConfirmed(e.ix, f.Txid) {
						continue
					}
					if f.RefundTxid == "" && tip+1 < refundHeight(e.net, store.UtxoEntry{Height: f.Height, Coinbase: f.Coinbase}) {
						bs.SweepConfirmed = true
						break
					}
				}
			}
			// A legacy coin gone from the UTXO set, not by our own
			// confirmed sweep, was spent by another transaction.
			if !legacyUnspent && !bs.SweepConfirmed {
				bs.LegacyConflicted = true
			}
			c, _ := hex.DecodeString(p.rec.C)
			pq, _ := hex.DecodeString(p.rec.PQKey)
			if len(c) == 32 && len(pq) == pstb.PQKeySize {
				var cost bool
				vsize, _, cost = finalSweepSize(p.t0, pstb.FundingBody([32]byte(c), [pstb.PQKeySize]byte(pq)))
				// A template over the size or cost limit cannot be
				// swept: it counts as template_missing.
				bs.TemplateValid = bs.TemplateValid && cost
			}
			for _, f := range p.rec.Fundings {
				fs := lkms.FundingState{Txid: f.Txid, Vout: f.Vout, Amount: f.Amount, Coinbase: f.Coinbase, HasSignature: f.ReleaseSignature != ""}
				if ent, live := e.paths.Utxo.Lookup(f.Txid, f.Vout); live {
					fs.Unspent, fs.Amount, fs.Height, fs.Coinbase = true, ent.Value, ent.Height, ent.Coinbase
					if !consensus.PSTBCommitActive(ent.Height, e.net) {
						fs.Unspent = false
					}
				}
				fs.UserChosen = b.ChosenFunding != "" && b.ChosenFunding == fs.Outpoint()
				fs.MaturityHeight = consensus.PSTBFundingMaturity(e.net, fs.Height, fs.Coinbase)
				fs.RefundHeight = refundHeight(e.net, store.UtxoEntry{Height: fs.Height, Coinbase: fs.Coinbase})
				row := describePSTBFunding(e.net, e.paths, e.pool, e.ix, f, legacyUnspent)
				fs.Status, _ = row["status"].(string)
				bs.Fundings = append(bs.Fundings, fs)
			}
		}
		bs.WasReleased = b.Released
		if ch := lkms.ChooseFunding(bs, tip, commitH, actH); ch >= 0 {
			bs.Fundings[ch].Chosen = true
			if b.SweepHex != "" && b.Funding == bs.Fundings[ch].Outpoint() {
				if raw, err := hex.DecodeString(b.SweepHex); err == nil {
					if tx, err := wire.DeserializeTx(raw); err == nil {
						vsize = consensus.TxPolicySize(tx)
					}
				}
			}
			fc := lkms.CheckFee(lkms.FeeInput{LegacyTotal: b.LegacyTotal, Funding: bs.Fundings[ch].Amount, Output: b.OutputValue, VSize: vsize,
				RelayPerKB: relay, WalletMaxFee: maxFee, UserMaxFee: meta.UserMaxFee, Confirmed: meta.ConfirmFee})
			bs.Fee = &fc
			b.EstFee = fc.SweepFee
		}
		gs.states = append(gs.states, bs)
	}
	in := lkms.ReadinessInput{
		Tip: tip, Synced: gs.facts.Synced, ScanComplete: gs.facts.ScanComplete, Pruned: gs.facts.Pruned, PubKeyUnknown: gs.cov.HasUnknownPubKey(),
		Coverage: gs.cov.CoverageStatus, ActivationHeight: actH, CommitHeight: commitH,
		Cancelled: meta.Cancelled, Batches: gs.states, MaxFee: meta.UserMaxFee,
	}
	if gs.signer != nil && gs.signer.State != nil {
		// Go sizes every batch for a stateless release signature, so a
		// stateful key that runs out of positions signs statelessly:
		// capacity never blocks (SizedForStateful stays false).
		in.Stateful = true
		in.StatefulRemaining = int64(gs.signer.State.Remaining())
	}
	if gs.signer == nil {
		// The wallet cannot sign a release without the migration key,
		// unless every remaining sweep is already signed and saved.
		for i, b := range gs.meta.Batches {
			if b.SweepHex == "" && !gs.states[i].SweepConfirmed && !gs.states[i].SweepBroadcast {
				in.NoSigner = true
			}
		}
	}
	gs.ready = lkms.Evaluate(in)
	// Save the derived status, exposure and fees.
	var exps []string
	for i := range gs.meta.Keys {
		if ex, ok := gs.exp[gs.meta.Keys[i].KeyID]; ok {
			if gs.meta.Keys[i].ExposureStatus != ex.Status {
				gs.changed = true
			}
			gs.meta.Keys[i].ExposureStatus = ex.Status
			exps = append(exps, ex.Status)
		}
	}
	_ = exps
	var estTotal, actTotal int64
	for i, r := range gs.ready.Batches {
		b := &gs.meta.Batches[i]
		if b.Status != r.Status {
			b.Status = r.Status
			gs.changed = true
		}
		estTotal += b.EstFee
		if r.Status == lkms.BatchConfirmed || r.Status == lkms.BatchBroadcast {
			if b.ActualFee == 0 && b.EstFee > 0 {
				b.ActualFee = b.EstFee
				gs.changed = true
			}
			actTotal += b.ActualFee
		}
	}
	if gs.meta.GroupStatus != gs.ready.GroupStatus || gs.meta.CoverageStatus != gs.cov.CoverageStatus || gs.meta.EstFeeTotal != estTotal || gs.meta.ActualFeeTotal != actTotal {
		gs.changed = true
	}
	completedNow := gs.ready.GroupStatus == lkms.GroupCompleted && gs.meta.GroupStatus != lkms.GroupCompleted
	gs.meta.GroupStatus, gs.meta.CoverageStatus, gs.meta.EstFeeTotal, gs.meta.ActualFeeTotal = gs.ready.GroupStatus, gs.cov.CoverageStatus, estTotal, actTotal
	if persist && gs.changed {
		if err := e.ls.PutGroup(gs.meta); err == nil {
			gs.changed = false
			if completedNow {
				// Complete: remove only this group's plan references.
				_ = e.ls.ReleasePlans(gs.meta.Plans)
			}
		}
	}
	return gs
}

// summary is the §13 summary object (the fixture's "summary").
func (gs *lkmsGroupState) summary() map[string]any {
	b, _ := json.Marshal(lkms.Summarize(gs.cov, gs.facts, &gs.ready))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func (e *lkmsEnv) keyRows(cov lkms.Report, exp map[string]lkmsExposure) []any {
	rows := []any{}
	for _, k := range cov.Keys {
		b, _ := json.Marshal(k)
		var row map[string]any
		_ = json.Unmarshal(b, &row)
		if ex, ok := exp[k.KeyID]; ok && ex.Exposed {
			row["exposure"] = map[string]any{"first_seen_txid": ex.Evidence.FirstSeenTxid, "source": ex.Evidence.Source, "evidence": ex.Evidence.Evidence, "height": ex.Evidence.Height}
		}
		if k.ExposureStatus == lkms.ExposureNone {
			row["exposure_note"] = lkms.NoExposureNote
		}
		rows = append(rows, row)
	}
	return rows
}

// view is the RPC form of a group. Signed bytes are never shown.
func (e *lkmsEnv) groupView(gs *lkmsGroupState) map[string]any {
	m := gs.meta
	next := e.tip() + 1
	batches := []any{}
	for i, b := range m.Batches {
		bs := gs.states[i]
		r := gs.ready.Batches[i]
		fundings := []any{}
		for _, f := range bs.Fundings {
			fundings = append(fundings, map[string]any{"txid": f.Txid, "vout": f.Vout, "amount": f.Amount, "height": f.Height,
				"maturity_height": f.MaturityHeight, "refund_height": f.RefundHeight, "status": f.Status, "chosen": f.Chosen})
		}
		row := map[string]any{"batch_id": b.BatchID, "plan_id": b.PlanID, "outpoints": b.Outpoints, "legacy_total": b.LegacyTotal,
			"output_value": b.OutputValue, "fundings": fundings, "est_fee": b.EstFee, "actual_fee": b.ActualFee, "sweep_txid": b.SweepTxid,
			"status": r.Status, "funded": r.Funded, "mature": r.Mature, "ready": r.Ready, "details": nonNil(r.Details)}
		if r.Chosen >= 0 {
			row["chosen_funding"] = bs.Fundings[r.Chosen].Outpoint()
		} else {
			row["chosen_funding"] = nil
		}
		if r.Chosen >= 0 {
			mat := max(bs.Fundings[r.Chosen].MaturityHeight, consensus.PSTBActivationHeight(e.net))
			row["maturity_height"] = mat
			row["blocks_left"] = max(int64(0), mat-next)
			row["refund_height"] = bs.Fundings[r.Chosen].RefundHeight
		}
		if bs.Fee != nil {
			row["fee"] = bs.Fee
		}
		if p := gs.plans[i]; p != nil {
			c, _ := hex.DecodeString(p.rec.C)
			pq, _ := hex.DecodeString(p.rec.PQKey)
			if len(c) == 32 && len(pq) == pstb.PQKeySize {
				// Where to send a commitment for this batch.
				spk := pstb.FundingScript([32]byte(c), [pstb.PQKeySize]byte(pq))
				row["funding_script"] = hex.EncodeToString(spk)
				row["funding_address"] = chain.WitnessAddressFromScript(e.net, spk)
			}
		}
		if b.Error != "" {
			row["error"] = b.Error
		}
		batches = append(batches, row)
	}
	keys := []any{}
	for _, k := range m.Keys {
		keys = append(keys, map[string]any{"key_id": k.KeyID, "addresses": k.Addresses, "exposure_status": k.ExposureStatus})
	}
	out := map[string]any{
		"group_id": m.GroupID, "group_id_form": m.GroupIDForm, "keys": keys, "migration_address": m.MigrationAddress, "migration_root": m.MigrationRoot,
		"stateful": m.Stateful, "plans": m.Plans, "batches": batches, "coverage_status": gs.cov.CoverageStatus, "group_status": gs.ready.GroupStatus,
		"total_amount": m.TotalAmount, "est_fee_total": m.EstFeeTotal, "actual_fee_total": m.ActualFeeTotal, "summary": gs.summary(),
		"release_ready": gs.ready.ReleaseReady, "blocking_reasons": nonNil(gs.ready.BlockingReasons), "coverage": e.keyRows(gs.cov, gs.exp),
		"auto_release": m.AutoRelease, "excluded": m.Excluded, "lock_note": LKMSLockNote,
	}
	if m.Excluded == nil {
		out["excluded"] = []any{}
	}
	if gs.signer != nil && gs.signer.State != nil {
		out["stateful_remaining"] = gs.signer.State.Remaining()
	}
	if m.Paused != "" {
		out["paused"] = m.Paused
	}
	if gs.cov.CoverageStatus != lkms.CoverageComplete {
		out["warning"] = LKMSWarning
	}
	return out
}

func (e *lkmsEnv) groupByID(id string) (pstbrecords.GroupMeta, bool) {
	return e.ls.Group(strings.ToLower(strings.TrimSpace(id)))
}

// ---------------------------------------------------------------------------
// RPC handlers

type lkmsRPC struct {
	chainName string
	paths     *DataPaths
	j         HeaderJournal
	pool      *mempool.Pool
	ix        *store.TxIndex
	blocks    *store.RawBlockStore
	relay     func([]byte) error
}

func execLKMS(r lkmsRPC, method string, params []json.RawMessage) (any, int, string) {
	net, err := networkFromRPCChainName(r.chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.PSTBActivationHeight(net) == consensus.NoActivationHeight && method != "getlegacymigrationinfo" && method != "listpstbgroups" {
		return nil, -8, method + ": PSTB is not scheduled on this network"
	}
	e, err := newLKMSEnv(net, r.paths, r.j, r.pool, r.ix)
	if err != nil {
		return nil, -4, method + ": " + err.Error()
	}
	switch method {
	case "getlegacymigrationinfo":
		if len(params) != 0 {
			return nil, -8, "getlegacymigrationinfo: expected no arguments"
		}
		return e.info(), 0, ""
	case "inspectpstbcoverage":
		return e.inspect(params)
	case "preparepstbgroup":
		lkmsGroupMu.Lock()
		defer lkmsGroupMu.Unlock()
		return e.prepare(r, params)
	case "listpstbgroups":
		if len(params) != 0 {
			return nil, -8, "listpstbgroups: expected no arguments"
		}
		out := []any{}
		for _, g := range e.ls.Groups() {
			gs := e.groupState(g, true)
			row := gs.summary()
			row["group_id"], row["migration_address"], row["auto_release"] = g.GroupID, g.MigrationAddress, g.AutoRelease
			if gs.meta.Paused != "" {
				row["paused"] = gs.meta.Paused
			}
			out = append(out, row)
		}
		return out, 0, ""
	case "getpstbgroup":
		var id string
		if len(params) != 1 || json.Unmarshal(params[0], &id) != nil {
			return nil, -8, "getpstbgroup: expected group_id"
		}
		g, ok := e.groupByID(id)
		if !ok {
			return nil, -8, "getpstbgroup: unknown group"
		}
		e.scanFundings(g.Plans)
		return e.groupView(e.groupState(g, true)), 0, ""
	case "releasepstbgroup":
		lkmsGroupMu.Lock()
		defer lkmsGroupMu.Unlock()
		return e.releaseRPC(r, params)
	case "cancelpstbgroup":
		lkmsGroupMu.Lock()
		defer lkmsGroupMu.Unlock()
		var id string
		if len(params) != 1 || json.Unmarshal(params[0], &id) != nil {
			return nil, -8, "cancelpstbgroup: expected group_id"
		}
		g, ok := e.groupByID(id)
		if !ok {
			return nil, -8, "cancelpstbgroup: unknown group"
		}
		return e.cancel(g)
	}
	return nil, -32601, "Method not found"
}

// scanFundings saves new commitment outputs of the plans (UTXO lookup of
// their funding scripts, as listpstbrecords does).
func (e *lkmsEnv) scanFundings(plans []string) {
	var recs []pstbrecords.Record
	for _, id := range plans {
		if p := e.planByID(id); p != nil {
			recs = append(recs, p.rec)
		}
	}
	if len(recs) == 0 {
		return
	}
	if scanPSTBFundings(e.paths.Utxo, e.st, recs) == nil {
		e.plans = lkmsLoadPlans(e.paths, e.net, e.st)
	}
}

func (e *lkmsEnv) info() map[string]any {
	f := e.facts(nil, true, nil)
	cov, exp := e.coverage(&f, lkms.Scope{})
	groups := []any{}
	total, funded, mature, ready := 0, 0, 0, 0
	for _, g := range e.ls.Groups() {
		if !g.Cancelled && g.GroupStatus != lkms.GroupCompleted {
			// New commitment outputs count as funded here too, not only
			// after getpstbgroup.
			e.scanFundings(g.Plans)
		}
		gs := e.groupState(g, true)
		if !g.Cancelled {
			total += gs.ready.TotalBatches
			funded += gs.ready.FundedBatches
			mature += gs.ready.MatureBatches
			ready += gs.ready.ReadyBatches
		}
		row := gs.summary()
		row["group_id"] = g.GroupID
		groups = append(groups, row)
	}
	var balance, covered int64
	for _, k := range cov.Keys {
		balance += k.TotalAmount
		covered += k.CoveredAmount
	}
	// The wallet-wide summary has no single group: group_status is null
	// and release_ready is false (each group has its own). The batch
	// counts add up the active groups.
	summary := lkms.Summarize(cov, f, nil)
	summary.TotalBatches, summary.FundedBatches, summary.MatureBatches, summary.ReadyBatches = total, funded, mature, ready
	if total > 0 {
		summary.BlockingReasons = slices.DeleteFunc(summary.BlockingReasons, func(r string) bool { return r == lkms.BlockNoGroup })
	}
	net := e.net
	return map[string]any{
		"summary": summary, "keys": e.keyRows(cov, exp), "groups": groups, "total_amount": balance, "covered_amount": covered,
		"synced": f.Synced, "scan_complete": f.ScanComplete, "tip_height": e.tip(),
		"pstb_height": consensus.PSTBActivationHeight(net), "commit_height": consensus.PSTBCommitHeight(net),
		"migration_locks": len(e.ls.Locks()), "lock_note": LKMSLockNote, "warning_text": LKMSWarning, "pending_records": nonNil(e.ls.PendingPlans()),
	}
}

type lkmsSelectReq struct {
	Keys             []string          `json:"keys"`
	Inputs           []pstbInputRef    `json:"inputs"`
	Records          []string          `json:"records"`
	Plan             bool              `json:"plan"`
	MigrationAddress string            `json:"migration_address"`
	Exclude          []lkmsExcludeItem `json:"exclude"`
	MaxInputs        int               `json:"max_inputs"`
	GroupID          string            `json:"group_id"`
	MaxFee           int64             `json:"max_fee_koinu"`
	ConfirmFee       bool              `json:"confirm_fee"`
	Sign             *bool             `json:"sign"`
}

type lkmsExcludeItem struct {
	Txid   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Reason string `json:"reason"`
}

func (e *lkmsEnv) resolveSelection(req lkmsSelectReq) ([]lkms.Key, map[lkms.Outpoint]string, error) {
	keys, err := e.parseKeys(req.Keys)
	if err != nil {
		return nil, nil, err
	}
	var ops []lkms.Outpoint
	for _, in := range req.Inputs {
		ops = append(ops, lkms.Outpoint{Txid: strings.ToLower(in.Txid), Vout: in.Vout})
	}
	if len(ops) > 0 {
		k, err := e.keysOfOutpoints(ops)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, k...)
	}
	for _, id := range req.Records {
		p := e.planByID(strings.ToLower(id))
		if p == nil {
			return nil, nil, fmt.Errorf("record %s is not in this wallet", id)
		}
		keys = append(keys, p.keys...)
	}
	excl := map[lkms.Outpoint]string{}
	for _, x := range req.Exclude {
		if strings.TrimSpace(x.Reason) == "" {
			return nil, nil, errors.New("each excluded coin needs a reason")
		}
		excl[lkms.Outpoint{Txid: strings.ToLower(x.Txid), Vout: x.Vout}] = x.Reason
	}
	keys = lkms.DedupKeys(keys)
	if len(keys) == 0 {
		return nil, nil, errors.New("give keys, inputs or records")
	}
	return keys, excl, nil
}

func (e *lkmsEnv) planParams(addr string, maxInputs int) (lkms.PlanParams, bool, error) {
	p := lkms.DefaultPlanParams()
	p.MaxInputs = maxInputs
	p.FeeRatePerKB = max(localMinRelayFeeFromPaths(e.paths), consensus.BlockMinTxFeePerKB())
	stateful := false
	if addr != "" {
		_, _, s, code, msg := pstbMigrationKey(e.paths, e.net, addr)
		if code != 0 {
			return p, false, errors.New(msg)
		}
		stateful = s.State != nil
	}
	// Go keeps the stateless fallback: size and cost of every batch are
	// checked for a stateless release signature, even for a stateful key.
	return p, stateful, nil
}

func (e *lkmsEnv) inspect(params []json.RawMessage) (any, int, string) {
	var req lkmsSelectReq
	if len(params) != 1 || decodeSignerOptions(params[0], &req) != nil {
		return nil, -8, "inspectpstbcoverage: expected {keys|inputs|records[,plan,migration_address,exclude,max_inputs]}"
	}
	keys, excl, err := e.resolveSelection(req)
	if err != nil {
		return nil, -8, "inspectpstbcoverage: " + err.Error()
	}
	f := e.facts(keys, false, excl)
	cov, exp := e.coverage(&f, lkms.Scope{})
	sel := lkms.SelectInputs(f, f.Keys)
	eligible := []string{}
	for _, c := range sel.Eligible {
		eligible = append(eligible, c.String())
	}
	out := map[string]any{
		"keys": e.keyRows(cov, exp), "coverage_status": cov.CoverageStatus, "total_utxos": cov.TotalUTXOs, "covered_utxos": cov.CoveredUTXOs,
		"uncovered_utxos": cov.UncoveredUTXOs, "coverage_percent": cov.CoveragePercent(), "exposure_status": cov.ExposureStatus,
		"summary": lkms.Summarize(cov, f, nil), "eligible": eligible,
		"eligible_utxos": len(sel.Eligible), "skipped": sel.Skipped, "already_covered": sel.AlreadyCovered, "synced": f.Synced, "scan_complete": f.ScanComplete,
	}
	if cov.CoverageStatus != lkms.CoverageComplete {
		out["warning"] = LKMSWarning
	}
	if req.Plan {
		pp, stateful, err := e.planParams(req.MigrationAddress, req.MaxInputs)
		if err != nil {
			return nil, -8, "inspectpstbcoverage: " + err.Error()
		}
		batches, err := lkms.PlanBatches(lkms.Candidates(sel.Eligible, f.Keys), pp)
		if err != nil {
			return nil, -8, "inspectpstbcoverage: " + err.Error()
		}
		rows := []any{}
		for _, b := range batches {
			rows = append(rows, e.batchRequest(b, f, req.MigrationAddress))
		}
		out["batches"], out["stateful"] = rows, stateful
	}
	return out, 0, ""
}

// batchRequest shows the createpstbrecord arguments for one planned batch.
func (e *lkmsEnv) batchRequest(b lkms.PlannedBatch, f lkms.Facts, addr string) map[string]any {
	inputs := make([]pstbInputRef, len(b.Outpoints))
	for i, o := range b.Outpoints {
		inputs[i] = pstbInputRef{Txid: o.Txid, Vout: o.Vout}
	}
	pubs := e.pubkeysFor(b.Outpoints, f)
	return map[string]any{"index": b.Index, "outpoints": sortedOutpointStrings(b.Outpoints), "legacy_total": b.LegacyTotal, "vsize": b.VSize, "weight": b.Weight,
		"cost": b.Cost, "est_fee": b.EstFee, "min_funding_koinu": max(b.EstFee, minimumRefundFunding(e.paths, consensus.PSTBDelay(e.net))),
		"createpstbrecord": []any{inputs, map[string]any{"pubkeys": pubs}, addr}}
}

// pubkeysFor returns the public key forms the coins pay to.
func (e *lkmsEnv) pubkeysFor(ops []lkms.Outpoint, f lkms.Facts) []string {
	hashOf := map[lkms.Outpoint][20]byte{}
	for _, c := range f.Coins {
		hashOf[c.Outpoint] = c.Hash
	}
	var out []string
	seen := map[string]bool{}
	for _, o := range ops {
		h := hashOf[o]
		for _, k := range f.Keys {
			if k.Unknown() {
				continue
			}
			pk, _ := secp256k1.ParsePubKey(k.Pub)
			form := ""
			switch h {
			case k.Hashes[0]:
				form = hex.EncodeToString(pk.SerializeCompressed())
			case k.Hashes[1]:
				form = hex.EncodeToString(pk.SerializeUncompressed())
			}
			if form != "" && !seen[form] {
				seen[form] = true
				out = append(out, form)
			}
		}
	}
	return out
}

// signBatch makes the record of one batch with the wallet's own legacy
// keys. Private keys never leave this function.
func (e *lkmsEnv) signBatch(r lkmsRPC, b lkms.PlannedBatch, f lkms.Facts, addr string) (map[string]any, error) {
	if e.paths.WalletWIFForAddress == nil {
		return nil, errors.New("the legacy keys are not in this wallet")
	}
	hashOf := map[lkms.Outpoint][20]byte{}
	for _, c := range f.Coins {
		hashOf[c.Outpoint] = c.Hash
	}
	privs := map[string]*secp256k1.PrivateKey{}
	var pubs []string
	for _, o := range b.Outpoints {
		h := hashOf[o]
		var key *lkms.Key
		for i := range f.Keys {
			if !f.Keys[i].Unknown() && (f.Keys[i].Hashes[0] == h || f.Keys[i].Hashes[1] == h) {
				key = &f.Keys[i]
			}
		}
		if key == nil {
			return nil, fmt.Errorf("no key for %s", o)
		}
		var priv *secp256k1.PrivateKey
		for _, addr := range key.Addresses(e.params.PubkeyHashAddrID) {
			wif, err := e.paths.WalletWIFForAddress(addr)
			if err != nil {
				continue
			}
			secret, _, err := chain.DecodeWIF(wif, e.params.PrivKeyWIFVersion)
			if err != nil {
				continue
			}
			priv = secp256k1.PrivKeyFromBytes(secret)
			break
		}
		if priv == nil || !bytes.Equal(priv.PubKey().SerializeCompressed(), key.Pub) {
			return nil, fmt.Errorf("the wallet cannot sign for key %s (watch-only, external or locked wallet)", key.ID)
		}
		form := priv.PubKey().SerializeCompressed()
		if h == key.Hashes[1] {
			form = priv.PubKey().SerializeUncompressed()
		}
		fh := hex.EncodeToString(form)
		if privs[fh] == nil {
			privs[fh] = priv
			pubs = append(pubs, fh)
		}
	}
	inputs := make([]pstbInputRef, len(b.Outpoints))
	for i, o := range b.Outpoints {
		inputs[i] = pstbInputRef{Txid: o.Txid, Vout: o.Vout}
	}
	enc := func(x any) json.RawMessage { v, _ := json.Marshal(x); return v }
	req := map[string]any{"pubkeys": pubs}
	params := []json.RawMessage{enc(inputs), enc(req), enc(addr)}
	res, code, msg := execCreatePSTBRecord(r.chainName, e.paths, e.j, params)
	if code != 0 {
		return nil, errors.New(msg)
	}
	plan := res.(map[string]any)
	var sigs []string
	prevs, _ := plan["prevouts"].([]map[string]any)
	for i, d := range plan["ecdsa_digests"].([]string) {
		h, _ := hex.DecodeString(d)
		pub, _ := prevs[i]["pubkey"].(string)
		k := privs[pub]
		if k == nil {
			return nil, errors.New("internal: missing signing key")
		}
		sigs = append(sigs, hex.EncodeToString(ecdsa.Sign(k, h).Serialize()))
	}
	req["ecdsa_signatures"] = sigs
	params[1] = enc(req)
	res, code, msg = execCreatePSTBRecord(r.chainName, e.paths, e.j, params)
	if code != 0 {
		return nil, errors.New(msg)
	}
	return res.(map[string]any), nil
}

func (e *lkmsEnv) prepare(r lkmsRPC, params []json.RawMessage) (any, int, string) {
	var addr string
	var req lkmsSelectReq
	if len(params) != 2 || json.Unmarshal(params[0], &addr) != nil || decodeSignerOptions(params[1], &req) != nil {
		return nil, -8, `preparepstbgroup: expected "migration_address" {keys|inputs|records[,exclude,group_id,max_fee_koinu,confirm_fee,sign,max_inputs]}`
	}
	addr = strings.TrimSpace(addr)
	spk, err := chain.P2MRScriptFromAddress(e.net, addr)
	if err != nil {
		return nil, -5, "preparepstbgroup: migration_address: " + err.Error()
	}
	root, ok := p2mr.ParseScriptPubKey(spk)
	if !ok {
		return nil, -5, "preparepstbgroup: migration_address is not a P2MR address"
	}
	rootHex := hex.EncodeToString(root[:])
	var old *pstbrecords.GroupMeta
	if req.GroupID != "" {
		g, ok := e.groupByID(req.GroupID)
		if !ok || g.Cancelled {
			return nil, -8, "preparepstbgroup: unknown or cancelled group"
		}
		if g.MigrationRoot != rootHex {
			return nil, -8, "preparepstbgroup: the group uses another migration address"
		}
		old = &g
		req.Records = append(req.Records, g.Plans...)
		for _, x := range g.Excluded {
			if o, ok := lkms.ParseOutpoint(x.Outpoint); ok {
				req.Exclude = append(req.Exclude, lkmsExcludeItem{Txid: o.Txid, Vout: o.Vout, Reason: x.Reason})
			}
		}
		for _, k := range g.Keys {
			req.Keys = append(req.Keys, k.KeyID)
		}
		req.Keys = slices.DeleteFunc(req.Keys, func(s string) bool { return strings.HasPrefix(s, "addr:") })
	}
	keys, excl, err := e.resolveSelection(req)
	if err != nil {
		return nil, -8, "preparepstbgroup: " + err.Error()
	}
	// Existing records must pay this migration address and not overlap.
	var plans []*lkmsPlan
	seenOp := map[string]string{}
	for _, id := range req.Records {
		p := e.planByID(strings.ToLower(id))
		if p == nil || !p.valid || p.t0 == nil {
			return nil, -8, "preparepstbgroup: record " + id + " is missing or invalid"
		}
		if slices.ContainsFunc(plans, func(q *lkmsPlan) bool { return q.rec.C == p.rec.C }) {
			continue
		}
		if p.rec.MigrationRoot != rootHex {
			return nil, -8, "preparepstbgroup: record " + id + " pays another migration address"
		}
		for _, o := range p.outpoints {
			if other, dup := seenOp[o.String()]; dup {
				return nil, -8, fmt.Sprintf("preparepstbgroup: records %s and %s spend the same coin %s: pick one", other, p.rec.C, o)
			}
			seenOp[o.String()] = p.rec.C
		}
		plans = append(plans, p)
	}
	// Crash recovery: records this wallet signed for a group that was
	// never saved come back when they fit this call (same migration
	// address, every coin owned by the selected keys, still spendable).
	var recovered []string
	owned := map[[20]byte]bool{}
	for _, k := range keys {
		if !k.Unknown() {
			for _, h := range k.Hashes {
				owned[h] = true
			}
		}
	}
	var spentPending []string
	for _, id := range e.ls.PendingPlans() {
		p := e.planByID(id)
		if p != nil && p.valid && !p.unspent {
			// Its coins are gone: nothing to take back.
			spentPending = append(spentPending, id)
			continue
		}
		if p == nil || !p.valid || p.t0 == nil || p.rec.MigrationRoot != rootHex || e.cancelledPlans()[id] {
			continue
		}
		if slices.ContainsFunc(plans, func(q *lkmsPlan) bool { return q.rec.C == p.rec.C }) {
			continue
		}
		fits := true
		for _, o := range p.outpoints {
			ent, ok := e.paths.Utxo.Lookup(o.Txid, o.Vout)
			h, isP2PKH := lkms.P2PKHHash(ent.PkScript)
			if !ok || !isP2PKH || !owned[h] || seenOp[o.String()] != "" {
				fits = false
				break
			}
		}
		if !fits {
			continue
		}
		for _, o := range p.outpoints {
			seenOp[o.String()] = p.rec.C
		}
		plans = append(plans, p)
		recovered = append(recovered, p.rec.C)
	}
	if len(spentPending) > 0 {
		_ = e.ls.DropPendingPlans(spentPending)
	}
	f := e.facts(keys, false, excl)
	// Only the chosen records count as covering when planning new batches:
	// coins in other records get their own batch only if the user names
	// those records.
	chosen := map[string]bool{}
	for _, p := range plans {
		chosen[p.rec.C] = true
	}
	planFacts := f
	planFacts.Plans = nil
	for _, p := range f.Plans {
		if chosen[p.ID] {
			planFacts.Plans = append(planFacts.Plans, p)
		} else if p.Active {
			// A coin in another active record is not planned again.
			planFacts.Plans = append(planFacts.Plans, p)
		}
	}
	sel := lkms.SelectInputs(planFacts, f.Keys)
	pp, stateful, err := e.planParams(addr, req.MaxInputs)
	if err != nil {
		return nil, -8, "preparepstbgroup: " + err.Error()
	}
	planned, err := lkms.PlanBatches(lkms.Candidates(sel.Eligible, f.Keys), pp)
	if err != nil {
		return nil, -8, "preparepstbgroup: " + err.Error()
	}
	sign := req.Sign == nil || *req.Sign
	var unsigned []any
	if len(planned) > 0 && sign {
		for _, b := range planned {
			res, err := e.signBatch(r, b, f, addr)
			if err != nil {
				unsigned = append(unsigned, map[string]any{"batch": e.batchRequest(b, f, addr), "error": err.Error()})
				continue
			}
			e.plans = lkmsLoadPlans(e.paths, e.net, e.st)
			p := e.planByID(res["record"].(string))
			if p == nil {
				return nil, -4, "preparepstbgroup: record not saved"
			}
			if err := e.ls.AddPendingPlan(p.rec.C); err != nil {
				return nil, -4, "preparepstbgroup: " + err.Error()
			}
			lkmsCrashAt(e.net, "prepare_record_saved")
			plans = append(plans, p)
		}
	} else {
		for _, b := range planned {
			unsigned = append(unsigned, map[string]any{"batch": e.batchRequest(b, f, addr)})
		}
	}
	if len(unsigned) > 0 {
		var made []string
		for _, p := range plans {
			made = append(made, p.rec.C)
		}
		return map[string]any{"complete": false, "records": made, "unsigned_batches": unsigned,
			"next": "sign each batch with createpstbrecord (external signer), then call preparepstbgroup again with all records"}, 0, ""
	}
	if len(plans) == 0 {
		return nil, -8, "preparepstbgroup: no coins to migrate"
	}
	sort.Slice(plans, func(i, j int) bool { return plans[i].rec.C < plans[j].rec.C })
	meta := pstbrecords.GroupMeta{GroupIDForm: pstbrecords.GroupIDForm, MigrationAddress: addr, MigrationRoot: rootHex, Stateful: stateful,
		CreatedHeight: e.tip(), UserMaxFee: req.MaxFee, ConfirmFee: req.ConfirmFee, KnownCoins: []string{}}
	if old != nil {
		meta.AutoRelease, meta.UserMaxFee, meta.ConfirmFee = old.AutoRelease, max(req.MaxFee, old.UserMaxFee), req.ConfirmFee || old.ConfirmFee
	}
	var all []string
	for _, p := range plans {
		ops := sortedOutpointStrings(p.outpoints)
		all = append(all, ops...)
		var legacy int64
		for _, o := range p.outpoints {
			if ent, ok := e.paths.Utxo.Lookup(o.Txid, o.Vout); ok {
				legacy += ent.Value
			}
		}
		sum := sha256Hex([]byte(strings.Join(ops, "\n")))
		meta.Plans = append(meta.Plans, p.rec.C)
		meta.Batches = append(meta.Batches, pstbrecords.GroupBatch{BatchID: sum[:16], PlanID: p.rec.C, Outpoints: ops, LegacyTotal: legacy, OutputValue: p.t0.Vout[0].Value, Status: lkms.BatchAwaitingFunding})
		meta.TotalAmount += legacy
	}
	gid, err := pstbrecords.GroupID(all, rootHex)
	if err != nil {
		return nil, -8, "preparepstbgroup: " + err.Error()
	}
	meta.GroupID = gid
	f = e.facts(keys, false, excl)
	for _, c := range f.Coins {
		meta.KnownCoins = append(meta.KnownCoins, c.String())
	}
	sort.Strings(meta.KnownCoins)
	for _, k := range f.Keys {
		meta.Keys = append(meta.Keys, pstbrecords.GroupKey{KeyID: k.ID, Addresses: k.Addresses(e.params.PubkeyHashAddrID)})
	}
	for o, reason := range excl {
		meta.Excluded = append(meta.Excluded, pstbrecords.Exclusion{Outpoint: o.String(), Reason: reason})
	}
	sort.Slice(meta.Excluded, func(i, j int) bool { return meta.Excluded[i].Outpoint < meta.Excluded[j].Outpoint })
	if existing, ok := e.ls.Group(meta.GroupID); ok && !existing.Cancelled && old == nil {
		return nil, -8, "preparepstbgroup: this group already exists: " + meta.GroupID
	}
	var saveErr error
	if old != nil && old.GroupID != meta.GroupID {
		saveErr = e.ls.ReplaceGroup(old.GroupID, meta)
	} else {
		saveErr = e.ls.PutGroup(meta)
	}
	if saveErr != nil {
		return nil, -4, "preparepstbgroup: " + saveErr.Error()
	}
	gs := e.groupState(meta, true)
	out := e.groupView(gs)
	out["complete"] = true
	if old != nil {
		out["replaces"] = old.GroupID
	}
	if len(recovered) > 0 {
		out["recovered_records"] = recovered
	}
	return out, 0, ""
}

func (e *lkmsEnv) cancel(g pstbrecords.GroupMeta) (any, int, string) {
	gs := e.groupState(g, false)
	released := []string{}
	for i, b := range g.Batches {
		if b.Released || gs.states[i].SweepBroadcast || gs.states[i].SweepConfirmed {
			released = append(released, b.SweepTxid)
		}
	}
	g.Cancelled, g.AutoRelease = true, false
	g.GroupStatus = lkms.GroupCancelled
	if err := e.ls.PutGroup(g); err != nil {
		return nil, -4, "cancelpstbgroup: " + err.Error()
	}
	// Remove only this group's plan references. A plan that another
	// active group still uses keeps its lock.
	var drop []string
	for _, p := range g.Plans {
		inOther := false
		for _, o := range e.ls.Groups() {
			if o.GroupID != g.GroupID && !o.Cancelled && slices.Contains(o.Plans, p) {
				inOther = true
			}
		}
		if !inOther {
			drop = append(drop, p)
		}
	}
	if err := e.ls.ReleasePlans(drop); err != nil {
		return nil, -4, "cancelpstbgroup: " + err.Error()
	}
	out := map[string]any{"group_id": g.GroupID, "cancelled": true, "released_plan_locks": drop, "broadcast_sweeps": released,
		"note": "Cancelling cannot retract a broadcast sweep. Unused fundings can be refunded with createpstbrefund after the refund delay."}
	return out, 0, ""
}

type lkmsReleaseOpts struct {
	DryRun          bool  `json:"dry_run"`
	Auto            bool  `json:"auto"`
	AllowIncomplete bool  `json:"allow_incomplete"`
	ConfirmFee      bool  `json:"confirm_fee"`
	MaxFee          int64 `json:"max_fee_koinu"`
	// Funding picks a funding per batch: batch_id or plan_id -> "txid:vout".
	Funding map[string]string `json:"funding"`
}

func (e *lkmsEnv) releaseRPC(r lkmsRPC, params []json.RawMessage) (any, int, string) {
	var id string
	var opts lkmsReleaseOpts
	if len(params) < 1 || len(params) > 2 || json.Unmarshal(params[0], &id) != nil || (len(params) == 2 && string(bytes.TrimSpace(params[1])) != "null" && decodeSignerOptions(params[1], &opts) != nil) {
		return nil, -8, "releasepstbgroup: expected group_id ( {dry_run,auto,allow_incomplete,confirm_fee,max_fee_koinu,funding} )"
	}
	g, ok := e.groupByID(id)
	if !ok {
		return nil, -8, "releasepstbgroup: unknown group"
	}
	if g.Cancelled {
		return nil, -8, "releasepstbgroup: the group is cancelled"
	}
	changed := false
	if opts.ConfirmFee && !g.ConfirmFee {
		g.ConfirmFee, changed = true, true
	}
	if opts.MaxFee > 0 && opts.MaxFee != g.UserMaxFee {
		g.UserMaxFee, changed = opts.MaxFee, true
	}
	if opts.Auto && !opts.DryRun && !g.AutoRelease {
		g.AutoRelease, changed = true, true
	}
	for key, fund := range opts.Funding {
		o, ok := lkms.ParseOutpoint(strings.ToLower(fund))
		if !ok {
			return nil, -8, "releasepstbgroup: funding must be \"txid:vout\""
		}
		hit := false
		for i := range g.Batches {
			if g.Batches[i].BatchID == key || g.Batches[i].PlanID == strings.ToLower(key) {
				g.Batches[i].ChosenFunding, changed, hit = o.String(), true, true
			}
		}
		if !hit {
			return nil, -8, "releasepstbgroup: no batch " + key
		}
	}
	if changed {
		if err := e.ls.PutGroup(g); err != nil {
			return nil, -4, "releasepstbgroup: " + err.Error()
		}
	}
	e.scanFundings(g.Plans)
	gs := e.groupState(g, true)
	if opts.Auto && !opts.DryRun {
		out := e.groupView(gs)
		out["auto_release"] = true
		out["note"] = "The wallet releases the group when every check passes. Broadcasting must be enabled."
		return out, 0, ""
	}
	res, err := e.release(r, gs, opts.DryRun, opts.AllowIncomplete)
	if err != nil {
		return nil, -8, "releasepstbgroup: " + err.Error()
	}
	return res, 0, ""
}

// release runs preflight and the coordinated broadcast. Every sweep is
// signed and saved before the first one is sent. On a first release a
// single failure stops the whole group; after a partial release (keys
// already shown) each remaining ready batch goes out on its own.
func (e *lkmsEnv) release(r lkmsRPC, gs *lkmsGroupState, dryRun, allowIncomplete bool) (map[string]any, error) {
	idx := gs.ready.Releasable
	override, resend := false, false
	if len(idx) == 0 && allowIncomplete {
		// Only coverage blocks: the user accepts the risk, and it is
		// reported as an override.
		onlyCoverage := len(gs.ready.BlockingReasons) > 0
		for _, reason := range gs.ready.BlockingReasons {
			switch reason {
			case lkms.BlockCoverageIncompl, lkms.BlockCoverageUnknown, lkms.BlockPubKeyUnknown:
			default:
				onlyCoverage = false
			}
		}
		if onlyCoverage {
			for i, b := range gs.ready.Batches {
				if b.Ready {
					idx = append(idx, i)
				}
			}
			override = len(idx) > 0
		}
	}
	resendOK := gs.ready.GroupStatus == lkms.GroupReorgPending
	for _, reason := range gs.ready.BlockingReasons {
		switch reason {
		case lkms.BlockReorgPending, lkms.BlockCoverageIncompl, lkms.BlockCoverageUnknown, lkms.BlockPubKeyUnknown, lkms.BlockSigning:
			// The keys are already shown, so coverage no longer decides,
			// and nothing is signed again.
		default:
			resendOK = false
		}
	}
	if len(idx) == 0 && resendOK {
		// A released sweep fell out of the chain and every other check
		// passes: send the same saved bytes again. Nothing new is shown.
		for i, b := range gs.ready.Batches {
			if b.Status == lkms.BatchReorgPending && gs.meta.Batches[i].SweepHex != "" {
				idx = append(idx, i)
			}
		}
		resend = len(idx) > 0
	}
	if len(idx) == 0 {
		return nil, fmt.Errorf("group %s is %s, blocked by: %s", gs.meta.GroupID, gs.ready.GroupStatus, strings.Join(gs.ready.BlockingReasons, ", "))
	}
	first := gs.ready.GroupStatus == lkms.GroupReady && !resend
	tipHash := ""
	if e.j != nil {
		tipHash, _ = e.j.BestBlockHashHex()
	}
	tipHeight := e.tip()
	meta := gs.meta
	type item struct {
		i   int
		tx  *wire.Tx
		raw string
		err string
	}
	var items []item
	for _, i := range idx {
		b := &meta.Batches[i]
		bs := gs.states[i]
		ch := gs.ready.Batches[i].Chosen
		p := gs.plans[i]
		it := item{i: i}
		if resend {
			raw, _ := hex.DecodeString(b.SweepHex)
			if tx, err := wire.DeserializeTx(raw); err == nil {
				it.tx, it.raw = tx, b.SweepHex
			} else {
				it.err = "invalid saved sweep"
			}
			items = append(items, it)
			continue
		}
		if ch < 0 || p == nil {
			it.err = "no chosen funding"
			items = append(items, it)
			continue
		}
		fund := fmt.Sprintf("%s:%d", bs.Fundings[ch].Txid, bs.Fundings[ch].Vout)
		if b.SweepHex == "" || b.Funding != fund {
			// Sign now with the wallet migration key (the saved release
			// signature is reused for the same funding).
			var pubs []string
			var inputs []pstbInputRef
			for _, in := range p.t0.Vin {
				inputs = append(inputs, pstbInputRef{Txid: txidToRPC(in.PrevHash), Vout: in.PrevIdx})
				if pub, ok := lkmsRevealedKey(in.Script); ok {
					h := hex.EncodeToString(pub)
					if !slices.Contains(pubs, h) {
						pubs = append(pubs, h)
					}
				}
			}
			enc := func(x any) json.RawMessage { v, _ := json.Marshal(x); return v }
			anchor := map[string]any{"txid": bs.Fundings[ch].Txid, "vout": bs.Fundings[ch].Vout, "record": p.rec.C, "pq_key": p.rec.PQKey}
			sweepParams := []json.RawMessage{enc(inputs), enc(map[string]any{"pubkeys": pubs}), enc(anchor)}
			if gs.signer != nil && gs.signer.State != nil && gs.signer.State.Remaining() == 0 {
				// Every batch was sized for a stateless signature.
				sweepParams = append(sweepParams, enc(map[string]any{"stateless": true}))
			}
			res, code, msg := execCreatePSTBSweep(r.chainName, e.paths, e.j, sweepParams)
			if code != 0 {
				it.err = msg
				items = append(items, it)
				continue
			}
			m := res.(map[string]any)
			b.SweepHex, b.SweepTxid, b.Funding = m["hex"].(string), m["txid"].(string), fund
			if fee, ok := m["fee_koinu"].(int64); ok {
				b.EstFee = fee
			}
		}
		raw, _ := hex.DecodeString(b.SweepHex)
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			it.err = "invalid saved sweep"
			items = append(items, it)
			continue
		}
		// Fee safety on the actual signed sweep.
		fc := lkms.CheckFee(lkms.FeeInput{LegacyTotal: b.LegacyTotal, Funding: bs.Fundings[ch].Amount, Output: b.OutputValue, VSize: consensus.TxPolicySize(tx),
			RelayPerKB: localMinRelayFeeFromPaths(e.paths), WalletMaxFee: e.walletMaxFee(), UserMaxFee: meta.UserMaxFee, Confirmed: meta.ConfirmFee})
		if !fc.OK {
			it.err = fc.Reason
		}
		it.tx, it.raw = tx, b.SweepHex
		items = append(items, it)
	}
	// Persist every signed sweep before anything is sent.
	if err := e.ls.PutGroup(meta); err != nil {
		return nil, fmt.Errorf("cannot save the signed sweeps: %v", err)
	}
	if !dryRun {
		lkmsCrashAt(e.net, "release_sweeps_saved")
	}
	// Preflight with the node's own mempool acceptance test.
	adm := newMempoolAdmission(r.pool, r.ix, r.blocks, e.j, e.paths, e.net)
	for k := range items {
		it := &items[k]
		if it.err != "" || it.tx == nil {
			continue
		}
		id := txidToRPC(it.tx.TxHash())
		if txConfirmed(r.ix, id) || (r.pool != nil && r.pool.ContainsTxID(id)) {
			continue
		}
		if r.pool == nil {
			it.err = "mempool not available"
			continue
		}
		if err := consensus.CheckMempoolTxAdmission(it.tx, adm); err != nil {
			it.err = "preflight: " + err.Error()
		}
	}
	rows := []any{}
	failed := false
	for _, it := range items {
		if it.err != "" {
			failed = true
		}
	}
	report := func(sent map[int]string) map[string]any {
		for _, it := range items {
			b := meta.Batches[it.i]
			row := map[string]any{"batch_id": b.BatchID, "plan_id": b.PlanID, "sweep_txid": b.SweepTxid, "preflight_ok": it.err == ""}
			if it.err != "" {
				row["error"] = it.err
			}
			if s, ok := sent[it.i]; ok {
				row["broadcast"] = s == ""
				if s != "" {
					row["broadcast_error"] = s
				}
			}
			rows = append(rows, row)
		}
		return map[string]any{"group_id": meta.GroupID, "dry_run": dryRun, "override": override, "resend": resend, "batches": rows}
	}
	if dryRun {
		out := report(nil)
		out["would_broadcast"] = !failed || !first
		return out, nil
	}
	if first && failed {
		out := report(nil)
		out["broadcast"] = false
		out["reason"] = "preflight failed for a batch: nothing was sent, so no legacy key was shown"
		return out, nil
	}
	if cur := e.tip(); cur != tipHeight {
		return nil, errors.New("the tip changed during preflight: try again")
	}
	if e.j != nil {
		if h, _ := e.j.BestBlockHashHex(); h != tipHash {
			return nil, errors.New("the tip changed during preflight: try again")
		}
	}
	sent := map[int]string{}
	for _, it := range items {
		if it.err != "" {
			continue
		}
		id := txidToRPC(it.tx.TxHash())
		if txConfirmed(r.ix, id) || (r.pool != nil && r.pool.ContainsTxID(id)) {
			meta.Batches[it.i].Released = true
			sent[it.i] = ""
			continue
		}
		rawParam, _ := json.Marshal(it.raw)
		_, code, msg := execSendRawTransaction(r.pool, r.ix, r.blocks, e.j, e.paths, []json.RawMessage{rawParam}, r.relay, false, e.net)
		if code != 0 {
			sent[it.i] = msg
			meta.Batches[it.i].Error = msg
			continue
		}
		sent[it.i] = ""
		meta.Batches[it.i].Released, meta.Batches[it.i].Error = true, ""
	}
	if err := e.ls.PutGroup(meta); err != nil {
		return nil, fmt.Errorf("sweeps sent but the state was not saved: %v", err)
	}
	out := report(sent)
	out["broadcast"] = true
	return out, nil
}

// lkmsAutoRelease is run by the scheduler for groups with auto release.
func lkmsAutoRelease(net chain.Network, paths *DataPaths, j HeaderJournal, pool *mempool.Pool, blocks *store.RawBlockStore, ix *store.TxIndex, relay func([]byte) error) map[string]string {
	states := map[string]string{}
	ls, err := pstbrecords.OpenLKMS(paths.ChainDataDir)
	if err != nil {
		return states
	}
	var auto []pstbrecords.GroupMeta
	for _, g := range ls.Groups() {
		if g.AutoRelease && !g.Cancelled && g.GroupStatus != lkms.GroupCompleted {
			auto = append(auto, g)
		}
	}
	if len(auto) == 0 {
		return states
	}
	lkmsGroupMu.Lock()
	defer lkmsGroupMu.Unlock()
	e, err := newLKMSEnv(net, paths, j, pool, ix)
	if err != nil {
		return states
	}
	r := lkmsRPC{chainName: net.Slug(), paths: paths, j: j, pool: pool, ix: ix, blocks: blocks, relay: relay}
	for _, g := range auto {
		e.scanFundings(g.Plans)
		gs := e.groupState(g, true)
		if len(gs.ready.Releasable) == 0 {
			states[g.GroupID] = gs.ready.GroupStatus
			continue
		}
		if _, err := e.release(r, gs, false, false); err != nil {
			states[g.GroupID] = "blocked: " + err.Error()
		} else {
			states[g.GroupID] = "submitted"
		}
	}
	return states
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// lkmsCrashAt kills this process at a named point, for the regtest crash
// tests only (DOGEGO_LKMS_CRASH_AT). It does nothing on other chains.
func lkmsCrashAt(net chain.Network, point string) {
	if net != chain.Regtest || os.Getenv("DOGEGO_LKMS_CRASH_AT") != point {
		return
	}
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Kill()
	}
	os.Exit(137)
}
