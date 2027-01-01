// SPDX-License-Identifier: MIT
package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/p2mrkeys"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// multiEnv is an in-memory chain for the wallet side of DIP-PSTB with
// one migration key and many commitments. P2MR at 98, preparation at 99,
// mandatory migration at 110, N = 10.
type multiEnv struct {
	t     *testing.T
	u     *store.UtxoCache
	paths *DataPaths
	keys  map[string]*secp256k1.PrivateKey // pubkey hex
	next  byte
}

func newMultiEnv(t *testing.T) *multiEnv {
	t.Helper()
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	net := chain.Regtest
	hc, hs := consensus.PSTBCommitHeight(net), consensus.PSTBActivationHeight(net)
	hp := consensus.P2MRActivationHeight(net)
	t.Cleanup(func() {
		consensus.SetRegtestPSTBHeights(consensus.NoActivationHeight, consensus.NoActivationHeight)
		consensus.SetRegtestP2MRHeight(hp)
		consensus.SetRegtestPSTBHeights(hc, hs)
	})
	if err := consensus.SetRegtestP2MRHeight(98); err != nil {
		t.Fatal(err)
	}
	if err := consensus.SetRegtestPSTBHeights(99, 110); err != nil {
		t.Fatal(err)
	}
	u := store.NewUtxoCache()
	u.SetTipHeightForTest(105)
	return &multiEnv{t: t, u: u, paths: &DataPaths{ChainDataDir: t.TempDir(), ChainName: "regtest", Utxo: u}, keys: map[string]*secp256k1.PrivateKey{}, next: 1}
}

func (e *multiEnv) enc(x any) json.RawMessage {
	b, err := json.Marshal(x)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// coin adds one P2PKH coin of a new legacy key (or of key, if given).
func (e *multiEnv) coin(key *secp256k1.PrivateKey, value int64) (pstbInputRef, *secp256k1.PrivateKey) {
	e.t.Helper()
	if key == nil {
		key = secp256k1.PrivKeyFromBytes([]byte{0x40, e.next})
	}
	pub := key.PubKey().SerializeCompressed()
	e.keys[hex.EncodeToString(pub)] = key
	txid := [32]byte{0xc0, e.next}
	e.next++
	script := append(append([]byte{0x76, 0xa9, 20}, chain.Hash160(pub)...), 0x88, 0xac)
	e.u.AddUtxoForTest([36]byte(pstb.Outpoint(txid, 0)), store.UtxoEntry{Value: value, Height: 3, PkScript: script})
	return pstbInputRef{Txid: txidToRPC(txid)}, key
}

func (e *multiEnv) pubs(keys ...*secp256k1.PrivateKey) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range keys {
		h := hex.EncodeToString(k.PubKey().SerializeCompressed())
		if !seen[h] {
			out = append(out, h)
			seen[h] = true
		}
	}
	return out
}

func (e *multiEnv) walletKey(policy string, stateful bool) string {
	e.t.Helper()
	s, err := p2mrkeys.Open(e.paths.ChainDataDir)
	if err != nil {
		e.t.Fatal(err)
	}
	ent, err := s.New(policy, stateful, "")
	if err != nil {
		e.t.Fatal(err)
	}
	root, _ := hex.DecodeString(ent.Root)
	return chain.WitnessAddressFromScript(chain.Regtest, p2mr.ScriptPubKey([32]byte(root)))
}

// position returns the next stateful position saved for addr.
func (e *multiEnv) position(addr string) uint64 {
	e.t.Helper()
	spk, err := chain.P2MRScriptFromAddress(chain.Regtest, addr)
	if err != nil {
		e.t.Fatal(err)
	}
	root, _ := p2mr.ParseScriptPubKey(spk)
	s, _ := p2mrkeys.Open(e.paths.ChainDataDir)
	ent, ok := s.Lookup(root)
	if !ok {
		e.t.Fatal("key not in wallet")
	}
	return ent.Keys[0].Next
}

func (e *multiEnv) tryRecord(inputs []pstbInputRef, addr string, output int64, extra map[string]any) (map[string]any, int, string) {
	e.t.Helper()
	var keys []*secp256k1.PrivateKey
	for _, in := range inputs {
		prev, _ := decodeRPCPrevHashHex(in.Txid)
		ent, ok := e.u.LookupOutpoint(prev, in.Vout)
		if !ok {
			e.t.Fatal("unknown coin")
		}
		for pub, k := range e.keys {
			b, _ := hex.DecodeString(pub)
			if string(chain.Hash160(b)) == string(ent.PkScript[3:23]) {
				keys = append(keys, k)
			}
		}
	}
	req := map[string]any{"pubkeys": e.pubs(keys...)}
	if output != 0 {
		req["output_koinu"] = output
	}
	for k, v := range extra {
		req[k] = v
	}
	params := []json.RawMessage{e.enc(inputs), nil, e.enc(addr)}
	params[1] = e.enc(req)
	res, code, msg := execCreatePSTBRecord("regtest", e.paths, nil, params)
	if code != 0 {
		return nil, code, msg
	}
	plan := res.(map[string]any)
	var sigs []string
	for i, d := range plan["ecdsa_digests"].([]string) {
		pub := plan["prevouts"].([]map[string]any)[i]["pubkey"].(string)
		h, _ := hex.DecodeString(d)
		sigs = append(sigs, hex.EncodeToString(ecdsa.Sign(e.keys[pub], h).Serialize()))
	}
	req["ecdsa_signatures"] = sigs
	params[1] = e.enc(req)
	res, code, msg = execCreatePSTBRecord("regtest", e.paths, nil, params)
	if code != 0 {
		return nil, code, msg
	}
	return res.(map[string]any), 0, ""
}

func (e *multiEnv) record(inputs []pstbInputRef, addr string, output int64) map[string]any {
	e.t.Helper()
	rec, code, msg := e.tryRecord(inputs, addr, output, nil)
	if code != 0 {
		e.t.Fatalf("createpstbrecord: %d %s", code, msg)
	}
	return rec
}

// fund adds a commitment output for rec at height and returns its anchor.
func (e *multiEnv) fund(rec map[string]any, value, height int64) map[string]any {
	e.t.Helper()
	txid := [32]byte{0xf0, e.next}
	e.next++
	spk, _ := hex.DecodeString(rec["scriptPubKey"].(string))
	e.u.AddUtxoForTest([36]byte(pstb.Outpoint(txid, 1)), store.UtxoEntry{Value: value, Height: height, PkScript: spk})
	return map[string]any{"txid": txidToRPC(txid), "vout": 1, "record": rec["record"]}
}

func (e *multiEnv) trySweep(inputs []pstbInputRef, pubs []string, anchor map[string]any, opts map[string]any) (map[string]any, int, string) {
	params := []json.RawMessage{e.enc(inputs), e.enc(map[string]any{"pubkeys": pubs}), e.enc(anchor)}
	if opts != nil {
		params = append(params, e.enc(opts))
	}
	res, code, msg := execCreatePSTBSweep("regtest", e.paths, nil, params)
	if code != 0 {
		return nil, code, msg
	}
	return res.(map[string]any), 0, ""
}

func (e *multiEnv) sweep(inputs []pstbInputRef, pubs []string, anchor map[string]any, opts map[string]any) map[string]any {
	e.t.Helper()
	res, code, msg := e.trySweep(inputs, pubs, anchor, opts)
	if code != 0 {
		e.t.Fatalf("createpstbsweep: %d %s", code, msg)
	}
	return res
}

func (e *multiEnv) tx(h any) *wire.Tx {
	e.t.Helper()
	b, err := hex.DecodeString(h.(string))
	if err != nil {
		e.t.Fatal(err)
	}
	tx, err := wire.DeserializeTx(b)
	if err != nil {
		e.t.Fatal(err)
	}
	return tx
}

// verify runs the consensus script checks for tx at the next height.
func (e *multiEnv) verify(tx *wire.Tx) error {
	flags := consensus.ScriptVerifyPSTB | consensus.ScriptVerifyP2MR | consensus.ScriptVerifyWitness
	h := e.u.TipHeight() + 1
	view := consensus.UtxoPrevOutView{Source: e.u}
	if err := consensus.CheckTxInputsAtHeight(tx, view, h, chain.Regtest); err != nil {
		return err
	}
	return consensus.VerifyScriptFlagsEnv(tx, view, flags, chain.Regtest, &consensus.PSTBEnv{Height: h})
}

// confirm spends the inputs of tx in the UTXO view, as a block would.
func (e *multiEnv) confirm(tx *wire.Tx) {
	for _, in := range tx.Vin {
		if !e.u.RemoveSpentOutpoint(in.PrevHash, in.PrevIdx) {
			e.t.Fatal("input already spent")
		}
	}
}

func (e *multiEnv) list() []map[string]any {
	e.t.Helper()
	res, code, msg := execListPSTBRecords("regtest", e.paths, nil, nil, nil)
	if code != 0 {
		e.t.Fatal(msg)
	}
	var out []map[string]any
	for _, r := range res.([]interface{}) {
		out = append(out, r.(map[string]interface{}))
	}
	return out
}

func (e *multiEnv) funding(record any, anchor map[string]any) map[string]any {
	e.t.Helper()
	for _, r := range e.list() {
		if r["record"] != record {
			continue
		}
		for _, f := range r["fundings"].([]interface{}) {
			f := f.(map[string]interface{})
			if f["txid"] == anchor["txid"] && f["vout"] == uint32(anchor["vout"].(int)) {
				return f
			}
		}
	}
	e.t.Fatalf("funding %v of %v not listed", anchor, record)
	return nil
}

func (e *multiEnv) recordRow(record any) map[string]any {
	for _, r := range e.list() {
		if r["record"] == record {
			return r
		}
	}
	e.t.Fatalf("record %v not listed", record)
	return nil
}

func (e *multiEnv) refund(anchor map[string]any, fee int64) (map[string]any, int, string) {
	res, code, msg := execCreatePSTBRefund("regtest", e.paths, []json.RawMessage{e.enc(anchor), e.enc(fee)})
	if code != 0 {
		return nil, code, msg
	}
	return res.(map[string]any), 0, ""
}

func releaseSig(tx *wire.Tx) []byte { return tx.Vin[len(tx.Vin)-1].Witness[0] }

// TestPSTBMultiCommitments covers one migration key with many commitments:
// the same template funded twice, other templates with the same output
// value, other coin sets and overlapping coin sets.
func TestPSTBMultiCommitments(t *testing.T) {
	for _, stateful := range []bool{true, false} {
		t.Run(fmt.Sprintf("stateful=%v", stateful), func(t *testing.T) { testPSTBMulti(t, stateful) })
	}
}

func testPSTBMulti(t *testing.T, stateful bool) {
	e := newMultiEnv(t)
	addr := e.walletKey("B", stateful)
	a, ka := e.coin(nil, 100*1e8)
	b, kb := e.coin(nil, 50*1e8)
	c, kc := e.coin(nil, 50*1e8)
	d, kd := e.coin(nil, 100*1e8)
	e.u.SetTipHeightForTest(105)

	// Same key, same coins, same template: the same record C.
	r1 := e.record([]pstbInputRef{a}, addr, 0)
	again := e.record([]pstbInputRef{a}, addr, 0)
	if r1["record"] != again["record"] || r1["migration_stateful"] != stateful {
		t.Fatalf("same template gave another record: %v %v", r1, again)
	}
	// Same key, same coins, another template (output value).
	r2 := e.record([]pstbInputRef{a}, addr, 100*1e8-1000)
	// Same key, other coins, same output value as r1 (100 DOGE).
	r3 := e.record([]pstbInputRef{d}, addr, 0)
	// Same key, overlapping coin sets with another value.
	r4 := e.record([]pstbInputRef{b, c}, addr, 0)
	r5 := e.record([]pstbInputRef{c, d}, addr, 150*1e8-7)
	seen := map[any]bool{}
	for _, r := range []map[string]any{r1, r2, r3, r4, r5} {
		if seen[r["record"]] {
			t.Fatal("two templates share a record")
		}
		seen[r["record"]] = true
		if r["pq_key"] != r1["pq_key"] || r["funding_address"] == r1["funding_address"] && r["record"] != r1["record"] {
			t.Fatal("migration key or funding address")
		}
	}
	if r1["output_koinu"] != r3["output_koinu"] {
		t.Fatal("expected the same output value for different coins")
	}

	// Same template, several fundings: other amounts and heights.
	f1 := e.fund(r1, 1e6, 111)
	f2 := e.fund(r1, 3e6, 115)
	f3 := e.fund(r2, 2e6, 111)
	f4 := e.fund(r3, 1e6, 111)
	f5 := e.fund(r4, 1e6, 112)
	f6 := e.fund(r5, 3e6, 112)
	e.u.SetTipHeightForTest(120) // next 121: f1, f3, f4 mature
	if _, code, msg := e.trySweep([]pstbInputRef{a}, e.pubs(ka), f2, nil); code == 0 || !strings.Contains(msg, "immature until height 125") {
		t.Fatalf("f2 is funded later and matures later: %d %s", code, msg)
	}
	if got := e.funding(r1["record"], f2); got["status"] != "waiting: sweep from height 125" || got["maturity_height"] != int64(125) || got["refund_height"] != int64(415) {
		t.Fatalf("f2 row %v", got)
	}
	if got := e.funding(r1["record"], f1); got["status"] != "ready" || got["amount"] != int64(1e6) || got["confirmation_height"] != int64(111) ||
		got["maturity_height"] != int64(121) || got["refund_height"] != int64(411) || got["can_sweep"] != true || got["can_refund"] != false {
		t.Fatalf("f1 row %v", got)
	}
	e.u.SetTipHeightForTest(125)
	var before uint64
	if stateful {
		before = e.position(addr)
	}
	s1 := e.sweep([]pstbInputRef{a}, e.pubs(ka), f1, nil)
	s2 := e.sweep([]pstbInputRef{a}, e.pubs(ka), f2, nil)
	s3 := e.sweep([]pstbInputRef{a}, e.pubs(ka), f3, nil)
	s4 := e.sweep([]pstbInputRef{d}, e.pubs(kd), f4, nil)
	mode := "stateless"
	if stateful {
		mode = "stateful"
		if got := e.position(addr); got != before+4 {
			t.Fatalf("4 sweeps used positions %d..%d", before, got)
		}
	}
	sweeps := []map[string]any{s1, s2, s3, s4}
	sigs := map[string]bool{}
	for i, s := range sweeps {
		if s["signature"] != mode || s["reused_signature"] != false {
			t.Fatalf("sweep %d: %v %v", i, s["signature"], s["reused_signature"])
		}
		tx := e.tx(s["hex"])
		if err := e.verify(tx); err != nil {
			t.Fatalf("sweep %d: %v", i, err)
		}
		if sigs[string(releaseSig(tx))] {
			t.Fatal("two sweeps share one release signature")
		}
		sigs[string(releaseSig(tx))] = true
	}
	// The same coins under one template, two fundings: the txids differ
	// only by the commitment input, and each has its own fee.
	if s1["txid"] == s2["txid"] || s1["fee_koinu"] != int64(1e6) || s2["fee_koinu"] != int64(3e6) || s3["fee_koinu"] != int64(2e6+1000) {
		t.Fatal("fees", s1["fee_koinu"], s2["fee_koinu"], s3["fee_koinu"])
	}

	// Asking again for a funding returns the saved signature: no new
	// position, identical bytes.
	var mid uint64
	if stateful {
		mid = e.position(addr)
	}
	if re := e.sweep([]pstbInputRef{a}, e.pubs(ka), f1, nil); re["hex"] != s1["hex"] || re["reused_signature"] != true {
		t.Fatal("repeat sweep was signed again")
	}
	if stateful && e.position(addr) != mid {
		t.Fatal("repeat sweep used a position")
	}
	if !stateful {
		// The stateless option never reuses a stateful signature, and a
		// stateless one can always be sent again.
		if re := e.sweep([]pstbInputRef{a}, e.pubs(ka), f1, map[string]any{"stateless": true}); re["hex"] != s1["hex"] {
			t.Fatal("stateless repeat")
		}
	}

	// Signature substitution: a release signature for one commitment
	// (or one funding of the same commitment) fails for any other.
	for _, pair := range [][2]int{{0, 1}, {1, 0}, {0, 2}, {2, 3}, {3, 0}} {
		bad := e.tx(sweeps[pair[1]]["hex"])
		bad.Vin[len(bad.Vin)-1].Witness[0] = releaseSig(e.tx(sweeps[pair[0]]["hex"]))
		if err := e.verify(bad); err == nil {
			t.Fatalf("release signature of sweep %d accepted for sweep %d", pair[0], pair[1])
		}
	}
	// Merge attack: two templates of the same key and output value (r1 on
	// coin a, r3 on coin d). Put both signed legacy inputs in one sweep
	// with one output. Neither record nor release signature fits.
	t1, t3 := e.tx(s1["hex"]), e.tx(s4["hex"])
	for _, anchor := range []*wire.Tx{t1, t3} {
		merged := &wire.Tx{Version: 2, LockTime: t1.LockTime, Vout: t1.Vout}
		merged.Vin = []wire.TxIn{t1.Vin[0], t3.Vin[0], anchor.Vin[1]}
		if err := e.verify(merged); err == nil {
			t.Fatal("merged legacy inputs accepted")
		}
	}

	// Confirm s1. It spends coin a, so every other funding of r1 and r2
	// loses its sweep but keeps its refund.
	e.confirm(t1)
	if _, code, _ := e.trySweep([]pstbInputRef{a}, e.pubs(ka), f2, nil); code == 0 {
		t.Fatal("sweep of spent coins")
	}
	if e.verify(e.tx(s2["hex"])) == nil || e.verify(e.tx(s3["hex"])) == nil {
		t.Fatal("conflicting sweep still valid")
	}
	if e.verify(e.tx(s4["hex"])) != nil {
		t.Fatal("independent sweep lost")
	}
	if row := e.recordRow(r2["record"]); row["status"] != "legacy_spent" || row["legacy_unspent"] != 0 {
		t.Fatalf("r2 row %v", row)
	}
	if got := e.funding(r1["record"], f1); got["status"] != "spent" || got["sweep_txid"] != s1["txid"] {
		t.Fatalf("f1 after sweep %v", got)
	}
	if got := e.funding(r1["record"], f2); got["status"] != "waiting: refund from height 415" || got["can_sweep"] != false {
		t.Fatalf("f2 after sweep %v", got)
	}
	// Overlap: r4 is b,c and r5 is c,d. Sweeping r4 spends c, so r5 is
	// partly spent. Its funding stays refundable.
	s5 := e.sweep([]pstbInputRef{b, c}, e.pubs(kb, kc), f5, nil)
	e.confirm(e.tx(s5["hex"]))
	if row := e.recordRow(r5["record"]); row["status"] != "legacy_partly_spent" || row["legacy_unspent"] != 1 || row["legacy_inputs"] != 2 {
		t.Fatalf("r5 row %v", row)
	}
	if _, code, _ := e.trySweep([]pstbInputRef{c, d}, e.pubs(kc, kd), f6, nil); code == 0 {
		t.Fatal("sweep of partly spent set")
	}

	// Independent refunds: f2 at 415, f3 and f6 at 411 and 412.
	e.u.SetTipHeightForTest(409)
	for _, f := range []map[string]any{f2, f3, f6} {
		if _, code, _ := e.refund(f, 200000); code == 0 {
			t.Fatal("early refund")
		}
	}
	e.u.SetTipHeightForTest(410)
	if _, code, msg := e.refund(f3, 200000); code != 0 {
		t.Fatal(msg)
	}
	if _, code, _ := e.refund(f6, 200000); code == 0 {
		t.Fatal("f6 refund at 412 only")
	}
	if got := e.funding(r1["record"], f2); got["can_refund"] != false {
		t.Fatal("f2 refundable early")
	}
	e.u.SetTipHeightForTest(414)
	rf, code, msg := e.refund(f2, 200000)
	if code != 0 {
		t.Fatal(msg)
	}
	refund := e.tx(rf["hex"])
	if err := e.verify(refund); err != nil {
		t.Fatal(err)
	}
	if got := e.funding(r1["record"], f2); got["status"] != "refundable" || got["refund_txid"] != rf["txid"] {
		t.Fatalf("f2 before refund %v", got)
	}
	// A refund of one funding cannot spend another one.
	other := e.tx(rf["hex"])
	prev, _ := decodeRPCPrevHashHex(f6["txid"].(string))
	other.Vin[0].PrevHash = prev
	if e.verify(other) == nil {
		t.Fatal("refund signature reused for another funding")
	}
	e.confirm(refund)
	if got := e.funding(r1["record"], f2); got["status"] != "spent" {
		t.Fatalf("f2 after refund %v", got)
	}
	if _, code, msg := e.refund(f6, 200000); code != 0 {
		t.Fatal("f6 lost its refund: " + msg)
	}
}

// TestPSTBMigrationAddressChecks: an existing migration key must be a
// policy B key of this wallet on this network, and the stateful option
// must match it.
func TestPSTBMigrationAddressChecks(t *testing.T) {
	e := newMultiEnv(t)
	a, _ := e.coin(nil, 10*1e8)
	stateful, stateless := e.walletKey("B", true), e.walletKey("B", false)
	for _, tc := range []struct {
		addr  string
		extra map[string]any
		want  string
	}{
		{e.walletKey("A", false), nil, "policy B"},
		{e.walletKey("D", true), nil, "policy B"},
		{stateful, map[string]any{"stateful": false}, "stateful SHRINCS key"},
		{stateless, map[string]any{"stateful": true}, "stateless SHRINCS key"},
		{"not-an-address", nil, "migration_address"},
		{a.Txid, nil, "migration_address"},
	} {
		if _, code, msg := e.tryRecord([]pstbInputRef{a}, tc.addr, 0, tc.extra); code == 0 || !strings.Contains(msg, tc.want) {
			t.Fatalf("%s %v: %d %q, want %q", tc.addr, tc.extra, code, msg, tc.want)
		}
	}
	// A valid key of another wallet, and of another network.
	other := &multiEnv{t: t, u: e.u, keys: e.keys, paths: &DataPaths{ChainDataDir: t.TempDir(), ChainName: "regtest", Utxo: e.u}}
	foreign := other.walletKey("B", false)
	if _, code, msg := e.tryRecord([]pstbInputRef{a}, foreign, 0, nil); code == 0 || !strings.Contains(msg, "not in the P2MR wallet") {
		t.Fatal(code, msg)
	}
	spk, _ := chain.P2MRScriptFromAddress(chain.Regtest, stateless)
	main := chain.WitnessAddressFromScript(chain.MainnetDogecoin, spk)
	if _, code, msg := e.tryRecord([]pstbInputRef{a}, main, 0, nil); code == 0 || !strings.Contains(msg, "migration_address") {
		t.Fatal("mainnet address", code, msg)
	}
	before := e.position(stateful)
	for _, tc := range []struct {
		addr  string
		extra map[string]any
		want  bool
	}{{stateful, map[string]any{"stateful": true}, true}, {stateless, map[string]any{"stateful": false}, false}, {stateful, nil, true}} {
		rec, code, msg := e.tryRecord([]pstbInputRef{a}, tc.addr, 0, tc.extra)
		if code != 0 || rec["migration_stateful"] != tc.want {
			t.Fatal(code, msg, rec)
		}
		if tc.want && rec["stateful_remaining"] != shrincs.DefaultStructure.Capacity()-before {
			t.Fatal("stateful_remaining", rec["stateful_remaining"])
		}
	}
	// Preparing records never moves or resets a stateful position.
	if e.position(stateful) != before {
		t.Fatal("record creation moved the stateful position")
	}
	// External keys cannot claim a wallet mode.
	spk, _ = chain.P2MRScriptFromAddress(chain.Regtest, stateful)
	root, _ := p2mr.ParseScriptPubKey(spk)
	s, _ := p2mrkeys.Open(e.paths.ChainDataDir)
	ent, _ := s.Lookup(root)
	pks, _ := s.PublicKeys(ent)
	if _, code, _ := e.tryRecord([]pstbInputRef{a}, stateful, 0, map[string]any{"pq_key": hex.EncodeToString(pks[0]), "stateful": true}); code == 0 {
		t.Fatal("stateful with external pq_key")
	}
}

// TestPSTBStatefulExhaustion funds one template more often than the key
// has stateful positions. Each sweep uses one new position; the last one
// is refused before signing; the stateless option still works.
func TestPSTBStatefulExhaustion(t *testing.T) {
	e := newMultiEnv(t)
	addr := e.walletKey("B", true)
	a, ka := e.coin(nil, 10*1e8)
	rec := e.record([]pstbInputRef{a}, addr, 0)
	capacity := int(shrincs.DefaultStructure.Capacity())
	var anchors []map[string]any
	for i := 0; i <= capacity; i++ {
		anchors = append(anchors, e.fund(rec, int64(1e6+i), 111))
	}
	e.u.SetTipHeightForTest(121)
	txs := map[string]bool{}
	for i := 0; i < capacity; i++ {
		s := e.sweep([]pstbInputRef{a}, e.pubs(ka), anchors[i], nil)
		if s["signature"] != "stateful" || txs[s["hex"].(string)] {
			t.Fatal("sweep", i, s["signature"])
		}
		txs[s["hex"].(string)] = true
		if got := e.position(addr); got != uint64(i+1) {
			t.Fatalf("after %d sweeps position %d", i+1, got)
		}
	}
	for i := 0; i < 2; i++ {
		if _, code, msg := e.trySweep([]pstbInputRef{a}, e.pubs(ka), anchors[capacity], nil); code == 0 || !strings.Contains(msg, "no signing positions left") {
			t.Fatalf("exhausted key: %d %s", code, msg)
		}
	}
	if got := e.position(addr); got != uint64(capacity) {
		t.Fatalf("refused sweep moved the position to %d", got)
	}
	// Earlier fundings still reuse their saved signatures.
	if re := e.sweep([]pstbInputRef{a}, e.pubs(ka), anchors[0], nil); re["reused_signature"] != true {
		t.Fatal("saved signature not reused after exhaustion")
	}
	if testing.Short() {
		return
	}
	s := e.sweep([]pstbInputRef{a}, e.pubs(ka), anchors[capacity], map[string]any{"stateless": true})
	if s["signature"] != "stateless" || e.verify(e.tx(s["hex"])) != nil {
		t.Fatal("stateless fallback")
	}
}

// TestPSTBConcurrentSweeps signs many fundings of one stateful key at once,
// each requested twice. Every funding gets one position, requests for the
// same funding share one signature. Run with -race.
func TestPSTBConcurrentSweeps(t *testing.T) {
	e := newMultiEnv(t)
	addr := e.walletKey("B", true)
	a, ka := e.coin(nil, 10*1e8)
	b, kb := e.coin(nil, 10*1e8)
	recA := e.record([]pstbInputRef{a}, addr, 0)
	recB := e.record([]pstbInputRef{b}, addr, 0)
	type job struct {
		in     pstbInputRef
		pubs   []string
		anchor map[string]any
	}
	var jobs []job
	for i := 0; i < 3; i++ {
		jobs = append(jobs, job{a, e.pubs(ka), e.fund(recA, int64(1e6+i), 111)})
		jobs = append(jobs, job{b, e.pubs(kb), e.fund(recB, int64(1e6+i), 111)})
	}
	e.u.SetTipHeightForTest(121)
	results := make([][2]string, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		for k := 0; k < 2; k++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, code, msg := e.trySweep([]pstbInputRef{j.in}, j.pubs, j.anchor, nil)
				if code != 0 {
					t.Error(msg)
					return
				}
				results[i][k] = res["hex"].(string)
			}()
		}
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	sigs := map[string]int{}
	for i, r := range results {
		if r[0] != r[1] {
			t.Fatalf("funding %d signed twice", i)
		}
		sig := string(releaseSig(e.tx(r[0])))
		if prev, dup := sigs[sig]; dup {
			t.Fatalf("fundings %d and %d share a signature", prev, i)
		}
		sigs[sig] = i
		if err := e.verify(e.tx(r[0])); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.position(addr); got != uint64(len(jobs)) {
		t.Fatalf("%d fundings used %d positions", len(jobs), got)
	}
}

// TestPSTBRestoreAndReorg: records and fundings survive a copy of the
// wallet files. A restored old key file never signs again at a used
// position. Funding heights follow reorgs.
func TestPSTBRestoreAndReorg(t *testing.T) {
	e := newMultiEnv(t)
	addr := e.walletKey("B", true)
	a, ka := e.coin(nil, 10*1e8)
	rec := e.record([]pstbInputRef{a}, addr, 0)
	backup := map[string][]byte{}
	for _, name := range []string{p2mrkeys.FileName, pstbrecords.FileName} {
		b, err := os.ReadFile(filepath.Join(e.paths.ChainDataDir, name))
		if err != nil {
			t.Fatal(err)
		}
		backup[name] = b
	}
	f1, f2 := e.fund(rec, 1e6, 111), e.fund(rec, 2e6, 111)
	e.u.SetTipHeightForTest(121)
	// listpstbrecords finds both fundings in the UTXO set.
	row := e.recordRow(rec["record"])
	if fs := row["fundings"].([]interface{}); len(fs) != 2 {
		t.Fatalf("fundings %v", fs)
	}
	s1 := e.sweep([]pstbInputRef{a}, e.pubs(ka), f1, nil)

	restore := func(files map[string][]byte) *multiEnv {
		t.Helper()
		dir := t.TempDir()
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return &multiEnv{t: t, u: e.u, keys: e.keys, paths: &DataPaths{ChainDataDir: dir, ChainName: "regtest", Utxo: e.u}}
	}
	// A current copy: the saved release signature is sent again.
	current := map[string][]byte{}
	for _, name := range []string{p2mrkeys.FileName, pstbrecords.FileName} {
		b, err := os.ReadFile(filepath.Join(e.paths.ChainDataDir, name))
		if err != nil {
			t.Fatal(err)
		}
		current[name] = b
	}
	copyEnv := restore(current)
	if re := copyEnv.sweep([]pstbInputRef{a}, e.pubs(ka), f1, nil); re["hex"] != s1["hex"] || re["reused_signature"] != true {
		t.Fatal("copied wallet did not reuse the saved signature")
	}
	if got := copyEnv.funding(rec["record"], f1); got["has_release_signature"] != true || got["sweep_txid"] != s1["txid"] {
		t.Fatalf("copied funding row %v", got)
	}
	// An old backup from before the first sweep: position 0 is used, and
	// the guard outside the backup refuses to sign with it again.
	old := restore(backup)
	if old.position(addr) != 0 {
		t.Fatal("backup position")
	}
	if _, code, msg := old.trySweep([]pstbInputRef{a}, e.pubs(ka), f2, nil); code == 0 || !strings.Contains(msg, "unavailable") {
		t.Fatalf("restored backup signed at a used position: %d %s", code, msg)
	}
	// Old record files without fundings still load and list.
	var f struct {
		Records []map[string]any `json:"records"`
	}
	if err := json.Unmarshal(backup[pstbrecords.FileName], &f); err != nil || len(f.Records) != 1 || f.Records[0]["fundings"] != nil {
		t.Fatal("backup format", err)
	}
	if fs := old.recordRow(rec["record"])["fundings"].([]interface{}); len(fs) != 2 {
		t.Fatalf("old file did not pick up fundings: %v", fs)
	}

	// Reorg: f2 leaves the chain, then confirms again at another height.
	prev, _ := decodeRPCPrevHashHex(f2["txid"].(string))
	ent, _ := e.u.LookupOutpoint(prev, 1)
	e.u.RemoveSpentOutpoint(prev, 1)
	if got := e.funding(rec["record"], f2); got["status"] != "spent" || got["can_refund"] != false {
		t.Fatalf("reorged funding %v", got)
	}
	if _, code, _ := e.trySweep([]pstbInputRef{a}, e.pubs(ka), f2, nil); code == 0 {
		t.Fatal("sweep of a missing funding")
	}
	ent.Height = 116
	e.u.AddUtxoForTest([36]byte(pstb.Outpoint(prev, 1)), ent)
	if got := e.funding(rec["record"], f2); got["confirmation_height"] != int64(116) || got["maturity_height"] != int64(126) || got["refund_height"] != int64(416) {
		t.Fatalf("funding after reorg %v", got)
	}
	if _, code, _ := e.trySweep([]pstbInputRef{a}, e.pubs(ka), f2, nil); code == 0 {
		t.Fatal("sweep before the new maturity")
	}
	e.u.SetTipHeightForTest(125)
	if s := e.sweep([]pstbInputRef{a}, e.pubs(ka), f2, nil); e.verify(e.tx(s["hex"])) != nil {
		t.Fatal("sweep after reorg")
	}
}
