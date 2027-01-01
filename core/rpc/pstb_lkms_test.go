// SPDX-License-Identifier: MIT
package rpc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"dogego/chain"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wallet/lkms"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// lkmsEnvT is multiEnv with a wallet that holds some legacy keys. The
// keys come from fixed test seeds; their WIFs never leave the process.
type lkmsEnvT struct {
	*multiEnv
	pool    *mempool.Pool
	wallet  map[string]*secp256k1.PrivateKey // address -> key
	watch   [][]byte
	locked  map[string]bool
	coinSeq byte
}

func lkmsKeyT(n int) *secp256k1.PrivateKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("lkms-rpc-test-%d", n)))
	return secp256k1.PrivKeyFromBytes(seed[:])
}

func newLKMSEnvT(t *testing.T) *lkmsEnvT {
	e := &lkmsEnvT{multiEnv: newMultiEnv(t), pool: mempool.New(1000), wallet: map[string]*secp256k1.PrivateKey{}, locked: map[string]bool{}, coinSeq: 1}
	p, _ := chain.ParamsFor(chain.Regtest)
	e.paths.WalletSpendScripts = func() [][]byte {
		var out [][]byte
		for _, k := range e.wallet {
			out = append(out, lkms.P2PKHScript([20]byte(chain.Hash160(k.PubKey().SerializeCompressed()))))
		}
		return out
	}
	e.paths.WalletWatchScripts = func() [][]byte { return e.watch }
	e.paths.WalletCompressedPubKeyForAddress = func(addr string) ([]byte, bool) {
		if k, ok := e.wallet[addr]; ok {
			return k.PubKey().SerializeCompressed(), true
		}
		return nil, false
	}
	e.paths.WalletWIFForAddress = func(addr string) (string, error) {
		k, ok := e.wallet[addr]
		if !ok {
			return "", fmt.Errorf("not a wallet address")
		}
		return chain.EncodeWIF(k.Serialize(), p.PrivKeyWIFVersion, true)
	}
	e.paths.WalletIsLockedOutpoint = func(txid string, vout uint32) bool { return e.locked[fmt.Sprintf("%s:%d", txid, vout)] }
	InvalidateLKMS()
	return e
}

func (e *lkmsEnvT) addWalletKey(k *secp256k1.PrivateKey) {
	p, _ := chain.ParamsFor(chain.Regtest)
	e.wallet[chain.Base58CheckEncode(p.PubkeyHashAddrID, chain.Hash160(k.PubKey().SerializeCompressed()))] = k
	e.keys[hex.EncodeToString(k.PubKey().SerializeCompressed())] = k
	e.keys[hex.EncodeToString(k.PubKey().SerializeUncompressed())] = k
	InvalidateLKMS()
}

// legacyCoin pays a P2PKH coin to k (uncompressed form if unc).
func (e *lkmsEnvT) legacyCoin(k *secp256k1.PrivateKey, value, height int64, unc, coinbase bool) pstbInputRef {
	e.t.Helper()
	pub := k.PubKey().SerializeCompressed()
	if unc {
		pub = k.PubKey().SerializeUncompressed()
	}
	txid := [32]byte{0xa0, e.coinSeq, byte(height)}
	e.coinSeq++
	e.u.AddUtxoForTest([36]byte(pstb.Outpoint(txid, 0)), store.UtxoEntry{Value: value, Height: height, Coinbase: coinbase, PkScript: lkms.P2PKHScript([20]byte(chain.Hash160(pub)))})
	InvalidateLKMS()
	return pstbInputRef{Txid: txidToRPC(txid)}
}

func (e *lkmsEnvT) call(method string, params ...any) (map[string]any, int, string) {
	e.t.Helper()
	raw := make([]json.RawMessage, len(params))
	for i, p := range params {
		raw[i] = e.enc(p)
	}
	res, code, msg := execLKMS(lkmsRPC{chainName: "regtest", paths: e.paths, pool: e.pool}, method, raw)
	if code != 0 {
		return nil, code, msg
	}
	if m, ok := res.(map[string]any); ok {
		return m, 0, ""
	}
	b, _ := json.Marshal(res)
	return map[string]any{"list": json.RawMessage(b)}, 0, ""
}

func (e *lkmsEnvT) must(method string, params ...any) map[string]any {
	e.t.Helper()
	res, code, msg := e.call(method, params...)
	if code != 0 {
		e.t.Fatalf("%s: %d %s", method, code, msg)
	}
	return res
}

func (e *lkmsEnvT) sweepLKMS(inputs []pstbInputRef, pubs []string, anchor map[string]any, opts map[string]any) (map[string]any, int, string) {
	params := []json.RawMessage{e.enc(inputs), e.enc(map[string]any{"pubkeys": pubs}), e.enc(anchor)}
	if opts != nil {
		params = append(params, e.enc(opts))
	}
	res, code, msg := execCreatePSTBSweepLKMS("regtest", e.paths, nil, e.pool, nil, params)
	if code != 0 {
		return nil, code, msg
	}
	return res.(map[string]any), 0, ""
}

func jsonMap(t *testing.T, v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func pubHex(k *secp256k1.PrivateKey) string {
	return hex.EncodeToString(k.PubKey().SerializeCompressed())
}

// Both forms of a wallet key are found, also a coin paid to the
// uncompressed address that the wallet itself does not track.
func TestLKMSInfoAndInspectBothForms(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(1)
	e.addWalletKey(k)
	a := e.legacyCoin(k, 5e8, 3, false, false)
	b := e.legacyCoin(k, 7e8, 4, true, false)
	info := e.must("getlegacymigrationinfo")
	sum := jsonMap(t, info["summary"])
	if sum["legacy_key_count"] != 1.0 || sum["total_utxos"] != 2.0 || sum["covered_utxos"] != 0.0 || sum["coverage_status"] != "incomplete" {
		t.Fatalf("%v", sum)
	}
	p, _ := chain.ParamsFor(chain.Regtest)
	unc := chain.Base58CheckEncode(p.PubkeyHashAddrID, chain.Hash160(k.PubKey().SerializeUncompressed()))
	// Inspect by the uncompressed address: it maps to the wallet key.
	res := e.must("inspectpstbcoverage", map[string]any{"keys": []string{unc}, "plan": true, "migration_address": e.walletKey("B", false)})
	if res["total_utxos"] != 2 || res["eligible_utxos"] != 2 || res["coverage_status"] != "incomplete" || res["warning"] != LKMSWarning {
		t.Fatalf("%v", res)
	}
	keys := res["keys"].([]any)
	row := keys[0].(map[string]any)
	if addrs := row["addresses"].([]any); len(addrs) != 2 || addrs[1] != unc {
		t.Fatal("both addresses", addrs)
	}
	batches := res["batches"].([]any)
	if len(batches) != 1 {
		t.Fatal(batches)
	}
	call := batches[0].(map[string]any)["createpstbrecord"].([]any)
	if pubs := call[1].(map[string]any)["pubkeys"].([]string); len(pubs) != 2 {
		t.Fatal("both public key forms for the template", pubs)
	}
	// Inspect by picking one coin: all coins of that key are offered.
	res = e.must("inspectpstbcoverage", map[string]any{"inputs": []pstbInputRef{a}})
	if res["eligible_utxos"] != 2 {
		t.Fatal(res)
	}
	_ = b
}

// createpstbsweep runs the wallet check by default. A record for one of
// two coins of a wallet key is refused; allow_incomplete is reported.
func TestLKMSSingleSweepDefaultCheck(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(2)
	e.addWalletKey(k)
	a := e.legacyCoin(k, 5e8, 3, false, false)
	_ = e.legacyCoin(k, 6e8, 3, true, false)
	addr := e.walletKey("B", false)
	rec := e.record([]pstbInputRef{a}, addr, 0)
	anchor := e.fund(rec, 1e6, 100)
	e.u.SetTipHeightForTest(111)
	_, code, msg := e.sweepLKMS([]pstbInputRef{a}, []string{pubHex(k)}, anchor, nil)
	if code == 0 || !strings.Contains(msg, "known coin(s) are in no active plan") || !strings.Contains(msg, LKMSWarning) {
		t.Fatalf("incomplete sweep signed: %d %s", code, msg)
	}
	res, code, msg := e.sweepLKMS([]pstbInputRef{a}, []string{pubHex(k)}, anchor, map[string]any{"allow_incomplete": true})
	if code != 0 {
		t.Fatal(msg)
	}
	l := jsonMap(t, res["lkms"])
	if l["override"] != true || l["coverage_status"] != "incomplete" {
		t.Fatal(l)
	}
	if err := e.verify(e.tx(res["hex"])); err != nil {
		t.Fatal("consensus-valid sweep with incomplete coverage", err)
	}
}

// A key that is not in this wallet: coverage unknown, only a warning.
// External signer flows keep working.
func TestLKMSExternalKeyWarnsOnly(t *testing.T) {
	e := newLKMSEnvT(t)
	in, k := e.coin(nil, 5e8)
	_, _ = e.coin(k, 3e8) // another coin of the same external key
	addr := e.walletKey("B", false)
	rec := e.record([]pstbInputRef{in}, addr, 0)
	anchor := e.fund(rec, 1e6, 100)
	e.u.SetTipHeightForTest(111)
	res, code, msg := e.sweepLKMS([]pstbInputRef{in}, []string{pubHex(k)}, anchor, nil)
	if code != 0 {
		t.Fatal(msg)
	}
	l := jsonMap(t, res["lkms"])
	if l["coverage_status"] != "unknown" || l["override"] != false || len(l["warnings"].([]any)) == 0 {
		t.Fatal(l)
	}
	key := l["keys"].([]any)[0].(map[string]any)
	if key["exposure_status"] != "unknown" {
		t.Fatal("history of an external key is not in this wallet", key)
	}
}

// preparepstbgroup: all coins, both forms, signed by the wallet; the
// group takes a migration lock; readiness moves through the statuses.
func TestLKMSGroupLifecycle(t *testing.T) {
	e := newLKMSEnvT(t)
	k1, k2 := lkmsKeyT(3), lkmsKeyT(4)
	e.addWalletKey(k1)
	e.addWalletKey(k2)
	c1 := e.legacyCoin(k1, 5e8, 3, false, false)
	c2 := e.legacyCoin(k1, 6e8, 4, true, false)
	c3 := e.legacyCoin(k2, 7e8, 5, false, false)
	addr := e.walletKey("B", true)
	g := e.must("preparepstbgroup", addr, map[string]any{"inputs": []pstbInputRef{c1}, "keys": []string{pubHex(k2)}})
	if g["complete"] != true || g["group_status"] != "awaiting_funding" || g["coverage_status"] != "complete" {
		t.Fatalf("%v", g)
	}
	sum := jsonMap(t, g["summary"])
	if sum["legacy_key_count"] != 2.0 || sum["total_utxos"] != 3.0 || sum["covered_utxos"] != 3.0 || sum["total_batches"] != 1.0 || sum["release_ready"] != false {
		t.Fatal(sum)
	}
	id := g["group_id"].(string)
	// The migration lock holds all three coins, separate from user locks.
	ls, _ := pstbrecords.OpenLKMS(e.paths.ChainDataDir)
	for _, c := range []pstbInputRef{c1, c2, c3} {
		if len(ls.Holders(fmt.Sprintf("%s:%d", c.Txid, c.Vout))) != 1 {
			t.Fatal("coin not migration locked", c)
		}
	}
	prot := lkmsProtected(e.paths)
	ent, _ := e.u.Lookup(c2.Txid, 0)
	if prot.excluded(c2.Txid, 0, ent.PkScript) == "" {
		t.Fatal("locked coin selectable")
	}
	// A new coin of a protected key is never picked automatically and
	// an explicit input of it is refused (it would show the key).
	newCoin := e.legacyCoin(k2, 1e8, 6, false, false)
	ent, _ = e.u.Lookup(newCoin.Txid, 0)
	if !strings.Contains(lkmsProtected(e.paths).excluded(newCoin.Txid, 0, ent.PkScript), "shows the public key") {
		t.Fatal("protected key coin selectable")
	}
	prev, _ := decodeRPCPrevHashHex(newCoin.Txid)
	if code, _ := lkmsCheckPresetInputs(e.paths, &wire.Tx{Vin: []wire.TxIn{{PrevHash: prev}}}); code == 0 {
		t.Fatal("key-revealing spend not refused")
	}
	// §9: the new coin pauses the group and coverage is incomplete.
	g = e.must("getpstbgroup", id)
	if g["coverage_status"] != "incomplete" || g["paused"] == nil || g["warning"] != LKMSWarning {
		t.Fatalf("%v", g)
	}
	// Extend the group with an extra batch for the new coin.
	g = e.must("preparepstbgroup", addr, map[string]any{"group_id": id})
	if g["replaces"] != id || g["coverage_status"] != "complete" || len(g["batches"].([]any)) != 2 || g["paused"] != nil {
		t.Fatalf("%v", g)
	}
	id = g["group_id"].(string)
	// Fund both batches; one funding is alternative and later.
	var anchors []map[string]any
	for _, b := range g["batches"].([]any) {
		plan := b.(map[string]any)["plan_id"].(string)
		rec, _ := e.recordByC(plan)
		anchors = append(anchors, e.fund(rec, 2e6, 100))
		e.fund(rec, 3e6, 104)
	}
	g = e.must("getpstbgroup", id)
	if g["group_status"] != "awaiting_maturity" {
		t.Fatalf("%v", g["group_status"])
	}
	for _, b := range g["batches"].([]any) {
		bm := b.(map[string]any)
		if bm["blocks_left"] != int64(110-106) || bm["maturity_height"] != int64(110) {
			t.Fatal("chosen funding is the earliest", bm)
		}
	}
	e.u.SetTipHeightForTest(109)
	g = e.must("getpstbgroup", id)
	sum = jsonMap(t, g["summary"])
	if g["group_status"] != "ready" || g["release_ready"] != true || sum["ready_batches"] != 2.0 || sum["mature_batches"] != 2.0 {
		t.Fatalf("%v %v", g["group_status"], g["blocking_reasons"])
	}
	// The refund of a chosen funding is refused while the group is active.
	params := []json.RawMessage{e.enc(anchors[0]), e.enc(int64(1000))}
	if _, code, msg := execCreatePSTBRefundLKMS("regtest", e.paths, nil, e.pool, nil, params); code == 0 || !strings.Contains(msg, "cancel the group first") {
		t.Fatal("refund of the chosen funding", msg)
	}
	// Dry run preflight signs and saves every sweep before any broadcast.
	res := e.must("releasepstbgroup", id, map[string]any{"dry_run": true})
	rows := res["batches"].([]any)
	if res["dry_run"] != true || len(rows) != 2 {
		t.Fatal(res)
	}
	saved, _ := ls.Group(id)
	for _, b := range saved.Batches {
		if b.SweepHex == "" || b.SweepTxid == "" || b.Released {
			t.Fatal("sweeps must be saved before broadcast", b)
		}
		if err := e.verify(e.tx(b.SweepHex)); err != nil {
			t.Fatal(err)
		}
	}
	// Stateful key: each distinct sweep used one position; a second dry
	// run resends the same bytes and uses none.
	before := e.position(addr)
	e.must("releasepstbgroup", id, map[string]any{"dry_run": true})
	again, _ := ls.Group(id)
	if e.position(addr) != before || again.Batches[0].SweepHex != saved.Batches[0].SweepHex {
		t.Fatal("resend must reuse the saved bytes")
	}
	// Signed bytes never appear in RPC output.
	b, _ := json.Marshal(e.must("getpstbgroup", id))
	if strings.Contains(string(b), saved.Batches[0].SweepHex[:200]) {
		t.Fatal("signed sweep in output")
	}
	// Cancel removes only this group's lock references.
	res = e.must("cancelpstbgroup", id)
	if res["cancelled"] != true {
		t.Fatal(res)
	}
	if len(ls.Locks()) != 0 {
		t.Fatal("locks left", ls.Locks())
	}
	if _, code, _ := e.call("releasepstbgroup", id); code == 0 {
		t.Fatal("released a cancelled group")
	}
	if _, code, msg := execCreatePSTBRefundLKMS("regtest", e.paths, nil, e.pool, nil, params); code != 0 && strings.Contains(msg, "cancel the group") {
		t.Fatal("refund still blocked after cancel", msg)
	}
}

func (e *lkmsEnvT) recordByC(c string) (map[string]any, bool) {
	st, _ := pstbRecordStore(e.paths)
	r, ok := st.Get(c)
	if !ok {
		e.t.Fatal("record missing", c)
	}
	cb, _ := hex.DecodeString(r.C)
	pq, _ := hex.DecodeString(r.PQKey)
	spk := pstb.FundingScript([32]byte(cb), [pstb.PQKeySize]byte(pq))
	return map[string]any{"record": r.C, "scriptPubKey": hex.EncodeToString(spk)}, true
}

// External signer: preparepstbgroup returns the batches to sign; after
// createpstbrecord the group is made from the records.
func TestLKMSGroupExternalSigner(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(5)
	e.addWalletKey(k)
	c1 := e.legacyCoin(k, 5e8, 3, false, false)
	addr := e.walletKey("B", false)
	res := e.must("preparepstbgroup", addr, map[string]any{"inputs": []pstbInputRef{c1}, "sign": false})
	if res["complete"] != false || len(res["unsigned_batches"].([]any)) != 1 {
		t.Fatal(res)
	}
	rec := e.record([]pstbInputRef{c1}, addr, 0)
	g := e.must("preparepstbgroup", addr, map[string]any{"records": []string{rec["record"].(string)}})
	if g["complete"] != true || g["coverage_status"] != "complete" {
		t.Fatal(g)
	}
	// Two overlapping records for the same coin cannot both be in a group.
	rec2 := e.record([]pstbInputRef{c1}, addr, 4e8)
	if _, code, msg := e.call("preparepstbgroup", addr, map[string]any{"records": []string{rec["record"].(string), rec2["record"].(string)}}); code == 0 || !strings.Contains(msg, "same coin") {
		t.Fatal(msg)
	}
	// A second group for the same coin is refused (already locked).
	if _, code, _ := e.call("preparepstbgroup", addr, map[string]any{"records": []string{rec2["record"].(string)}}); code == 0 {
		t.Fatal("two active groups for one coin")
	}
}

// Concurrent plan creation: one group per coin, no race.
func TestLKMSConcurrentPrepare(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(6)
	e.addWalletKey(k)
	c := e.legacyCoin(k, 5e8, 3, false, false)
	addr := e.walletKey("B", false)
	var wg sync.WaitGroup
	ok := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw := []json.RawMessage{e.enc(addr), e.enc(map[string]any{"inputs": []pstbInputRef{c}})}
			if res, code, _ := execLKMS(lkmsRPC{chainName: "regtest", paths: e.paths, pool: e.pool}, "preparepstbgroup", raw); code == 0 {
				ok <- res.(map[string]any)["group_id"].(string)
			}
		}()
	}
	wg.Wait()
	close(ok)
	var ids []string
	for id := range ok {
		ids = append(ids, id)
	}
	if len(ids) != 1 {
		t.Fatalf("%d groups made for one coin", len(ids))
	}
}

// Exposure: evidence from the mempool is stored and never cleared.
func TestLKMSExposurePersistent(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(7)
	e.addWalletKey(k)
	c := e.legacyCoin(k, 5e8, 3, false, false)
	res := e.must("inspectpstbcoverage", map[string]any{"inputs": []pstbInputRef{c}})
	if res["exposure_status"] != "no_known_exposure" {
		t.Fatal(res["exposure_status"])
	}
	row := res["keys"].([]any)[0].(map[string]any)
	if row["exposure_note"] != lkms.NoExposureNote {
		t.Fatal(row)
	}
	// Another coin of the key is spent by a transaction in the mempool.
	other := e.legacyCoin(k, 1e8, 3, false, false)
	prev, _ := decodeRPCPrevHashHex(other.Txid)
	sig := append([]byte{72}, make([]byte, 72)...)
	pub := k.PubKey().SerializeCompressed()
	script := append(sig, append([]byte{33}, pub...)...)
	spend := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: prev, Script: script, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, _ := spend.Serialize()
	if err := e.pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	res = e.must("inspectpstbcoverage", map[string]any{"inputs": []pstbInputRef{c}})
	row = res["keys"].([]any)[0].(map[string]any)
	if res["exposure_status"] != "known_exposed" || row["exposure"].(map[string]any)["first_seen_txid"] != txidToRPC(spend.TxHash()) {
		t.Fatal(row)
	}
	// The transaction leaves the mempool (reorg, abandon, eviction) and
	// the node restarts: the evidence stays.
	e.pool.RemoveByTxID(txidToRPC(spend.TxHash()))
	res = e.must("inspectpstbcoverage", map[string]any{"inputs": []pstbInputRef{c}})
	if res["exposure_status"] != "known_exposed" {
		t.Fatal("exposure cleared")
	}
	if pending := res["keys"].([]any)[0].(map[string]any)["pending"].([]any); len(pending) != 0 {
		t.Fatal(pending)
	}
}

// schedulepstbsweeps refuses a group that leaves a wallet key's coin out.
func TestLKMSScheduleDefaultCheck(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(8)
	e.addWalletKey(k)
	a := e.legacyCoin(k, 5e8, 3, false, false)
	b := e.legacyCoin(k, 4e8, 3, false, false)
	addr := e.walletKey("B", false)
	recA := e.record([]pstbInputRef{a}, addr, 0)
	recB := e.record([]pstbInputRef{b}, addr, 0)
	ancA, ancB := e.fund(recA, 1e6, 100), e.fund(recB, 1e6, 100)
	e.u.SetTipHeightForTest(111)
	sA, code, msg := e.sweepLKMS([]pstbInputRef{a}, []string{pubHex(k)}, ancA, nil)
	if code != 0 {
		t.Fatal("both coins are in plans: createpstbsweep allowed", msg)
	}
	sB, _, _ := e.sweepLKMS([]pstbInputRef{b}, []string{pubHex(k)}, ancB, nil)
	file, _ := pstbrecords.LoadSchedule(e.paths.ChainDataDir)
	e.paths.sweeps = &sweepScheduler{file: file, net: chain.Regtest, states: map[string]string{}, lkms: map[string]string{}}
	sched := func(raws []string, opts any) (any, int, string) {
		params := []json.RawMessage{e.enc(raws)}
		if opts != nil {
			params = append(params, e.enc(opts))
		}
		return execPSTBSchedule(e.paths, nil, "schedulepstbsweeps", params)
	}
	// Only A: the coin B is in another active plan, so coverage is
	// complete; the result warns that B's plan must be released too.
	res, code, msg := sched([]string{sA["hex"].(string)}, nil)
	if code != 0 {
		t.Fatal(msg)
	}
	l := jsonMap(t, res.(map[string]any)["lkms"])
	if l["coverage_status"] != "complete" || l["override"] != false || !strings.Contains(fmt.Sprint(l["warnings"]), "covered by other plans") {
		t.Fatal(l)
	}
	id := res.(map[string]any)["id"].(string)
	if _, code, _ := execPSTBSchedule(e.paths, nil, "cancelpstbschedule", []json.RawMessage{e.enc(id)}); code != 0 {
		t.Fatal("cancel")
	}
	// A third coin of the key in no plan: the schedule is refused.
	e.legacyCoin(k, 3e8, 4, true, false)
	if _, code, msg := sched([]string{sA["hex"].(string), sB["hex"].(string)}, nil); code == 0 || !strings.Contains(msg, "in no active plan") || !strings.Contains(msg, LKMSWarning) {
		t.Fatal("incomplete group scheduled", msg)
	}
	res, code, msg = sched([]string{sA["hex"].(string), sB["hex"].(string)}, map[string]any{"allow_incomplete": true})
	if code != 0 || jsonMap(t, res.(map[string]any)["lkms"])["override"] != true {
		t.Fatal(msg, res)
	}
	ls, _ := pstbrecords.OpenLKMS(e.paths.ChainDataDir)
	if !ls.ScheduleOverride(res.(map[string]any)["id"].(string)) {
		t.Fatal("override not saved for the scheduler")
	}
}

// Fee limits: the user max fee blocks release; the wallet max always applies.
func TestLKMSFeeLimitBlocksRelease(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(9)
	e.addWalletKey(k)
	c := e.legacyCoin(k, 5e8, 3, false, false)
	addr := e.walletKey("B", false)
	g := e.must("preparepstbgroup", addr, map[string]any{"inputs": []pstbInputRef{c}, "max_fee_koinu": 10000})
	plan := g["batches"].([]any)[0].(map[string]any)["plan_id"].(string)
	rec, _ := e.recordByC(plan)
	e.fund(rec, 5e6, 100)
	e.u.SetTipHeightForTest(111)
	g = e.must("getpstbgroup", g["group_id"].(string))
	if g["release_ready"] != false || fmt.Sprint(g["blocking_reasons"]) != "[fee_limit]" || g["group_status"] != "ready" {
		t.Fatal(g["group_status"], g["blocking_reasons"])
	}
	if d := g["batches"].([]any)[0].(map[string]any)["details"]; !strings.Contains(fmt.Sprint(d), "user max fee") {
		t.Fatal(d)
	}
	if _, code, msg := e.call("releasepstbgroup", g["group_id"].(string)); code == 0 || !strings.Contains(msg, "fee_limit") {
		t.Fatal(msg)
	}
}

// Stateful capacity is checked across all batches before signing.
func TestLKMSStatefulCapacity(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(10)
	e.addWalletKey(k)
	c := e.legacyCoin(k, 5e8, 3, false, false)
	addr := e.walletKey("B", true)
	g := e.must("preparepstbgroup", addr, map[string]any{"inputs": []pstbInputRef{c}})
	plan := g["batches"].([]any)[0].(map[string]any)["plan_id"].(string)
	rec, _ := e.recordByC(plan)
	e.fund(rec, 2e6, 100)
	e.u.SetTipHeightForTest(111)
	rem := g["stateful_remaining"]
	if rem == nil {
		t.Fatal("stateful key should report remaining positions")
	}
	gs := func() *lkmsGroupState {
		env, _ := newLKMSEnv(chain.Regtest, e.paths, nil, e.pool, nil)
		meta, _ := env.groupByID(g["group_id"].(string))
		env.scanFundings(meta.Plans)
		return env.groupState(meta, false)
	}
	st := gs()
	if !st.ready.ReleaseReady {
		t.Fatal(st.ready.BlockingReasons)
	}
	// Go sizes batches for a stateless signature: no positions left does
	// not block (the release signs statelessly) ...
	in := lkms.ReadinessInput{Tip: 111, Synced: true, ScanComplete: true, Coverage: "complete", ActivationHeight: 110, CommitHeight: 99, Batches: st.states, Stateful: true, StatefulRemaining: 0}
	if r := lkms.Evaluate(in); !r.ReleaseReady {
		t.Fatal(r.BlockingReasons)
	}
	// ... but batches sized for stateful signatures need a position each.
	in.SizedForStateful = true
	if r := lkms.Evaluate(in); r.ReleaseReady || strings.Join(r.BlockingReasons, ";") != lkms.BlockSigning {
		t.Fatal(r.BlockingReasons)
	}
}

// The key index is rebuilt only when something changes.
func TestLKMSIndexCache(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(11)
	e.addWalletKey(k)
	e.legacyCoin(k, 5e8, 3, false, false)
	e.must("getlegacymigrationinfo")
	n := lkmsKeyIndex.builds
	e.must("getlegacymigrationinfo")
	e.must("getlegacymigrationinfo")
	if lkmsKeyIndex.builds != n {
		t.Fatal("rebuilt without a change")
	}
	e.u.SetTipHeightForTest(106) // a block: receive, spend or reorg
	e.must("getlegacymigrationinfo")
	if lkmsKeyIndex.builds != n+1 {
		t.Fatal("tip change not seen")
	}
	InvalidateLKMS() // rescan or import
	e.must("getlegacymigrationinfo")
	if lkmsKeyIndex.builds != n+2 {
		t.Fatal("invalidation not seen")
	}
}

// Watch-only: an address without a public key is unknown; a coin of a
// watch-only key is listed and not used automatically. User locks too.
func TestLKMSWatchOnlyAndUserLocks(t *testing.T) {
	e := newLKMSEnvT(t)
	k := lkmsKeyT(12)
	e.addWalletKey(k)
	c := e.legacyCoin(k, 5e8, 3, false, false)
	d := e.legacyCoin(k, 1e8, 3, false, false)
	e.locked[fmt.Sprintf("%s:%d", d.Txid, d.Vout)] = true
	w := lkmsKeyT(13)
	e.watch = [][]byte{lkms.P2PKHScript([20]byte(chain.Hash160(w.PubKey().SerializeCompressed())))}
	InvalidateLKMS()
	e.legacyCoin(w, 2e8, 3, false, false)
	info := e.must("getlegacymigrationinfo")
	sum := jsonMap(t, info["summary"])
	if sum["coverage_status"] != "unknown" || sum["legacy_key_count"] != 2.0 {
		t.Fatal(sum)
	}
	res := e.must("inspectpstbcoverage", map[string]any{"inputs": []pstbInputRef{c}})
	skipped := res["skipped"].([]lkms.Skipped)
	if res["eligible_utxos"] != 1 || len(skipped) != 1 || skipped[0].Reason != lkms.ReasonUserLocked {
		t.Fatal(res)
	}
}
