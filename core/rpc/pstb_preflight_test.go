// SPDX-License-Identifier: MIT
package rpc

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func TestPSTBRecoveryPlan(t *testing.T) {
	// A wallet must leave room for stateless recovery even when a
	// shorter stateful signature still fits the consensus budget.
	for _, tc := range []struct {
		n                   int
		stateless, stateful int64
	}{
		{695, 39670, 39120},
		{697, 39782, 39232},
		{698, 40536, 39986},
		{699, 40593, 40043},
	} {
		n := tc.n
		tx := &wire.Tx{Version: 2, Vin: make([]wire.TxIn, n), Vout: []wire.TxOut{{PkScript: make([]byte, 34)}}}
		plan, err := recoveryPlan(tx, recordSigner{Funding: 1})
		if len(tx.Vin) != n || (err != nil) != (tc.stateless > p2mr.MaxTxCost) {
			t.Fatalf("%d inputs: wrong recovery decision or mutated template: %v", n, err)
		}
		if err == nil && (plan["sighash"] != 0x02 || plan["stateless_cost"] != tc.stateless) {
			t.Fatalf("%d inputs: invalid plan %v", n, plan)
		}
		tx.Vin = append(tx.Vin, wire.TxIn{})
		q, rest, err := pstb.SweepCost(tx, []byte{254})
		if err != nil || q+rest != tc.stateful {
			t.Fatalf("%d inputs: stateful cost %d: %v", n, q+rest, err)
		}
	}
}

// Exercise both external signing rounds with an in-memory branch UTXO view.
func TestPSTBFundedRPC(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	for _, mode := range []string{"original", "sponsor", "local"} {
		t.Run(mode, func(t *testing.T) { testPSTBFundedRPC(t, mode) })
	}
}
func testPSTBFundedRPC(t *testing.T, mode string) {
	net := chain.Regtest
	hc := consensus.PSTBCommitHeight(net)
	hp, hs := consensus.P2MRActivationHeight(net), consensus.PSTBActivationHeight(net)
	defer func() {
		consensus.SetRegtestPSTBHeights(consensus.NoActivationHeight, consensus.NoActivationHeight)
		consensus.SetRegtestP2MRHeight(hp)
		consensus.SetRegtestPSTBHeights(hc, hs)
	}()
	if err := consensus.SetRegtestP2MRHeight(98); err != nil {
		t.Fatal(err)
	}
	if err := consensus.SetRegtestPSTBHeights(99, 110); err != nil {
		t.Fatal(err)
	}
	u := store.NewUtxoCache()
	paths := &DataPaths{ChainDataDir: t.TempDir(), ChainName: "regtest", Utxo: u}
	u.SetTipHeightForTest(110)
	key := secp256k1.PrivKeyFromBytes([]byte{9})
	pub := key.PubKey().SerializeCompressed()
	script := append([]byte{0x76, 0xa9, 20}, chain.Hash160(pub)...)
	legacy, fund := [32]byte{1}, [32]byte{2}
	u.AddUtxoForTest([36]byte(pstb.Outpoint(legacy, 0)), store.UtxoEntry{Value: 100000000, Height: 3, PkScript: append(script, 0x88, 0xac)})
	_, sk, err := shrincs.GenerateKey(make([]byte, 48))
	if err != nil {
		t.Fatal(err)
	}
	signer := &p2mr.SHRINCSSigner{Key: sk}
	pk := signer.PublicKey()
	root, err := pstb.MigrationRoot([48]byte(pk))
	if err != nil {
		t.Fatal(err)
	}
	encode := func(x any) json.RawMessage {
		b, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	decode := func(h any) []byte {
		b, e := hex.DecodeString(h.(string))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	inputs := encode([]pstbInputRef{{Txid: txidToRPC(legacy)}})
	outputs := map[string]any{chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey([32]byte{9})): 1}
	pubs := []string{hex.EncodeToString(pub)}
	req := map[string]any{"funding_koinu": 1000000, "pubkeys": pubs, "pq_key": hex.EncodeToString(pk)}
	addr := encode(chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(root)))
	record := func() map[string]any {
		res, c, m := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr})
		if c != 0 {
			t.Fatal(m)
		}
		return res.(map[string]any)
	}
	var refundAddress string
	var refundExternal *p2mr.SHRINCSSigner
	var amount int64 = 1000000
	if mode != "original" {
		if mode == "sponsor" {
			seed := make([]byte, 48)
			seed[0] = 7
			_, refundKey, e := shrincs.GenerateKey(seed)
			if e != nil {
				t.Fatal(e)
			}
			refundExternal = &p2mr.SHRINCSSigner{Key: refundKey}
			refundPK := refundExternal.PublicKey()
			f, e := pstb.MigrationRoot([48]byte(refundPK))
			if e != nil {
				t.Fatal(e)
			}
			refundAddress = chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(f))
			req["refund_pubkey"] = hex.EncodeToString(refundPK)
		} else {
			v, code, msg := execGetNewP2MRAddress("regtest", paths, []json.RawMessage{encode("B"), encode(true)})
			if code != 0 {
				t.Fatal(msg)
			}
			refundAddress = v.(map[string]any)["address"].(string)
		}
		req["refund_address"] = refundAddress
		if _, code, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); code == 0 {
			t.Fatal("underfunded refund")
		}
		amount = 10000000
		req["funding_koinu"] = amount
	}
	// The record needs the public keys only. A legacy signature is refused.
	req["ecdsa_signatures"] = []string{"00"}
	if _, c, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); c == 0 {
		t.Fatal("record accepted legacy signatures")
	}
	delete(req, "ecdsa_signatures")
	rec := record()
	// The record is M alone. The planned funding value is not inside it.
	saved := req["funding_koinu"]
	req["funding_koinu"] = amount + 1
	if other := record(); other["record"] != rec["record"] || other["scriptPubKey"] != rec["scriptPubKey"] {
		t.Fatal("funding value changed the record")
	}
	req["funding_koinu"] = saved
	rec = record()
	if _, ok := rec["message"]; ok {
		t.Fatal("message field should be gone")
	}
	if rec["available_koinu"] != 100000000+amount {
		t.Fatal(rec)
	}
	// v3 picks no payment in the record. Planned outputs are refused.
	req["planned_outputs"] = outputs
	if _, c, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); c == 0 {
		t.Fatal("record accepted planned outputs")
	}
	delete(req, "planned_outputs")
	// The commitment holds more than the planned value. That is allowed.
	funded := amount + 777
	ref := encode(map[string]any{"txid": txidToRPC(fund), "vout": 1, "record": rec["record"], "refund_address": refundAddress})
	u.AddUtxoForTest([36]byte(pstb.Outpoint(fund, 1)), store.UtxoEntry{Height: 111, Value: funded, PkScript: decode(rec["scriptPubKey"])})
	u.SetTipHeightForTest(119)
	if _, c, m := execGetPSTBAnchor("regtest", paths, []json.RawMessage{ref}); c != 0 {
		t.Fatal(m)
	}
	release := map[string]any{"pubkeys": pubs}
	sweep := func() (any, int, string) {
		return execCreatePSTBSweep("regtest", paths, nil, []json.RawMessage{inputs, encode(outputs), encode(release), ref})
	}
	// Round 1: the legacy digest. It covers the commitment outpoint.
	planAny, c, m := sweep()
	if c != 0 {
		t.Fatal(m)
	}
	plan := planAny.(map[string]any)
	digest := decode(plan["ecdsa_digests"].([]string)[0])
	unsigned, err := wire.DeserializeTx(decode(plan["unsigned_tx"]))
	if err != nil || unsigned.LockTime != 109 || unsigned.Vin[0].Sequence != 0xfffffffe || len(unsigned.Vin) != 2 || plan["sighash"] != pstb.LegacyHash {
		t.Fatalf("missing legacy height lock: %v %v", err, plan)
	}
	checkDigest := func(wantMatch bool) {
		t.Helper()
		got, e := wire.CalcSignatureHashLegacy(append(script, 0x88, 0xac), 0x02, unsigned, 0)
		if e != nil || (got == [32]byte(digest)) != wantMatch {
			t.Fatalf("legacy signing digest, want match=%t: %v", wantMatch, e)
		}
	}
	checkDigest(true)
	unsigned.LockTime--
	checkDigest(false)
	unsigned.LockTime++
	unsigned.Vin[0].Sequence = wire.SequenceFinal
	checkDigest(false)
	unsigned.Vin[0].Sequence = 0xfffffffe
	unsigned.Vin[1].PrevIdx++
	checkDigest(false)
	unsigned.Vin[1].PrevIdx--
	unsigned.Vout[0].Value--
	checkDigest(true)
	release["ecdsa_signatures"] = []string{hex.EncodeToString(ecdsa.Sign(key, digest).Serialize())}
	release["prepare"] = true
	if _, c, _ := sweep(); c == 0 {
		t.Fatal("immature")
	}
	u.SetTipHeightForTest(120)
	result, c, m := sweep()
	if c != 0 {
		t.Fatal(m)
	}
	sig, err := signer.Sign([32]byte(decode(result.(map[string]any)["payment_digest"])))
	if err != nil {
		t.Fatal(err)
	}
	delete(release, "prepare")
	release["shrincs_signature"] = hex.EncodeToString(sig)
	final, c, m := sweep()
	if c != 0 {
		t.Fatal(m)
	}
	if final.(map[string]any)["fee_koinu"] != funded {
		t.Fatal("fee", final)
	}
	// The same record pays a new amount after a new release signature.
	// The old signature does not cover the new payment.
	paid := outputs
	for k := range outputs {
		outputs = map[string]any{k: 0.5}
	}
	if _, c, _ := sweep(); c == 0 {
		t.Fatal("old release signature accepted for a new payment")
	}
	delete(release, "shrincs_signature")
	release["prepare"] = true
	second, c, m := sweep()
	if c != 0 || second.(map[string]any)["payment_digest"] == result.(map[string]any)["payment_digest"] {
		t.Fatal("new payment needs a new digest", m)
	}
	sig2, err := signer.Sign([32]byte(decode(second.(map[string]any)["payment_digest"])))
	if err != nil {
		t.Fatal(err)
	}
	delete(release, "prepare")
	release["shrincs_signature"] = hex.EncodeToString(sig2)
	if res2, c, m := sweep(); c != 0 || res2.(map[string]any)["fee_koinu"] != funded+50000000 {
		t.Fatal("second sweep", m, res2)
	}
	outputs = paid
	release["shrincs_signature"] = hex.EncodeToString(sig)
	recovery := rec["recovery"].(map[string]any)
	actualSize := final.(map[string]any)["vsize"].(int)
	floor := consensus.FeeForSize(consensus.BlockMinTxFeePerKB(), actualSize)
	// The record sizes each legacy signature at its largest (72 bytes).
	if est := recovery["stateless_vsize"].(int); est < actualSize || est > actualSize+2 || recovery["stateless_standard_weight"] != true ||
		recovery["stateless_template_fee_koinu"].(int64) < floor {
		t.Fatalf("incorrect recovery estimate for %d vB: %v", actualSize, recovery)
	}
	refundParams := []json.RawMessage{ref, encode(1000000)}
	// A separate refund wallet must work without T0, the legacy coins or the migration key.
	refundPaths := paths
	if mode == "sponsor" {
		refundPaths = &DataPaths{ChainDataDir: t.TempDir(), ChainName: "regtest", Utxo: u}
		refundParams = append(refundParams, encode(map[string]any{"pq_key": req["refund_pubkey"], "prepare": true}))
	}
	refund := func() (any, int, string) { return execCreatePSTBRefund("regtest", refundPaths, refundParams) }
	u.SetTipHeightForTest(409)
	if _, c, _ := refund(); c == 0 {
		t.Fatal("early refund")
	}
	u.SetTipHeightForTest(410)
	if _, c, m := sweep(); c != 0 {
		t.Fatal("sweep expired", m)
	}
	if mode == "original" {
		if _, c, _ := refund(); c == 0 {
			t.Fatal("refund of non-refundable anchor")
		}
	} else {
		meta, code, msg := execGetPSTBAnchor("regtest", paths, []json.RawMessage{ref})
		if code != 0 || meta.(map[string]any)["refund_at"] != int64(411) {
			t.Fatal(meta, msg)
		}
		u.RemoveSpentOutpoint(legacy, 0)
		if _, c, _ := sweep(); c == 0 {
			t.Fatal("sweep with spent legacy input")
		}
		if mode == "sponsor" {
			// The fee fits the short signature but not the stateless fallback.
			prepare := refundParams[2]
			refundParams[1] = encode(1)
			if _, code, _ := refund(); code == 0 {
				t.Fatal("prepared a refund below the smallest relay floor")
			}
			refundParams[1] = encode(100000)
			shortPlan, code, msg := refund()
			if code != 0 {
				t.Fatal(msg)
			}
			quote := shortPlan.(map[string]any)
			if quote["stateless_relay_fee_koinu"] != consensus.FeeForSize(localMinRelayFeeFromPaths(refundPaths), 1571) {
				t.Fatal("incorrect stateless fee estimate")
			}
			shortDigest := [32]byte(decode(quote["refund_digest"]))
			long, e := refundExternal.Sign(shortDigest)
			if e != nil {
				t.Fatal(e)
			}
			refundParams[2] = encode(map[string]any{"pq_key": req["refund_pubkey"], "shrincs_signature": hex.EncodeToString(long)})
			if _, code, _ := refund(); code == 0 {
				t.Fatal("underfunded stateless signature")
			}
			short, e := refundExternal.Key.SignStateful(shortDigest, 0)
			if e != nil {
				t.Fatal(e)
			}
			refundParams[2] = encode(map[string]any{"pq_key": req["refund_pubkey"], "shrincs_signature": hex.EncodeToString(short)})
			signed, code, msg := refund()
			if code != 0 {
				t.Fatal(msg)
			}
			actual := signed.(map[string]any)
			shortTx, e := wire.DeserializeTx(decode(actual["hex"]))
			if e != nil || actual["vsize"] != consensus.TxPolicySize(shortTx) || actual["template_fee_koinu"] != consensus.FeeForSize(consensus.BlockMinTxFeePerKB(), consensus.TxPolicySize(shortTx)) {
				t.Fatal("incorrect signed refund size or fee", e)
			}
			refundParams[1], refundParams[2] = encode(1000000), prepare
			plan, code, msg := refund()
			if code != 0 {
				t.Fatal(msg)
			}
			d := [32]byte(decode(plan.(map[string]any)["refund_digest"]))
			rs, e := refundExternal.Sign(d)
			if e != nil {
				t.Fatal(e)
			}
			refundParams[2] = encode(map[string]any{"pq_key": req["refund_pubkey"], "shrincs_signature": hex.EncodeToString(rs)})
			refundParams[1] = encode(2000000)
			if _, code, _ := refund(); code == 0 {
				t.Fatal("modified fee")
			}
			refundParams[1] = encode(1000000)
		}
		result, code, msg := refund()
		if code != 0 {
			t.Fatal(msg)
		}
		response := result.(map[string]any)
		if response["below_template_fee"] != (int64(1000000) < response["template_fee_koinu"].(int64)) {
			t.Fatal("incorrect template fee warning")
		}
		raw := decode(response["hex"])
		tx, e := wire.DeserializeTx(raw)
		if e != nil || len(tx.Vin) != 1 || tx.Vin[0].Sequence != 300 || tx.Vout[0].Value != funded-1000000 || chain.WitnessAddressFromScript(net, tx.Vout[0].PkScript) != refundAddress {
			t.Fatal("bad refund", e)
		}
	}
	u.RemoveSpentOutpoint(fund, 1)
	if _, c, _ := refund(); c == 0 {
		t.Fatal("refund after spend")
	}
	if _, c, _ := sweep(); c == 0 {
		t.Fatal("released without funding")
	}
}
