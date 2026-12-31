// SPDX-License-Identifier: MIT
package rpc

import (
	"bytes"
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
		{695, 1445, 895},
		{39250, 40000, 39450},
		{39251, 40001, 39451},
		{39800, 40550, 40000},
	} {
		n := tc.n
		tx := &wire.Tx{Version: 2, Vin: make([]wire.TxIn, n), Vout: []wire.TxOut{{PkScript: make([]byte, 34)}}}
		plan, err := recoveryPlan(tx, recordSigner{Funding: 1})
		if len(tx.Vin) != n || (err != nil) != (tc.stateless > p2mr.MaxTxCost) {
			t.Fatalf("%d inputs: wrong recovery decision or mutated template: %v", n, err)
		}
		if err == nil && (plan["sighash"] != 0x81 || plan["stateless_cost"] != tc.stateless) {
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
	for _, mode := range []string{"other wallet", "same wallet"} {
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
	// Every record is refundable by the migration key. The old refund
	// options are gone.
	for _, old := range []string{"refund_address", "refund_pubkey"} {
		req[old] = hex.EncodeToString(pk)
		if _, code, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); code == 0 {
			t.Fatal("record accepted " + old)
		}
		delete(req, old)
	}
	refundAddress := chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(root))
	refundExternal := signer
	pkHex := hex.EncodeToString(pk)
	var amount int64 = 10000000
	req["funding_koinu"] = amount
	// Round 1: the legacy digest for T0. T0 has the legacy input and one
	// output, which pays every legacy koinu to the migration address.
	plan := record()
	digest := decode(plan["ecdsa_digests"].([]string)[0])
	unsigned, err := wire.DeserializeTx(decode(plan["unsigned_tx"]))
	if err != nil || unsigned.LockTime != 109 || len(unsigned.Vin) != 1 || unsigned.Vin[0].Sequence != 0xfffffffe || plan["sighash"] != pstb.LegacyHash ||
		len(unsigned.Vout) != 1 || unsigned.Vout[0].Value != 100000000 || !bytes.Equal(unsigned.Vout[0].PkScript, p2mr.ScriptPubKey(root)) || plan["complete"] != false {
		t.Fatalf("bad template: %v %v", err, plan)
	}
	checkDigest := func(wantMatch bool) {
		t.Helper()
		got, e := wire.CalcSignatureHashLegacy(append(script, 0x88, 0xac), 0x81, unsigned, 0)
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
	// The signature covers the output value and script.
	unsigned.Vout[0].Value--
	checkDigest(false)
	unsigned.Vout[0].Value++
	unsigned.Vout[0].PkScript[5] ^= 1
	checkDigest(false)
	unsigned.Vout[0].PkScript[5] ^= 1
	// It does not cover other inputs: the commitment input comes later.
	unsigned.Vin = append(unsigned.Vin, wire.TxIn{PrevHash: fund, PrevIdx: 1, Sequence: 10})
	checkDigest(true)
	// Another output value gives another digest.
	req["output_koinu"] = 100000000 - 5
	if other := record(); other["ecdsa_digests"].([]string)[0] == plan["ecdsa_digests"].([]string)[0] || other["output_koinu"] != int64(100000000-5) {
		t.Fatal("output_koinu ignored")
	}
	req["output_koinu"] = 100000000 + amount + 1
	if _, c, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); c == 0 {
		t.Fatal("output above the legacy inputs plus planned funding")
	}
	delete(req, "output_koinu")
	// Round 2: the record exists only with valid signatures.
	bad := ecdsa.Sign(key, make([]byte, 32)).Serialize()
	req["ecdsa_signatures"] = []string{hex.EncodeToString(bad)}
	if _, c, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); c == 0 {
		t.Fatal("record accepted a signature over another digest")
	}
	req["ecdsa_signatures"] = []string{hex.EncodeToString(ecdsa.Sign(key, digest).Serialize())}
	rec := record()
	if rec["complete"] != true || rec["output_koinu"] != int64(100000000) || rec["available_koinu"] != 100000000+amount || len(rec["template_txid"].(string)) != 64 {
		t.Fatal(rec)
	}
	// The planned funding value is not inside the record.
	req["funding_koinu"] = amount + 1
	if other := record(); other["record"] != rec["record"] || other["scriptPubKey"] != rec["scriptPubKey"] {
		t.Fatal("funding value changed the record")
	}
	req["funding_koinu"] = amount
	rec = record()
	// The output always pays the migration address. Other outputs are refused.
	req["planned_outputs"] = map[string]any{chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey([32]byte{9})): 1}
	if _, c, _ := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr}); c == 0 {
		t.Fatal("record accepted planned outputs")
	}
	delete(req, "planned_outputs")
	// The commitment holds more than the planned value. That is allowed.
	funded := amount + 777
	// The anchor names R only for a wallet that has not saved the record.
	anchor := map[string]any{"txid": txidToRPC(fund), "vout": 1, "record": rec["record"]}
	if mode == "other wallet" {
		anchor["migration_root"] = hex.EncodeToString(root[:])
	}
	ref := encode(anchor)
	if rec["refund_delay"] != int64(300) || len(decode(rec["scriptPubKey"])) != 34 {
		t.Fatal("refundable record expected", rec)
	}
	u.AddUtxoForTest([36]byte(pstb.Outpoint(fund, 1)), store.UtxoEntry{Height: 111, Value: funded, PkScript: decode(rec["scriptPubKey"])})
	u.SetTipHeightForTest(119)
	if _, c, m := execGetPSTBAnchor("regtest", paths, []json.RawMessage{ref}); c != 0 {
		t.Fatal(m)
	}
	// The sweep has nothing to pick: T0 plus the commitment input.
	release := map[string]any{"pubkeys": pubs, "prepare": true}
	sweep := func() (any, int, string) {
		return execCreatePSTBSweep("regtest", paths, nil, []json.RawMessage{inputs, encode(release), ref})
	}
	if _, c, _ := sweep(); c == 0 {
		t.Fatal("immature")
	}
	u.SetTipHeightForTest(120)
	release["ecdsa_signatures"] = req["ecdsa_signatures"]
	if _, c, _ := sweep(); c == 0 {
		t.Fatal("sweep accepted legacy signatures: they belong to the record")
	}
	delete(release, "ecdsa_signatures")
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
	// The fee is exactly the commitment value: the output took every
	// legacy koinu.
	swept, err := wire.DeserializeTx(decode(final.(map[string]any)["hex"]))
	if err != nil || final.(map[string]any)["fee_koinu"] != funded || len(swept.Vout) != 1 || swept.Vout[0].Value != 100000000 ||
		!bytes.Equal(swept.Vout[0].PkScript, p2mr.ScriptPubKey(root)) || len(swept.Vin) != 2 {
		t.Fatal("sweep shape or fee", err, final)
	}
	recovery := rec["recovery"].(map[string]any)
	actualSize := final.(map[string]any)["vsize"].(int)
	floor := consensus.FeeForSize(consensus.BlockMinTxFeePerKB(), actualSize)
	// The signed T0 is final, so the size is exact.
	if est := recovery["stateless_vsize"].(int); est != actualSize || recovery["stateless_standard_weight"] != true ||
		recovery["stateless_template_fee_koinu"].(int64) < floor {
		t.Fatalf("incorrect recovery estimate for %d vB: %v", actualSize, recovery)
	}
	// The migration key signs the refund. Another wallet needs only the
	// anchor with migration_root, not the record or the legacy coins.
	refundParams := []json.RawMessage{ref, encode(1000000), encode(map[string]any{"pq_key": pkHex, "prepare": true})}
	refundPaths := paths
	if mode == "other wallet" {
		refundPaths = &DataPaths{ChainDataDir: t.TempDir(), ChainName: "regtest", Utxo: u}
		bare := encode(map[string]any{"txid": txidToRPC(fund), "vout": 1, "record": rec["record"]})
		if _, c, _ := execGetPSTBAnchor("regtest", refundPaths, []json.RawMessage{bare}); c == 0 {
			t.Fatal("anchor without migration_root in a wallet without the record")
		}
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
	{
		meta, code, msg := execGetPSTBAnchor("regtest", paths, []json.RawMessage{ref})
		if code != 0 || meta.(map[string]any)["refund_at"] != int64(411) {
			t.Fatal(meta, msg)
		}
		u.RemoveSpentOutpoint(legacy, 0)
		if _, c, _ := sweep(); c == 0 {
			t.Fatal("sweep with spent legacy input")
		}
		{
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
			refundParams[2] = encode(map[string]any{"pq_key": pkHex, "shrincs_signature": hex.EncodeToString(long)})
			if _, code, _ := refund(); code == 0 {
				t.Fatal("underfunded stateless signature")
			}
			short, e := refundExternal.Key.SignStateful(shortDigest, 0)
			if e != nil {
				t.Fatal(e)
			}
			refundParams[2] = encode(map[string]any{"pq_key": pkHex, "shrincs_signature": hex.EncodeToString(short)})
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
			refundParams[2] = encode(map[string]any{"pq_key": pkHex, "shrincs_signature": hex.EncodeToString(rs)})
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
