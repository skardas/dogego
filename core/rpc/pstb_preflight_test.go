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
	for _, n := range []int{1, 64, 695, 696} {
		tx := &wire.Tx{Version: 2, Vin: make([]wire.TxIn, n), Vout: []wire.TxOut{{PkScript: make([]byte, 34)}, {PkScript: pstb.AuthorizationScript([32]byte{})}}}
		plan, err := recoveryPlan(tx, recordSigner{Funding: 1})
		if n == 696 {
			if err == nil {
				t.Fatal("accepted over budget")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(tx.Vin) != n || plan["sighash"] != 0x81 {
			t.Fatal("template mutated or wrong sighash")
		}
		tx.Vin = append(tx.Vin, wire.TxIn{})
		cost, err := checkRecovery(tx)
		if err != nil || plan["stateless_cost"] != cost {
			t.Fatal("cost mismatch")
		}
	}
}

// Exercise both external signing rounds with an in-memory branch UTXO view.
func TestPSTBFundedRPC(t *testing.T) {
	net := chain.Regtest
	hp, hs := consensus.P2MRActivationHeight(net), consensus.PSTBActivationHeight(net)
	defer func() {
		consensus.SetRegtestPSTBHeight(consensus.NoActivationHeight)
		consensus.SetRegtestP2MRHeight(hp)
		consensus.SetRegtestPSTBHeight(hs)
	}()
	if err := consensus.SetRegtestP2MRHeight(100); err != nil {
		t.Fatal(err)
	}
	if err := consensus.SetRegtestPSTBHeight(110); err != nil {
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
	req := map[string]any{"funding_koinu": 1000000, "planned_outputs": outputs, "pubkeys": pubs, "pq_key": hex.EncodeToString(pk)}
	addr := encode(chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(root)))
	record := func() map[string]any {
		res, c, m := execCreatePSTBRecord("regtest", paths, nil, []json.RawMessage{inputs, encode(req), addr})
		if c != 0 {
			t.Fatal(m)
		}
		return res.(map[string]any)
	}
	plan := record()
	digest := decode(plan["ecdsa_digests"].([]string)[0])
	req["ecdsa_signatures"] = []string{hex.EncodeToString(ecdsa.Sign(key, digest).Serialize())}
	rec := record()
	if rec["fee_koinu"] != int64(1000000) {
		t.Fatal(rec)
	}
	ref := encode(map[string]any{"txid": txidToRPC(fund), "vout": 1, "record": rec["record"]})
	u.AddUtxoForTest([36]byte(pstb.Outpoint(fund, 1)), store.UtxoEntry{Height: 111, Value: 1000000, PkScript: decode(rec["scriptPubKey"])})
	u.SetTipHeightForTest(119)
	if _, c, m := execGetPSTBAnchor("regtest", paths, []json.RawMessage{ref}); c != 0 {
		t.Fatal(m)
	}
	release := map[string]any{"pubkeys": pubs, "prepare": true}
	sweep := func() (any, int, string) {
		return execCreatePSTBSweep("regtest", paths, nil, []json.RawMessage{inputs, encode(outputs), encode(release), ref})
	}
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
	if _, c, m := sweep(); c != 0 {
		t.Fatal(m)
	}
	u.RemoveSpentOutpoint(fund, 1)
	if _, c, _ := sweep(); c == 0 {
		t.Fatal("released without funding")
	}
}
