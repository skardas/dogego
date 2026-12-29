// SPDX-License-Identifier: MIT

package consensus

import (
	"encoding/hex"
	"testing"

	"dogego/wire"
)

// Dogecoin Core 13ab626ec, src/test/data/tx_valid.json, lines 53-57.
// Use the upstream signature, independent of our own signing code.
func TestCoreLegacySingleMissingOutput(t *testing.T) {
	raw, err := hex.DecodeString("01000000020002000000000000000000000000000000000000000000000000000000000000000000" +
		"000151ffffffff000100000000000000000000000000000000000000000000000000000000000000" +
		"0000006b483045022100c9cdd08798a28af9d1baf44a6c77bcc7e279f47dc487c8c899911bc48fea" +
		"ffcc0220503c5c50ae3998a733263c5c0f7061b483e2b56c4c41b456e7d2f5a78a74c077032102d5" +
		"c25adb51b61339d2b05315791e21bbe80ea470a49db0135720983c905aace0ffffffff0100000000" +
		"00000000015100000000")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := hex.DecodeString("76a914e52b482f2faa8ecbf0db344f93c84ac908557f3388ac")
	if err != nil {
		t.Fatal(err)
	}
	view := mapView{
		outpointKey(tx.Vin[0].PrevHash, 0): {PkScript: []byte{0x51}},
		outpointKey(tx.Vin[1].PrevHash, 0): {PkScript: spk},
	}
	if err := VerifyScriptFlags(tx, view, ScriptVerifyP2SH); err != nil {
		t.Fatal(err)
	}
	if err := verifyInputP2PKH(tx, 1, spk, ScriptVerifyStrictEnc); err != nil {
		t.Fatal(err)
	}
	// Adding the matching output changes the digest. The same signature must fail.
	tx.Vout = append(tx.Vout, wire.TxOut{PkScript: []byte{0x51}})
	if err := VerifyScriptFlags(tx, view, ScriptVerifyP2SH); err == nil {
		t.Fatal("accepted constant-one signature with matching output")
	}
}

func TestLegacySingleHashTypeMask(t *testing.T) {
	k := scnNewLegacyKey(0x31)
	spk := append(buildSinglePushScript(k.pub), 0xac)
	tx := &wire.Tx{Version: 1, Vin: make([]wire.TxIn, 2), Vout: []wire.TxOut{{Value: 10, PkScript: []byte{0x51}}}}
	for _, ht := range []uint32{0x03, 0x83, 0x23, 0x07, 0x87} {
		sig := k.sigPush(t, tx, 1, spk, ht)
		tx.Vin[1].Script = buildSinglePushScript(sig)
		if err := verifyInputP2PK(tx, 1, spk, 0); err != nil {
			t.Errorf("P2PK %x: %v", ht, err)
		}
		if err := checkMultisigSignature(tx, 1, spk, sig, k.pub, 0); err != nil {
			t.Errorf("multisig %x: %v", ht, err)
		}
		if ok, e := evalCheckSig(tx, 1, spk, sig, k.pub, 0); !ok || e != ScriptErrOK {
			t.Errorf("CHECKSIG %x: %v", ht, e)
		}
		defined := ht == 0x03 || ht == 0x83
		if ok, _ := evalCheckSig(tx, 1, spk, sig, k.pub, ScriptVerifyStrictEnc); ok != defined {
			t.Errorf("STRICTENC %x: %v", ht, ok)
		}
		tx.Vout[0].Value++
		if ok, _ := evalCheckSig(tx, 1, spk, sig, k.pub, 0); ok != (ht&0x1f == 0x03) {
			t.Errorf("output commitment %x: %v", ht, ok)
		}
	}
}
