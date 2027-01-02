// SPDX-License-Identifier: MIT

package consensus

import (
	"crypto/sha256"
	"testing"

	"dogego/secp256k1"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

func parityKey(seed string) (*secp256k1.PrivateKey, []byte) {
	s := sha256.Sum256([]byte(seed))
	k, p := secp256k1.PrivKeyFromBytes(s[:])
	return k, p.SerializeCompressed()
}

func paritySpend(t *testing.T, pk []byte, build func(tx *wire.Tx) []byte) *wire.Tx {
	t.Helper()
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{1}, PrevIdx: 0, Sequence: 0xffffffff}},
		Vout: []wire.TxOut{{Value: 1000, PkScript: []byte{0x51}}}}
	tx.Vin[0].Script = build(tx)
	return tx
}

func paritySig(t *testing.T, k *secp256k1.PrivateKey, pk []byte, tx *wire.Tx) []byte {
	t.Helper()
	d, err := wire.CalcSignatureHashLegacy(pk, 1, tx, 0)
	if err != nil {
		t.Fatal(err)
	}
	return append(ecdsa.Sign(k, d[:]).Serialize(), 1)
}

func parityPush(b []byte) []byte { return append([]byte{byte(len(b))}, b...) }

func parityReason(err error) string {
	if err == nil {
		return "ok"
	}
	return coreScriptErrorString(err)
}

// Core CheckPubKeyEncoding (script/interpreter.cpp) checks only the size
// and the first byte of a key under STRICTENC. A compressed-shaped key that
// is not on the curve passes; CPubKey::Verify then fails and OP_CHECKSIG
// applies NULLFAIL to the non-empty signature. With only the mandatory
// flags the script just ends false. A real Core node answers
// sendrawtransaction for such a P2PKH spend with
// "mandatory-script-verify-flag-failed (Signature must be zero for failed
// CHECK(MULTI)SIG operation)" (validation.cpp:1528 uses the error of the
// first, standard-flags check).
func TestP2PKHPubKeyNotOnCurveCore(t *testing.T) {
	k, _ := parityKey("parity-a")
	bad := append([]byte{0x02}, make([]byte, 32)...)
	bad[32] = 5
	h := hash160(bad)
	pk := append(append([]byte{0x76, 0xa9, 0x14}, h[:]...), 0x88, 0xac)
	tx := paritySpend(t, pk, func(tx *wire.Tx) []byte {
		return append(parityPush(paritySig(t, k, pk, tx)), parityPush(bad)...)
	})
	if got := parityReason(verifyInputEval(tx, 0, pk, coreStandardScriptFlags)); got != "Signature must be zero for failed CHECK(MULTI)SIG operation" {
		t.Fatalf("standard flags: %q", got)
	}
	if got := parityReason(verifyInputEval(tx, 0, pk, ScriptVerifyP2SH)); got != coreScriptErrors[ScriptErrEvalFalse] {
		t.Fatalf("mandatory flags: %q", got)
	}
	// Wrong prefix byte: still PUBKEYTYPE, as in Core.
	hy := append([]byte(nil), bad...)
	hy[0] = 0x05
	h2 := hash160(hy)
	pk2 := append(append([]byte{0x76, 0xa9, 0x14}, h2[:]...), 0x88, 0xac)
	tx2 := paritySpend(t, pk2, func(tx *wire.Tx) []byte {
		return append(parityPush(paritySig(t, k, pk2, tx)), parityPush(hy)...)
	})
	if got := parityReason(verifyInputEval(tx2, 0, pk2, coreStandardScriptFlags)); got != coreScriptErrors[ScriptErrPubKeyType] {
		t.Fatalf("bad prefix: %q", got)
	}
}

// Core OP_CHECKMULTISIG (script/interpreter.cpp) tries the keys from the
// last one and moves to the next key when a signature does not match; it
// applies NULLFAIL only after the loop, to the signatures left when the
// whole check failed. So a 1-of-2 multisig signed by the first key is
// standard: a real Core node accepts it into the mempool.
func TestMultisigFirstKeyStandardCore(t *testing.T) {
	k1, p1 := parityKey("parity-m1")
	_, p2 := parityKey("parity-m2")
	bad := append([]byte{0x03}, make([]byte, 32)...)
	for _, keys := range [][][]byte{{p1, p2}, {p1, bad}} {
		pk := []byte{0x51}
		for _, p := range keys {
			pk = append(pk, parityPush(p)...)
		}
		pk = append(pk, 0x52, 0xae)
		tx := paritySpend(t, pk, func(tx *wire.Tx) []byte {
			return append([]byte{0x00}, parityPush(paritySig(t, k1, pk, tx))...)
		})
		if err := verifyInputEval(tx, 0, pk, coreStandardScriptFlags); err != nil {
			t.Fatalf("1-of-2 signed by the first key: %v", err)
		}
		// NULLFAIL still applies when the whole check fails.
		wrong := paritySpend(t, pk, func(tx *wire.Tx) []byte {
			sig := paritySig(t, k1, pk, tx)
			sig[10] ^= 1
			return append([]byte{0x00}, parityPush(sig)...)
		})
		if got := parityReason(verifyInputEval(wrong, 0, pk, coreStandardScriptFlags)); got != coreScriptErrors[ScriptErrSigNullFail] {
			t.Fatalf("failed multisig: %q", got)
		}
	}
	// Core checks the signature encoding before the key encoding, so a
	// non-DER signature against a bad-prefix key reports the signature.
	pk := append(append([]byte{0x51, 33, 0x05}, make([]byte, 32)...), 0x51, 0xae)
	tx := paritySpend(t, pk, func(tx *wire.Tx) []byte { return []byte{0x00, 0x02, 0x30, 0x01} })
	if got := parityReason(verifyInputEval(tx, 0, pk, coreStandardScriptFlags)); got != coreScriptErrors[ScriptErrSigDer] {
		t.Fatalf("encoding order: %q", got)
	}
}
