// SPDX-License-Identifier: MIT
package pstb

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Published DIP-PSTB serialization vector, not a live transaction.
//
//go:embed testdata/dip.txt
var vector string

func TestDIPVector(t *testing.T) {
	v := map[string][]byte{}
	for _, field := range strings.Fields(vector) {
		name, b, _ := strings.Cut(field, "=")
		data, err := hex.DecodeString(b)
		if err != nil {
			t.Fatal(err)
		}
		v[name] = data
	}
	check := func(name string, b []byte) {
		t.Helper()
		if !bytes.Equal(v[name], b) {
			t.Fatalf("%s: %x", name, b)
		}
	}
	tx, err := wire.DeserializeTx(v["TX"])
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := shrincs.GenerateKey(bytes.Repeat([]byte{9}, 48))
	if err != nil {
		t.Fatal(err)
	}
	check("P", pub[:])
	root, err := MigrationRoot(pub)
	if err != nil {
		t.Fatal(err)
	}
	check("R", root[:])
	genesis := [32]byte{1}
	script := tx.Vin[0].Script
	pk := script[len(script)-33:]
	keys, list := KeyList([][]byte{pk, pk})
	check("K", list)
	m := AuthorizationMessage(genesis, root, Outpoint(tx.Vin[0].PrevHash, 0), 5, keys)
	check("M", m[:])
	x := SignedID(tx)
	check("X", x[:])
	c := Record(m, x)
	check("C", c[:])
	if len(RecordScript(c)) != 38 || !bytes.Equal(RecordScript(c)[2:6], []byte("PSTB")) {
		t.Fatal("record tag")
	}
	proof := Proof{Height: 100, Position: 1, Carrier: v["CAR"]}
	for i := 0; i < 12; i++ {
		proof.Branch = append(proof.Branch, sha256.Sum256([]byte{byte(i)}))
	}
	mr := AnchorRoot(proof)
	check("MR", mr[:])
	prefix := BuildPrefix(pub, proof)
	if string(prefix[:4]) != "PMKB" {
		t.Fatal("P2MR reservation")
	}
	spent := []SpentOutput{{Value: 100000000, PkScript: chain.P2PKHScriptFromPubKeyHash([20]byte(chain.Hash160(pk)))}}
	d := PaymentDigest(genesis, tx, spent, prefix)
	check("D", d[:])
	sig, err := priv.SignStateless(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Vin[0].Witness = [][]byte{append(prefix, sig...)}
	ctx := Context{Genesis: genesis, Height: 1540, ActivationHeight: 50, Delay: DelayMainnet, MerkleRootAt: func(h int64) ([32]byte, bool) { return mr, h == 100 }}
	verify := func(want error) {
		t.Helper()
		_, err := VerifySweep(ctx, tx, spent, keys, 5)
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	verify(nil)
	ctx.Height--
	verify(ErrImmature)
	ctx.Height++
	ctx.Genesis[1]++
	verify(ErrRecord)
	ctx.Genesis[1]--
	spent[0].Value--
	verify(ErrPaymentSig)
	spent[0].Value++
	tx.Vout[1].Value++
	verify(ErrRecord)
	tx.Vout[1].Value--
	tx.Vout[1].PkScript[2] ^= 1
	verify(ErrRecord)
	tx.Vout[1].PkScript[2] ^= 1
	tx.Vout[0].Value--
	verify(ErrRecord)
	tx.Vout[0].Value++
	tx.Vin[0].Script[3] ^= 1
	verify(ErrRecord)
	tx.Vin[0].Script[3] ^= 1
	tx.Vin[0].Witness[0][0] = 'X'
	verify(ErrWitness)
	tx.Vin[0].Witness[0][0] = 'P'
	tx.Vin[0].Witness[0] = append(tx.Vin[0].Witness[0], 0)
	verify(ErrWitness)
}

func FuzzParseWitness(f *testing.F) {
	f.Add([]byte("PMKB"))
	f.Add([]byte("PSTB"))
	f.Fuzz(func(t *testing.T, b []byte) {
		w, err := ParseWitness(b)
		if err == nil && !bytes.Equal(BuildPrefix(w.PQKey, w.Proof), w.Prefix) {
			t.Fatal("noncanonical prefix")
		}
	})
}

func TestLegacyKeyFraming(t *testing.T) {
	// Structurally valid DER for (1,1). The script interpreter verifies ECDSA.
	s := append([]byte{9, 0x30, 6, 2, 1, 1, 2, 1, 1, 1, 33, 2}, make([]byte, 32)...)
	tx := &wire.Tx{Vin: []wire.TxIn{{Script: s}, {Script: s}}}
	if k, err := LegacyKeys(tx); err != nil || len(k) != 2 || !bytes.Equal(k[1], s[11:]) {
		t.Fatal(k, err)
	}
	for _, flag := range []byte{0, 2, 3, 0x81, 0x41} {
		b := bytes.Clone(s)
		b[9] = flag
		tx.Vin[1].Script = b
		if _, err := LegacyKeys(tx); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("accepted flag %x", flag)
		}
	}
	for _, bad := range [][]byte{nil, s[:10], s[:len(s)-1], append(bytes.Clone(s), 0), append([]byte{76}, s...), append(append(bytes.Clone(s[:10]), 76), s[10:]...)} {
		tx.Vin[1].Script = bad
		if _, err := LegacyKeys(tx); !errors.Is(err, ErrScriptSig) {
			t.Fatalf("accepted script %x", bad)
		}
	}
}
