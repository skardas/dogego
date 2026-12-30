// SPDX-License-Identifier: MIT
package pstb

import (
	"bytes"

	_ "embed"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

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
	// Generated with dips/tests/test_pstb.py and the independent SHRINCS reference.
	ctx := Context{Genesis: [32]byte(v["G"]), Height: 1540, CommitHeight: 50, ActivationHeight: 50, Delay: 1440}
	old := *tx
	old.Vin = old.Vin[:2]
	check("T0", old.SerializeForHash())
	keys, err := LegacyKeys(&old)
	if err != nil {
		t.Fatal(err)
	}
	spent := []SpentOutput{{3, 5000000000, v["PK0"]}, {4, 5000000000, v["PK1"]}, {100, 100000000, RecordScript([32]byte(v["C"]), 1440)}}
	check("ROOT", spent[2].PkScript[2:])
	for i, pk := range keys {
		key, err := secp256k1.ParsePubKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		sc := tx.Vin[i].Script
		sig, err := ecdsa.ParseDERSignature(sc[1:sc[0]])
		if err != nil {
			t.Fatal(err)
		}
		for _, candidate := range []*wire.Tx{&old, tx} {
			h, err := wire.CalcSignatureHashLegacy(spent[i].PkScript, LegacyHash, candidate, i)
			if err != nil || !sig.Verify(h[:], key) {
				t.Fatalf("input %d ECDSA mismatch: %v", i, err)
			}
		}
	}
	x, y := SignedID(&old), SignedID(tx)
	check("X", x[:])
	check("Y", y[:])
	tx.Vin[2].Witness = [][]byte{v["P"], v["S"], Body([32]byte(v["C"]), 1440), {Control}}
	d, err := ReleaseDigest(ctx, tx, spent)
	if err != nil {
		t.Fatal(err)
	}
	check("D", d[:])
	check("M", tx.Vout[1].PkScript[2:])
	if err := VerifySweep(ctx, tx, spent); err != nil {
		t.Fatal(err)
	}
	reject := func(name string) {
		t.Helper()
		if VerifySweep(ctx, tx, spent) == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	ctx.Height--
	reject("early")
	ctx.Height++
	spent[2].Height++
	reject("reorg")
	spent[2].Height--
	ctx.ActivationHeight = 101
	reject("before activation")
	ctx.ActivationHeight = 50
	spent[0].Height = 0
	reject("unknown birth")
	spent[0].Height = 3
	spent[1].Height++
	reject("changed birth")
	spent[1].Height--
	spent[2].Value++
	reject("changed funding amount")
	spent[2].Value--
	tx.Vin[2].PrevIdx++
	reject("release for another outpoint")
	tx.Vin[2].PrevIdx--
	tx.Vout[0].Value--
	reject("changed payment")
	tx.Vout[0].Value++
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	reject("changed order")
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	for _, seq := range []uint32{0, 1439, 1441, 1440 | 1<<22, 1440 | 1<<31} {
		tx.Vin[2].Sequence = seq
		reject("sequence")
	}
	tx.Vin[2].Sequence = 1440
	tx.Vin[2].Witness[1][10] ^= 1
	reject("modified signature")
}

func TestLegacyKeyFraming(t *testing.T) {
	// Structurally valid DER for (1,1). The script interpreter verifies ECDSA.
	s := append([]byte{9, 0x30, 6, 2, 1, 1, 2, 1, 1, LegacyHash, 33, 2}, make([]byte, 32)...)
	tx := &wire.Tx{Vin: []wire.TxIn{{Script: s}, {Script: s}}}
	if k, err := LegacyKeys(tx); err != nil || len(k) != 2 || !bytes.Equal(k[1], s[11:]) {
		t.Fatal(k, err)
	}
	// Keep the direct pushes, lengths and 0x81 unchanged. Check each
	// legacy input independently of ordinary BIP66 deployment and ECDSA.
	for i := range tx.Vin {
		for _, offset := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
			b := bytes.Clone(s)
			b[offset] = 0x80
			tx.Vin[i].Script = b
			if _, err := LegacyKeys(tx); !errors.Is(err, ErrScriptSig) {
				t.Fatalf("accepted malformed DER in input %d at %d", i, offset)
			}
		}
		tx.Vin[i].Script = s
	}
	for _, flag := range []byte{0, 2, 3, 1, 0x41} {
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
