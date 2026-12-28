// SPDX-License-Identifier: MIT

package wire

import (
	"bytes"
	"errors"
	"testing"
)

// Core's ReadCompactSize throws on non-minimal encodings, so a transaction
// or block using one is invalid; txid/wtxid/weight are computed over the
// canonical form and would otherwise hide the padding.
func TestCompactSizeCanonical(t *testing.T) {
	for _, c := range []struct {
		in   []byte
		want uint64
		ok   bool
	}{
		{[]byte{0xfc}, 0xfc, true},
		{[]byte{0xfd, 0xfd, 0x00}, 0xfd, true},
		{[]byte{0xfd, 0xfc, 0x00}, 0, false},
		{[]byte{0xfd, 0x01, 0x00}, 0, false},
		{[]byte{0xfe, 0x00, 0x00, 0x01, 0x00}, 0x10000, true},
		{[]byte{0xfe, 0xff, 0xff, 0x00, 0x00}, 0, false},
		{[]byte{0xfe, 0, 0, 0, 2}, maxCompactSize, true},
		{[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, 0, false},
	} {
		got, err := ReadCompactSize(bytes.NewReader(c.in))
		if c.ok && (err != nil || got != c.want) {
			t.Fatalf("%x: got %d %v", c.in, got, err)
		}
		if !c.ok && !errors.Is(err, ErrNonCanonicalCompactSize) {
			t.Fatalf("%x: accepted (%d)", c.in, got)
		}
		off := 0
		got2, err2 := readVarIntAt(c.in, &off)
		if c.ok != (err2 == nil) || (c.ok && got2 != c.want) {
			t.Fatalf("readVarIntAt %x: got %d %v", c.in, got2, err2)
		}
		// Round trip of canonical values.
		if c.ok {
			var b bytes.Buffer
			if err := WriteCompactSize(&b, c.want); err != nil || !bytes.Equal(b.Bytes(), c.in) {
				t.Fatalf("write %d: %x", c.want, b.Bytes())
			}
			if CompactSizeLen(c.want) != len(c.in) {
				t.Fatalf("len %d", c.want)
			}
		}
	}
}

// A witness transaction whose item length uses a padded CompactSize is
// rejected instead of being accepted with a re-serialized txid.
func TestReadTxRejectsNonCanonicalWitnessLength(t *testing.T) {
	tx := &Tx{
		Version: 2,
		Vin:     []TxIn{{PrevIdx: 1, Sequence: 0xffffffff, Witness: [][]byte{{1, 2, 3}}}},
		Vout:    []TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DeserializeTx(raw); err != nil {
		t.Fatal(err)
	}
	// Witness: count 01, item length 03 → fd 03 00.
	i := bytes.Index(raw, []byte{0x01, 0x03, 1, 2, 3})
	if i < 0 {
		t.Fatal("witness not found")
	}
	bad := append(append(append([]byte(nil), raw[:i+1]...), 0xfd, 0x03, 0x00), raw[i+2:]...)
	if _, err := DeserializeTx(bad); err == nil {
		t.Fatal("padded witness length accepted")
	}
}

func TestCompactSizeRange(t *testing.T) {
	for _, n := range []uint64{maxCompactSize + 1, 1 << 32} {
		var b bytes.Buffer
		if err := WriteCompactSize(&b, n); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadCompactSize(&b); !errors.Is(err, errCompactSizeTooLarge) {
			t.Fatalf("size %d: got %v, want range error", n, err)
		}
	}
}
