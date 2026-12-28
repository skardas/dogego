// SPDX-License-Identifier: MIT

package shrincs

import (
	"testing"
)

// fixture returns the public key, message and signature of vector key/sig.
func fixture(t testing.TB, key string, idx int) ([]byte, [32]byte, []byte) {
	t.Helper()
	for _, k := range loadVectors(t).Keys {
		if k.Name == key {
			s := k.Sigs[idx]
			return unhex(t, k.PK), msg32(t, s.Msg), unhex(t, s.Sig)
		}
	}
	t.Fatalf("no vector %s", key)
	return nil, [32]byte{}, nil
}

// TestBitFlipsEveryByte flips one bit in every byte of a stateful
// (depth 8: indicator, R, index, counter, WOTS+C chains, auth path) and a
// stateless (indicator, R, FORS, five XMSS layers) signature.
func TestBitFlipsEveryByte(t *testing.T) {
	cases := []struct {
		key string
		idx int
	}{
		{"unbalanced8", 2},   // depth 8, index 1
		{"unbalanced255", 3}, // depth 65, 8-byte index
		{"balanced10", 0},    // depth 10, index 1000, 2-byte index
		{"unbalanced8", 4},   // stateless
	}
	for _, c := range cases {
		pk, m, sig := fixture(t, c.key, c.idx)
		if !Verify(pk, sig, m) {
			t.Fatalf("%s/%d: fixture rejected", c.key, c.idx)
		}
		step := 1
		if testing.Short() && len(sig) > 1000 {
			step = 13
		}
		for p := 0; p < len(sig); p += step {
			for _, bit := range []uint{uint(p % 8), 7} {
				b := append([]byte(nil), sig...)
				b[p] ^= 1 << bit
				if Verify(pk, b, m) {
					t.Fatalf("%s/%d: flip byte %d bit %d accepted", c.key, c.idx, p, bit)
				}
			}
		}
	}
}

func TestRejects(t *testing.T) {
	for _, c := range []struct {
		key string
		idx int
	}{{"unbalanced8", 0}, {"unbalanced255", 0}, {"balanced4", 1}, {"unbalanced8", 4}} {
		pk, m, sig := fixture(t, c.key, c.idx)
		name := c.key
		// wrong message, every byte
		for i := 0; i < 32; i++ {
			mm := m
			mm[i] ^= 0x01
			if Verify(pk, sig, mm) {
				t.Fatalf("%s: wrong message byte %d accepted", name, i)
			}
		}
		// wrong public key, every byte, and wrong lengths
		for i := 0; i < 48; i++ {
			pp := append([]byte(nil), pk...)
			pp[i] ^= 0x01
			if Verify(pp, sig, m) {
				t.Fatalf("%s: wrong pk byte %d accepted", name, i)
			}
		}
		for _, pp := range [][]byte{nil, pk[:47], append(append([]byte(nil), pk...), 0)} {
			if Verify(pp, sig, m) {
				t.Fatalf("%s: pk of length %d accepted", name, len(pp))
			}
		}
		// wrong context
		if VerifyContext([]byte("dogecoin/segwit-p2mr/v2"), pk, sig, m) || VerifyContext(make([]byte, 256), pk, sig, m) {
			t.Fatalf("%s: wrong context accepted", name)
		}
		// truncation and extension
		for _, n := range []int{0, 1, 17, len(sig) - 16, len(sig) - 1} {
			if Verify(pk, sig[:n], m) {
				t.Fatalf("%s: truncated to %d accepted", name, n)
			}
		}
		for _, tail := range [][]byte{{0}, {1}, make([]byte, 16)} {
			if Verify(pk, append(append([]byte(nil), sig...), tail...), m) {
				t.Fatalf("%s: extended by %d accepted", name, len(tail))
			}
		}
		// every other indicator, with the length fixed up to match it
		for ind := 0; ind < 256; ind++ {
			if byte(ind) == sig[0] {
				continue
			}
			b := make([]byte, SignatureSize(byte(ind)))
			copy(b, sig)
			b[0] = byte(ind)
			if Verify(pk, b, m) {
				t.Fatalf("%s: indicator %d accepted", name, ind)
			}
			if Verify(pk, append([]byte{byte(ind)}, sig[1:]...), m) {
				t.Fatalf("%s: relabelled indicator %d accepted", name, ind)
			}
		}
	}
}

// TestIndexOutOfRange checks that a leaf index >= 2^depth is rejected even
// though it fits the index field (as the prototype verifier does).
func TestIndexOutOfRange(t *testing.T) {
	pk, m, sig := fixture(t, "unbalanced8", 0) // depth 1, index 1
	if sig[0] != 254 || sig[17] != 1 {
		t.Fatalf("unexpected fixture %d %d", sig[0], sig[17])
	}
	for _, v := range []byte{2, 3, 0x81, 0xff} {
		b := append([]byte(nil), sig...)
		b[17] = v
		if Verify(pk, b, m) {
			t.Fatalf("index %d accepted at depth 1", v)
		}
	}
}

func FuzzVerify(f *testing.F) {
	v := loadVectors(f)
	for _, k := range v.Keys {
		for _, s := range k.Sigs {
			f.Add(unhex(f, k.PK), unhex(f, s.Sig), unhex(f, s.Msg))
		}
	}
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(make([]byte, 48), []byte{254}, make([]byte, 32))
	f.Add(make([]byte, 48), make([]byte, SignatureSize(0)), make([]byte, 32))
	f.Fuzz(func(t *testing.T, pk, sig, msg []byte) {
		var m [32]byte
		copy(m[:], msg)
		ok := Verify(pk, sig, m)
		if ok && (len(pk) != PublicKeySize || len(sig) == 0 || len(sig) != SignatureSize(sig[0])) {
			t.Fatal("accepted malformed input")
		}
	})
}
