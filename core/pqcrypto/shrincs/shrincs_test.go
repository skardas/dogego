// SPDX-License-Identifier: MIT

package shrincs

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
)

type vecSig struct {
	StateCtr  *uint64 `json:"state_ctr"`
	OptRand   *string `json:"opt_rand"`
	Ctx       string  `json:"ctx"`
	Msg       string  `json:"msg"`
	Indicator int     `json:"indicator"`
	Sig       string  `json:"sig"`
}

type vecKey struct {
	Name      string   `json:"name"`
	Seed      string   `json:"seed"`
	Structure string   `json:"structure"`
	SK        string   `json:"sk"`
	PK        string   `json:"pk"`
	Sigs      []vecSig `json:"sigs"`
}

type vecFile struct {
	Keys []vecKey `json:"keys"`
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func msg32(t testing.TB, s string) (m [32]byte) {
	t.Helper()
	b := unhex(t, s)
	if len(b) != 32 {
		t.Fatalf("message length %d", len(b))
	}
	copy(m[:], b)
	return m
}

func loadVectors(t testing.TB) vecFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vecFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Keys) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

var (
	keyCacheMu sync.Mutex
	keyCache   = map[string]*PrivateKey{}
)

// vectorKey regenerates (and caches) the key of a vector entry.
func vectorKey(t testing.TB, k vecKey) *PrivateKey {
	t.Helper()
	keyCacheMu.Lock()
	defer keyCacheMu.Unlock()
	if sk, ok := keyCache[k.Name]; ok {
		return sk
	}
	st := unhex(t, k.Structure)
	_, sk, err := GenerateKeyWithStructure(unhex(t, k.Seed), Structure{Shape(st[0]), st[1]})
	if err != nil {
		t.Fatal(err)
	}
	keyCache[k.Name] = sk
	return sk
}

// TestVectors reproduces every key and signature of the Python reference byte for byte.
func TestVectors(t *testing.T) {
	for _, k := range loadVectors(t).Keys {
		k := k
		t.Run(k.Name, func(t *testing.T) {
			sk := vectorKey(t, k)
			pk := sk.Public()
			if !bytes.Equal(pk[:], unhex(t, k.PK)) {
				t.Fatalf("pk mismatch\n got %x\nwant %s", pk, k.PK)
			}
			if !bytes.Equal(sk.Bytes(), unhex(t, k.SK)) {
				t.Fatalf("sk mismatch")
			}
			for i, v := range k.Sigs {
				want := unhex(t, v.Sig)
				m := msg32(t, v.Msg)
				ctx := unhex(t, v.Ctx)
				if !VerifyContext(ctx, pk[:], want, m) {
					t.Fatalf("sig %d: reference signature rejected", i)
				}
				if bytes.Equal(ctx, []byte(SegwitP2MRContext)) && !Verify(pk[:], want, m) {
					t.Fatalf("sig %d: Verify rejected", i)
				}
				if len(want) != SignatureSize(want[0]) || int(want[0]) != v.Indicator {
					t.Fatalf("sig %d: size/indicator mismatch", i)
				}
				var got []byte
				var err error
				if v.StateCtr != nil {
					got, err = sk.signStatefulUnchecked(ctx, m, *v.StateCtr)
				} else {
					if testing.Short() {
						continue
					}
					var rnd []byte
					if v.OptRand != nil {
						rnd = unhex(t, *v.OptRand)
					}
					got, err = sk.SignStatelessContext(ctx, m, rnd)
				}
				if err != nil {
					t.Fatalf("sig %d: %v", i, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("sig %d (ctr %v): Go signature differs from reference", i, v.StateCtr)
				}
			}
		})
	}
}

// signStatefulUnchecked bypasses the in-memory reuse guard so cached vector
// keys can be signed with repeatedly.
func (sk *PrivateKey) signStatefulUnchecked(ctx []byte, msg [32]byte, ctr uint64) ([]byte, error) {
	index, depth, ok := sk.structure.Leaf(ctr)
	if !ok {
		return nil, ErrStateExhausted
	}
	return sk.signLeaf(ctx, msg, index, depth)
}

// TestPrototypeSelfTest checks the pinned vector from CheckSegWitP2MRBackends
// (dogecoin src/script/segwit_p2mr.cpp, a932417e9).
func TestPrototypeSelfTest(t *testing.T) {
	pk := unhex(t, "7777777777777777777777777777777773f9756092776e601cdc118ddcb73e576930c8de4e6dc1e47dece272aa4f0334")
	m := msg32(t, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	sig := unhex(t, "fedc3f721a51a92025c055470231f9dc6201000750296f76776dcdc9479fff8ef7ef0d42176e0557e1d35b8fc8ffa947f13ced7d922918ac111464446f9dc1fcd8be4d09d36de6a0ee7a4e0c448021b0f0ca830b6f4f1af827fc12e88279277f093e62f0f4bd20cdbcf2f5f99710c1d542ff0125110d0f39e0f8116a97917124981059d3b22d7f353440622ed75e778f32a6a6cd377dfa7c6f9063bcfbf9beb2fa774ebd757f419bf90584ab2b92080aefd1b015da7c3c1aa7486e3fd67777a44f33a6ad47d0cdf94274d8af88db0f31a62944b2fb55fd99276d58bf1175b3adac32150965f8c897ffc700318fc033e023904ad3dc20c805c724de9c8a326cbc97a72e486e74f7dfc0bcacd9a52dd18c5c1aa7b0100d379e394b444e512581e28e8eb0b373be810bef40c274afcb4dc3ae127380af062735d7fe1250400804f42f5d9e9a2bf806a823bd9639bb99d51253bfb377ccbaa0ab54352ed57c7049c4f408c17add25468a1a18e68e9bc9f917162b81310aeb7e579bb26c2ab51183870b8c04d3dafe87a04e2d657fb342828f89cfbbbbfa8d72e91faaebb0cac1230ce46a6bb585511e58c260ba2d803368f3da7c8e79cb1c521184f6a712e089d185601c0e4ca7507d89539d44e64a2caea1c6c24ce8779d8c3e22cba269bf8fbb1c1304305ee0f579e9f01052fe2533ce2e5441064383f8b88eaab8991806e1e16f55654672f13f8ded122ebd1aee46b0502449789519059f65d9f3fd0cb6e24f81e68d7b0a")
	if SignatureSize(255) != 5777 || SignatureSize(254) != 548 || SignatureSize(0) != 4615 {
		t.Fatal("size formula")
	}
	if !Verify(pk, sig, m) {
		t.Fatal("prototype self-test signature rejected")
	}
	m[0] ^= 0xff
	if Verify(pk, sig, m) {
		t.Fatal("prototype self-test accepted wrong message")
	}
}

func TestSignatureSize(t *testing.T) {
	for ind := 0; ind < 255; ind++ {
		depth := 255 - ind
		w := (depth + 7) / 8
		if depth >= 32 {
			w = 4
		}
		if got, want := SignatureSize(byte(ind)), 17+w+514+16*depth; got != want {
			t.Fatalf("indicator %d: %d != %d", ind, got, want)
		}
		if !IsStateful(byte(ind)) {
			t.Fatal("IsStateful")
		}
	}
	if IsStateful(StatelessIndicator) || SignatureSize(StatelessIndicator) != 5777 {
		t.Fatal("stateless")
	}
}

func TestStructure(t *testing.T) {
	bad := []Structure{{Unbalanced, 0}, {Balanced, 0}, {Balanced, MaxBalancedDepth + 1}, {2, 4}}
	for _, s := range bad {
		if _, _, err := GenerateKeyWithStructure(make([]byte, 48), s); !errors.Is(err, ErrInvalidStructure) {
			t.Fatalf("%+v accepted", s)
		}
	}
	if _, _, err := GenerateKey(make([]byte, 47)); !errors.Is(err, ErrInvalidSeed) {
		t.Fatal("short seed accepted")
	}
	u := Structure{Unbalanced, 3}
	want := [][2]uint64{{1, 1}, {1, 2}, {1, 3}, {0, 3}}
	for c, w := range want {
		i, d, ok := u.Leaf(uint64(c))
		if !ok || i != w[0] || uint64(d) != w[1] {
			t.Fatalf("leaf %d: %d %d %v", c, i, d, ok)
		}
	}
	if _, _, ok := u.Leaf(4); ok {
		t.Fatal("exhausted counter accepted")
	}
	if (Structure{Balanced, 5}).Capacity() != 32 || u.Capacity() != 4 {
		t.Fatal("capacity")
	}
}

func TestPrivateKeyRoundTrip(t *testing.T) {
	k := loadVectors(t).Keys[0]
	sk, err := ParsePrivateKey(unhex(t, k.SK))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk.Bytes(), unhex(t, k.SK)) {
		t.Fatal("round trip")
	}
	bad := unhex(t, k.SK)
	bad[70] ^= 1 // sf_root
	if _, err := ParsePrivateKey(bad); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("corrupted key accepted: %v", err)
	}
	if _, err := ParsePrivateKey(bad[:81]); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatal("short key accepted")
	}
}

func testKey(t testing.TB, s Structure) (PublicKey, *PrivateKey) {
	t.Helper()
	seed := make([]byte, 48)
	for i := range seed {
		seed[i] = byte(i*7 + int(s.Depth))
	}
	pk, sk, err := GenerateKeyWithStructure(seed, s)
	if err != nil {
		t.Fatal(err)
	}
	return pk, sk
}

func TestStatefulAllLeaves(t *testing.T) {
	for _, s := range []Structure{{Unbalanced, 5}, {Balanced, 3}} {
		pk, sk := testKey(t, s)
		for c := uint64(0); c < s.Capacity(); c++ {
			m := [32]byte{byte(c), 1, 2}
			sig, err := sk.SignStateful(m, c)
			if err != nil {
				t.Fatal(err)
			}
			if !Verify(pk[:], sig, m) {
				t.Fatalf("%+v ctr %d rejected", s, c)
			}
			if VerifyContext(nil, pk[:], sig, m) {
				t.Fatal("accepted under a different context")
			}
		}
		if _, err := sk.SignStateful([32]byte{}, s.Capacity()); !errors.Is(err, ErrStateExhausted) {
			t.Fatal("exhausted counter signed")
		}
	}
}

func TestCounterReuseRefused(t *testing.T) {
	_, sk := testKey(t, Structure{Unbalanced, 2})
	if _, err := sk.SignStateful([32]byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sk.SignStateful([32]byte{2}, 0); !errors.Is(err, ErrCounterReused) {
		t.Fatalf("reuse not refused: %v", err)
	}
}

func TestStatefulSigner(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 2})
	var persisted []uint64
	s := NewStatefulSigner(sk, 0, func(n uint64) error { persisted = append(persisted, n); return nil })
	for i := 0; i < 3; i++ {
		m := [32]byte{byte(i)}
		sig, ctr, err := s.Sign(m)
		if err != nil || ctr != uint64(i) || !Verify(pk[:], sig, m) {
			t.Fatalf("sign %d: %v", i, err)
		}
	}
	if _, _, err := s.Sign([32]byte{}); !errors.Is(err, ErrStateExhausted) || s.Remaining() != 0 {
		t.Fatal("expected exhaustion")
	}
	if len(persisted) != 3 || persisted[2] != 3 {
		t.Fatalf("persisted %v", persisted)
	}
	// A failing persist must not consume or use the counter.
	_, sk2 := testKey(t, Structure{Unbalanced, 3})
	fail := errors.New("disk full")
	s2 := NewStatefulSigner(sk2, 1, func(uint64) error { return fail })
	if _, _, err := s2.Sign([32]byte{}); !errors.Is(err, fail) || s2.Next() != 1 {
		t.Fatal("persist failure not propagated")
	}
}

func TestStatelessHedged(t *testing.T) {
	if testing.Short() {
		t.Skip("stateless signing")
	}
	pk, sk := testKey(t, Structure{Unbalanced, 1})
	m := [32]byte{9}
	a, err := sk.SignStateless(m, bytes.Repeat([]byte{1}, 16))
	if err != nil {
		t.Fatal(err)
	}
	b, err := sk.SignStateless(m, bytes.Repeat([]byte{2}, 16))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || !Verify(pk[:], a, m) || !Verify(pk[:], b, m) {
		t.Fatal("hedged stateless signatures")
	}
	if _, err := sk.SignStateless(m, []byte{1}); !errors.Is(err, ErrInvalidRandomness) {
		t.Fatal("bad randomness accepted")
	}
	if _, err := sk.SignStatelessContext(make([]byte, 256), m, nil); !errors.Is(err, ErrContextTooLong) {
		t.Fatal("long context accepted")
	}
	if _, err := sk.SignStatefulContext(make([]byte, 256), m, 0); !errors.Is(err, ErrContextTooLong) {
		t.Fatal("long context accepted")
	}
}
