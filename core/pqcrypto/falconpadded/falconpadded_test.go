package falconpadded

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vectorFile struct {
	GoSigned []struct {
		Seed, Rnd, PK, Msg, Sig string
		LiboqsAccepts           bool `json:"liboqs_accepts"`
	} `json:"go_signed"`
	LiboqsSigned []struct {
		PK, Msg, Sig string
	} `json:"liboqs_signed"`
	Negative []struct {
		Kind, PK, Msg, Sig string
		LiboqsAccepts      bool `json:"liboqs_accepts"`
		GoAccepts          bool `json:"go_accepts"`
	} `json:"negative"`
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadVectors(t testing.TB) *vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/liboqs_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.GoSigned) == 0 || len(v.LiboqsSigned) == 0 || len(v.Negative) == 0 {
		t.Fatal("empty vector file")
	}
	return &v
}

func testKey(t testing.TB) (pk, sk []byte) {
	t.Helper()
	seed := make([]byte, SeedSize)
	for i := range seed {
		seed[i] = byte(0x42 ^ i)
	}
	pk, sk, err := GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return pk, sk
}

func TestSizes(t *testing.T) {
	pk, sk := testKey(t)
	if len(pk) != PublicKeySize || pk[0] != 0x0A {
		t.Fatalf("pk len %d hdr %#x", len(pk), pk[0])
	}
	if len(sk) != PrivateKeySize || sk[0] != 0x5A {
		t.Fatalf("sk len %d hdr %#x", len(sk), sk[0])
	}
	sig, err := Sign(sk, []byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize || sig[0] != 0x3A {
		t.Fatalf("sig len %d hdr %#x", len(sig), sig[0])
	}
}

func TestGenerateKeyDeterministic(t *testing.T) {
	pk1, sk1 := testKey(t)
	pk2, sk2 := testKey(t)
	if !bytes.Equal(pk1, pk2) || !bytes.Equal(sk1, sk2) {
		t.Fatal("GenerateKey not deterministic")
	}
	for _, n := range []int{0, 32, 47, 49, 64} {
		if _, _, err := GenerateKey(make([]byte, n)); err != ErrSeedSize {
			t.Fatalf("seed len %d: err = %v", n, err)
		}
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pk, sk := testKey(t)
	iters := 20
	if testing.Short() {
		iters = 4
	}
	for i := 0; i < iters; i++ {
		msg := make([]byte, i*17)
		rand.Read(msg)
		sig, err := Sign(sk, msg, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !Verify(pk, msg, sig) {
			t.Fatalf("iter %d: valid signature rejected", i)
		}
	}
}

func TestSignBadKey(t *testing.T) {
	_, sk := testKey(t)
	if _, err := Sign(sk[:len(sk)-1], nil, nil); err != ErrPrivateKey {
		t.Fatalf("short sk: %v", err)
	}
	bad := append([]byte{}, sk...)
	bad[0] = 0x59
	if _, err := Sign(bad, nil, nil); err != ErrPrivateKey {
		t.Fatalf("bad header: %v", err)
	}
	bad = append([]byte{}, sk...)
	for i := 1; i < len(bad); i++ {
		bad[i] = 0x80 // -0 / out-of-range trimmed values
	}
	if _, err := Sign(bad, nil, nil); err != ErrPrivateKey {
		t.Fatalf("garbage sk: %v", err)
	}
}

// TestGoSignedVectors checks that Go reproduces, byte for byte, the
// signatures it produced when the vector file was generated, and that
// those signatures were accepted by liboqs OQS_SIG_verify at that time.
func TestGoSignedVectors(t *testing.T) {
	v := loadVectors(t)
	for i, e := range v.GoSigned {
		pk, sk, err := GenerateKey(unhex(t, e.Seed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pk, unhex(t, e.PK)) {
			t.Fatalf("vector %d: pk mismatch", i)
		}
		msg := unhex(t, e.Msg)
		sig, err := Sign(sk, msg, bytes.NewReader(unhex(t, e.Rnd)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sig, unhex(t, e.Sig)) {
			t.Fatalf("vector %d: sig mismatch", i)
		}
		if !e.LiboqsAccepts || !Verify(pk, msg, sig) {
			t.Fatalf("vector %d: not accepted", i)
		}
	}
}

func TestLiboqsSignedVectors(t *testing.T) {
	v := loadVectors(t)
	for i, e := range v.LiboqsSigned {
		if !Verify(unhex(t, e.PK), unhex(t, e.Msg), unhex(t, e.Sig)) {
			t.Fatalf("liboqs vector %d rejected", i)
		}
	}
}

func TestNegativeVectors(t *testing.T) {
	v := loadVectors(t)
	for _, e := range v.Negative {
		got := Verify(unhex(t, e.PK), unhex(t, e.Msg), unhex(t, e.Sig))
		if got != e.GoAccepts {
			t.Errorf("%s: Verify = %v, recorded %v", e.Kind, got, e.GoAccepts)
		}
		if got {
			t.Errorf("%s: mutated signature accepted", e.Kind)
		}
		if e.Kind != "compact" && e.LiboqsAccepts != got {
			t.Errorf("%s: verdict differs from liboqs", e.Kind)
		}
	}
}

// bodyEnd returns the index just past the compressed s2 (the padding
// that follows is all zero).
func bodyEnd(sig []byte) int {
	e := len(sig)
	for e > 1+NonceSize && sig[e-1] == 0 {
		e--
	}
	return e
}

func TestVerifyNegative(t *testing.T) {
	pk, sk := testKey(t)
	msg := []byte("such signature, very quantum")
	var sig []byte
	// Make sure there is room for padding tests.
	for {
		var err error
		sig, err = Sign(sk, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bodyEnd(sig) < SignatureSize-2 {
			break
		}
	}
	if !Verify(pk, msg, sig) {
		t.Fatal("baseline rejected")
	}
	mut := func(f func(s []byte) []byte) []byte {
		return f(append([]byte{}, sig...))
	}
	end := bodyEnd(sig)
	cases := map[string][]byte{
		"empty":         nil,
		"truncated":     sig[:SignatureSize-1],
		"compact":       sig[:end],
		"extended":      append(append([]byte{}, sig...), 0),
		"header 0x39":   mut(func(s []byte) []byte { s[0] = 0x39; return s }),
		"header 0xBA":   mut(func(s []byte) []byte { s[0] = 0xBA; return s }),
		"header 0x2A":   mut(func(s []byte) []byte { s[0] = 0x2A; return s }),
		"nonce flip":    mut(func(s []byte) []byte { s[5] ^= 1; return s }),
		"s2 first byte": mut(func(s []byte) []byte { s[41] ^= 0x01; return s }),
		"s2 last byte":  mut(func(s []byte) []byte { s[end-1] ^= 0x80; return s }),
		"pad first":     mut(func(s []byte) []byte { s[end] = 1; return s }),
		"pad last":      mut(func(s []byte) []byte { s[SignatureSize-1] = 0x80; return s }),
		"all zero body": mut(func(s []byte) []byte { clear(s[41:]); return s }),
		"all ff body": mut(func(s []byte) []byte {
			for i := 41; i < len(s); i++ {
				s[i] = 0xff
			}
			return s
		}),
	}
	for name, s := range cases {
		if Verify(pk, msg, s) {
			t.Errorf("%s: accepted", name)
		}
	}
	// Every single-bit flip in the first part of the signature.
	for i := 0; i < 64*8; i++ {
		s := mut(func(s []byte) []byte { s[i/8] ^= 1 << (i % 8); return s })
		if Verify(pk, msg, s) {
			t.Fatalf("bit flip %d accepted", i)
		}
	}
	if Verify(pk, append([]byte{}, append(msg, 0)...), sig) || Verify(pk, msg[1:], sig) || Verify(pk, nil, sig) {
		t.Error("wrong message accepted")
	}
	pk2, _, _ := GenerateKey(bytes.Repeat([]byte{7}, SeedSize))
	if Verify(pk2, msg, sig) {
		t.Error("wrong public key accepted")
	}
	badpk := append([]byte{}, pk...)
	badpk[0] = 0x09
	if Verify(badpk, msg, sig) {
		t.Error("pk header 0x09 accepted")
	}
	badpk = append([]byte{}, pk...)
	badpk[1], badpk[2] = 0xff, 0xff // first coefficient >= q
	if Verify(badpk, msg, sig) {
		t.Error("non-canonical pk accepted")
	}
	if Verify(pk[:PublicKeySize-1], msg, sig) || Verify(append(append([]byte{}, pk...), 0), msg, sig) {
		t.Error("wrong-length pk accepted")
	}
}

// TestNonCanonicalCompression re-encodes a valid s2 with a "minus zero"
// coefficient; decoding must reject it.
func TestNonCanonicalCompression(t *testing.T) {
	pk, sk := testKey(t)
	msg := []byte("x")
	sig, err := Sign(sk, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// First coefficient: sign=1, low 7 bits = 0, then the unary stop
	// bit: the forbidden "-0" encoding.
	s := append([]byte{}, sig...)
	clear(s[41:])
	s[41] = 0x80 // sign=1, low=0
	s[42] = 0x80 // stop bit => coefficient "-0"
	if Verify(pk, msg, s) {
		t.Fatal("-0 encoding accepted")
	}
}

func FuzzVerify(f *testing.F) {
	pk, sk := testKey(f)
	msg := []byte("fuzz")
	sig, err := Sign(sk, msg, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pk, msg, sig)
	f.Add(pk, msg, sig[:100])
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, p, m, s []byte) {
		ok := Verify(p, m, s) // must not panic
		if ok && (len(s) != SignatureSize || s[0] != SignatureHeader || len(p) != PublicKeySize) {
			t.Fatal("malformed input accepted")
		}
		// Mutated variants of the real signature: accepting one that
		// differs from the original for the same pk/msg would be a
		// strong-unforgeability break of the encoding.
		if len(s) > 0 {
			s2 := append([]byte{}, sig...)
			for i, b := range s {
				s2[(i*131+int(b))%len(s2)] ^= b
			}
			if !bytes.Equal(s2, sig) && Verify(pk, msg, s2) {
				t.Fatal("mutated signature accepted")
			}
		}
	})
}

func BenchmarkVerify(b *testing.B) {
	pk, sk := testKey(b)
	msg := make([]byte, 32)
	sig, _ := Sign(sk, msg, nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(pk, msg, sig) {
			b.Fatal("verify failed")
		}
	}
}

func BenchmarkSign(b *testing.B) {
	_, sk := testKey(b)
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(sk, msg, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateKey(b *testing.B) {
	seed := make([]byte, SeedSize)
	for i := 0; i < b.N; i++ {
		seed[0] = byte(i)
		seed[1] = byte(i >> 8)
		if _, _, err := GenerateKey(seed); err != nil {
			b.Fatal(err)
		}
	}
}
