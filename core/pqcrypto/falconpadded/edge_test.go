package falconpadded

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

const falconN = 1024

// compEncodeBits is an independent implementation of the Falcon
// compressed encoding. It returns the encoded bytes (last byte zero-filled)
// and the exact number of bits used, or ok=false if a value is out of range.
func compEncodeBits(x []int16) (out []byte, bits int, ok bool) {
	var w bitWriter
	for _, v := range x {
		if v < -2047 || v > 2047 {
			return nil, 0, false
		}
		a := int(v)
		sign := 0
		if a < 0 {
			sign, a = 1, -a
		}
		w.put(sign, 1)
		w.put(a&127, 7)
		for i := 0; i < a>>7; i++ {
			w.put(0, 1)
		}
		w.put(1, 1)
	}
	return w.buf, w.n, true
}

type bitWriter struct {
	buf []byte
	n   int
}

func (w *bitWriter) put(v, k int) {
	for i := k - 1; i >= 0; i-- {
		if w.n%8 == 0 {
			w.buf = append(w.buf, 0)
		}
		if (v>>i)&1 == 1 {
			w.buf[w.n/8] |= 0x80 >> (w.n % 8)
		}
		w.n++
	}
}

// compDecodeBits decodes 1024 coefficients and returns the number of bits used.
func compDecodeBits(in []byte) (x []int16, bits int, ok bool) {
	pos := 0
	bit := func() (int, bool) {
		if pos >= 8*len(in) {
			return 0, false
		}
		b := int(in[pos/8]>>(7-pos%8)) & 1
		pos++
		return b, true
	}
	x = make([]int16, falconN)
	for u := range x {
		var hdr int
		for i := 0; i < 8; i++ {
			b, ok := bit()
			if !ok {
				return nil, 0, false
			}
			hdr = hdr<<1 | b
		}
		m := hdr & 127
		for {
			b, ok := bit()
			if !ok {
				return nil, 0, false
			}
			if b == 1 {
				break
			}
			m += 128
			if m > 2047 {
				return nil, 0, false
			}
		}
		if hdr&128 != 0 {
			if m == 0 {
				return nil, 0, false
			}
			x[u] = int16(-m)
		} else {
			x[u] = int16(m)
		}
	}
	return x, pos, true
}

// withBody returns sig with the body replaced by enc and zero padding.
func withBody(t *testing.T, sig, enc []byte) []byte {
	t.Helper()
	if len(enc) > bodySize {
		t.Fatalf("encoding of %d bytes does not fit", len(enc))
	}
	out := append([]byte{}, sig[:1+NonceSize]...)
	out = append(out, enc...)
	return append(out, make([]byte, SignatureSize-len(out))...)
}

// signWithOddBits signs until the compressed s2 does not end on a byte
// boundary, so the last body byte has unused low bits.
func signWithOddBits(t *testing.T, sk, msg []byte) (sig []byte, s2 []int16, bits int) {
	t.Helper()
	for i := 0; i < 64; i++ {
		sig, err := Sign(sk, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		s2, bits, ok := compDecodeBits(sig[1+NonceSize:])
		if !ok {
			t.Fatal("independent decoder rejects a real signature")
		}
		if bits%8 != 0 {
			return sig, s2, bits
		}
	}
	t.Fatal("no signature with a partial last byte")
	return nil, nil, 0
}

func TestIndependentCodecMatches(t *testing.T) {
	_, sk := testKey(t)
	for i := 0; i < 8; i++ {
		sig, err := Sign(sk, []byte{byte(i)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		s2, bits, ok := compDecodeBits(sig[1+NonceSize:])
		if !ok {
			t.Fatal("decode")
		}
		enc, ebits, ok := compEncodeBits(s2)
		if !ok || ebits != bits || !bytes.Equal(withBody(t, sig, enc), sig) {
			t.Fatal("re-encoding differs from the signer's body")
		}
	}
}

// TestCanonicalButNormTooLarge feeds canonically encoded s2 vectors that
// decode fine but violate the norm bound.
func TestCanonicalButNormTooLarge(t *testing.T) {
	pk, sk := testKey(t)
	msg := []byte("norm")
	sig, s2, _ := signWithOddBits(t, sk, msg)
	if !Verify(pk, msg, sig) {
		t.Fatal("baseline")
	}
	cases := map[string][]int16{}
	// One coefficient moved by one: s1 = c - s2*h changes by a full
	// rotation of h, which is uniform mod q and blows the bound.
	plus := append([]int16{}, s2...)
	if plus[0] < 2047 {
		plus[0]++
	} else {
		plus[0]--
	}
	cases["s2[0]+-1"] = plus
	neg := make([]int16, falconN)
	for i, v := range s2 {
		neg[i] = -v
	}
	cases["-s2"] = neg
	zero := make([]int16, falconN)
	cases["s2=0"] = zero
	big := make([]int16, falconN)
	big[0], big[1023] = 2047, -2047
	cases["two extreme coefficients"] = big
	// s2 alone over the bound: every coefficient +-255 (bits: 1024*10 >
	// body), so use +-127 on all and +-1000 on a few; s2's own squared
	// norm is ~16.6M, plus s1's.
	wide := make([]int16, falconN)
	for i := range wide {
		wide[i] = 127
		if i%2 == 1 {
			wide[i] = -127
		}
	}
	cases["all +-127"] = wide
	for name, v := range cases {
		enc, _, ok := compEncodeBits(v)
		if !ok || len(enc) > bodySize {
			t.Fatalf("%s: does not encode into the body", name)
		}
		if _, _, ok := compDecodeBits(enc); !ok {
			t.Fatalf("%s: encoding is not canonical", name)
		}
		if Verify(pk, msg, withBody(t, sig, enc)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestLastBodyByteBits sets each unused bit of the last compressed byte
// (rejected: non-canonical) and compares with a nonzero first padding byte.
func TestLastBodyByteBits(t *testing.T) {
	pk, sk := testKey(t)
	msg := []byte("last byte")
	sig, _, bits := signWithOddBits(t, sk, msg)
	if !Verify(pk, msg, sig) {
		t.Fatal("baseline")
	}
	last := 1 + NonceSize + (bits-1)/8
	unused := 8 - bits%8
	for b := 0; b < unused; b++ {
		s := append([]byte{}, sig...)
		s[last] |= 1 << b
		if Verify(pk, msg, s) {
			t.Errorf("unused bit %d of the last body byte accepted", b)
		}
	}
	if last+1 < SignatureSize {
		for _, v := range []byte{0x01, 0x80, 0xff} {
			s := append([]byte{}, sig...)
			s[last+1] = v
			if Verify(pk, msg, s) {
				t.Errorf("first padding byte %#x accepted", v)
			}
		}
	}
	// Every padding byte, one at a time.
	for i := last + 1; i < SignatureSize; i++ {
		s := append([]byte{}, sig...)
		s[i] = 0x01
		if Verify(pk, msg, s) {
			t.Fatalf("padding byte %d accepted", i)
		}
	}
}

// TestPublicKeyCoefficientBounds: the 1024 14-bit coefficients fill the 1792
// key bytes exactly (no spare bits); the last coefficient >= q must fail.
func TestPublicKeyCoefficientBounds(t *testing.T) {
	pk, sk := testKey(t)
	if (PublicKeySize-1)*8 != falconN*14 {
		t.Fatal("public key has spare bits")
	}
	msg := []byte("pk")
	sig, err := Sign(sk, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pk, msg, sig) {
		t.Fatal("baseline")
	}
	// last coefficient = low 14 bits of the last two bytes
	setLast := func(v uint16) []byte {
		p := append([]byte{}, pk...)
		p[PublicKeySize-2] = p[PublicKeySize-2]&0xc0 | byte(v>>8)
		p[PublicKeySize-1] = byte(v)
		return p
	}
	for _, v := range []uint16{12289, 12290, 0x3fff} {
		if Verify(setLast(v), msg, sig) {
			t.Errorf("last coefficient %d accepted", v)
		}
	}
	// 12288 = q-1 is canonical but a different key.
	if Verify(setLast(12288), msg, sig) {
		t.Error("modified key accepted")
	}
	// Lowest bit of the key.
	p := append([]byte{}, pk...)
	p[PublicKeySize-1] ^= 1
	if Verify(p, msg, sig) {
		t.Error("key with last bit flipped accepted")
	}
}

func TestHeaderBytes(t *testing.T) {
	pk, sk := testKey(t)
	msg := []byte("headers")
	sig, err := Sign(sk, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for h := 0; h < 256; h++ {
		if byte(h) != SignatureHeader {
			s := append([]byte{}, sig...)
			s[0] = byte(h)
			if Verify(pk, msg, s) {
				t.Errorf("signature header %#x accepted", h)
			}
		}
		if byte(h) != PublicKeyHeader {
			p := append([]byte{}, pk...)
			p[0] = byte(h)
			if Verify(p, msg, sig) {
				t.Errorf("public key header %#x accepted", h)
			}
		}
		if byte(h) != PrivateKeyHeader {
			k := append([]byte{}, sk...)
			k[0] = byte(h)
			if _, err := Sign(k, msg, nil); !errors.Is(err, ErrPrivateKey) {
				t.Errorf("private key header %#x: %v", h, err)
			}
		}
	}
}

func TestEveryLengthOffByOne(t *testing.T) {
	pk, sk := testKey(t)
	msg := []byte("lengths")
	sig, err := Sign(sk, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []int{-1, 1} {
		if Verify(resize(pk, PublicKeySize+d), msg, sig) {
			t.Errorf("public key length %d accepted", PublicKeySize+d)
		}
		if Verify(pk, msg, resize(sig, SignatureSize+d)) {
			t.Errorf("signature length %d accepted", SignatureSize+d)
		}
		if _, err := Sign(resize(sk, PrivateKeySize+d), msg, nil); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("private key length %d: %v", PrivateKeySize+d, err)
		}
		if _, _, err := GenerateKey(make([]byte, SeedSize+d)); !errors.Is(err, ErrSeedSize) {
			t.Errorf("seed length %d: %v", SeedSize+d, err)
		}
		if Verify(pk, resize(msg, len(msg)+d), sig) {
			t.Errorf("message length %d accepted", len(msg)+d)
		}
	}
	// Short randomness: the nonce or the sampler seed cannot be read.
	for _, n := range []int{0, NonceSize - 1, NonceSize, NonceSize + 47} {
		if _, err := Sign(sk, msg, bytes.NewReader(make([]byte, n))); err == nil {
			t.Errorf("%d bytes of randomness accepted", n)
		}
	}
	// Exactly 88 bytes is enough.
	rb := make([]byte, NonceSize+48)
	if _, err := rand.Read(rb); err != nil {
		t.Fatal(err)
	}
	s2, err := Sign(sk, msg, bytes.NewReader(rb))
	if err != nil || !Verify(pk, msg, s2) {
		t.Fatalf("88 bytes of randomness: %v", err)
	}
	// Empty message signs and verifies; nil and empty are the same message.
	s3, err := Sign(sk, nil, nil)
	if err != nil || !Verify(pk, []byte{}, s3) || Verify(pk, []byte{0}, s3) {
		t.Fatalf("empty message: %v", err)
	}
}

// resize truncates or zero-extends b to n bytes.
func resize(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}
