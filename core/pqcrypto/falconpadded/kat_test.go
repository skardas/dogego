package falconpadded

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// SHA-256 of the NIST-format KAT response file for Falcon-padded-1024:
//   - katSingleSHA256: count = 0 only. Equals PQClean
//     crypto_sign/falcon-padded-1024/META.yml "nistkat-sha256" and the
//     liboqs tests/KATs/sig/kats.json "single" entry.
//   - katAllSHA256: counts 0..99 (PQCsignKAT_falcon-padded-1024.rsp as
//     produced by liboqs tests/kat_sig --all); liboqs kats.json "all".
const (
	katSingleSHA256 = "ddcc5683293388249e6fe85e992ea19d0986d34e060a44f82bc3db524a8c8390"
	katAllSHA256    = "907a4931ddc2ce8360478a45f1bffededd6a04015b00233ecd851a62ecba06c1"
)

// genKAT regenerates the KAT response text exactly as liboqs
// tests/kat_sig.c (and, for count 0, PQClean test/crypto_sign/nistkat.c)
// prints it, using the NIST AES-CTR DRBG as randombytes.
func genKAT(t testing.TB, count int) string {
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	outer := newNISTDRBG(entropy[:])
	var b strings.Builder
	hx := func(label string, v []byte) {
		b.WriteString(label)
		if len(v) == 0 {
			b.WriteString("00")
		} else {
			b.WriteString(strings.ToUpper(hex.EncodeToString(v)))
		}
		b.WriteByte('\n')
	}
	for c := 0; c < count; c++ {
		fmt.Fprintf(&b, "count = %d\n", c)
		seed := make([]byte, 48)
		outer.Read(seed)
		hx("seed = ", seed)
		mlen := 33 * (c + 1)
		fmt.Fprintf(&b, "mlen = %d\n", mlen)
		msg := make([]byte, mlen)
		outer.Read(msg)
		hx("msg = ", msg)

		inner := newNISTDRBG(seed)
		kgSeed := make([]byte, SeedSize)
		inner.Read(kgSeed)
		pk, sk, err := GenerateKey(kgSeed)
		if err != nil {
			t.Fatalf("count %d: keygen: %v", c, err)
		}
		hx("pk = ", pk)
		hx("sk = ", sk)
		sig, err := Sign(sk, msg, inner)
		if err != nil {
			t.Fatalf("count %d: sign: %v", c, err)
		}
		if !Verify(pk, msg, sig) {
			t.Fatalf("count %d: own signature does not verify", c)
		}
		sm := append(append([]byte{}, sig...), msg...)
		fmt.Fprintf(&b, "smlen = %d\n", len(sm))
		hx("sm = ", sm)
		if c != count-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func TestKATSingle(t *testing.T) {
	rsp := genKAT(t, 1)
	sum := sha256.Sum256([]byte(rsp))
	if got := hex.EncodeToString(sum[:]); got != katSingleSHA256 {
		t.Fatalf("KAT count=0 sha256 = %s, want %s\n%s", got, katSingleSHA256, rsp[:400])
	}
}

func TestKATAll(t *testing.T) {
	if testing.Short() {
		t.Skip("100-entry KAT is slow; skipped under -short")
	}
	rsp := genKAT(t, 100)
	sum := sha256.Sum256([]byte(rsp))
	if got := hex.EncodeToString(sum[:]); got != katAllSHA256 {
		t.Fatalf("KAT 0..99 sha256 = %s, want %s", got, katAllSHA256)
	}
}

// TestDRBGVector pins the DRBG against the first seed of every NIST PQC
// signature KAT file (entropy 00..2F).
func TestDRBGVector(t *testing.T) {
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	d := newNISTDRBG(entropy[:])
	seed := make([]byte, 48)
	d.Read(seed)
	want, _ := hex.DecodeString("061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1")
	if !bytes.Equal(seed, want) {
		t.Fatalf("DRBG seed[0] = %X", seed)
	}
}
