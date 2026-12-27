// SPDX-License-Identifier: MIT

package musig2

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Cross-protocol vector: untweaked single-key BIP 327 KeyAgg + BIP 340 verify.
func TestCrossProtocolSingleKeyVector(t *testing.T) {
	pk := h33(t, "0323314d19b5eff3c387a420b92c3c3135995d268ece08076a59de4e4dc5356876")
	want := h32(t, "a3d5b2bb03e158d9dd4f28a160b791f95767e111ae8bde8276d9fe6bf339823f")
	xo, ctx, err := KeyAgg([][33]byte{pk})
	if err != nil {
		t.Fatal(err)
	}
	if xo != want || ctx.XOnly() != want {
		t.Fatalf("KeyAgg = %x, want %x", xo, want)
	}
	// Single key: coefficient is the hash, not 1.
	if c := ctx.Coefficient(pk); c == [32]byte{31: 1} {
		t.Fatal("single-key coefficient must not be 1")
	}
	var sig [64]byte
	copy(sig[:], mustHex(t, "432c3a27b1d15b4ac7c832fdffc2993864ed994450d3f8340e52b07cf4f37f2a017501c170682f8942d1d730891b70c92f1f59ba86419d098163df8efcae91c4"))
	msg := mustHex(t, "7aed3247ae71b82378539c9b66db3b411c5f4c56f8becfc764e81d4f0991020b")
	if !VerifySchnorr(xo, msg, sig) {
		t.Fatal("cross-protocol signature must verify")
	}
	bad := sig
	bad[63] ^= 1
	if VerifySchnorr(xo, msg, bad) {
		t.Fatal("tampered signature verified")
	}
	msg2 := append([]byte(nil), msg...)
	msg2[0] ^= 1
	if VerifySchnorr(xo, msg2, sig) {
		t.Fatal("signature verified over wrong message")
	}
}

func randSK(t *testing.T) [32]byte {
	t.Helper()
	for {
		var sk [32]byte
		if _, err := rand.Read(sk[:]); err != nil {
			t.Fatal(err)
		}
		var s secp.ModNScalar
		if s.SetBytes(&sk) == 0 && !s.IsZero() {
			return sk
		}
	}
}

// End-to-end 3-signer MuSig2: KeySort, KeyAgg, NonceGen, NonceAgg, Sign,
// PartialSigVerify, PartialSigAgg, BIP 340 verify. Run untweaked and with an
// x-only (taproot-style) tweak.
func TestEndToEndThreeSigners(t *testing.T) {
	for _, tweaked := range []bool{false, true} {
		for iter := 0; iter < 8; iter++ {
			const n = 3
			sks := make([][32]byte, n)
			pks := make([][33]byte, n)
			for i := range sks {
				sks[i] = randSK(t)
				pks[i], _ = IndividualPubKey(sks[i])
			}
			sorted := KeySort(pks)
			// map signer -> index in sorted list
			pos := make([]int, n)
			for i := range pks {
				for j := range sorted {
					if sorted[j] == pks[i] {
						pos[i] = j
					}
				}
			}
			aggXOnly, ctx, err := KeyAgg(sorted)
			if err != nil {
				t.Fatal(err)
			}
			var tweaks [][32]byte
			var isX []bool
			if tweaked {
				tw := taggedHash("TapTweak", aggXOnly[:])
				tweaks, isX = [][32]byte{tw}, []bool{true}
				tctx, err := ctx.ApplyTweak(tw, true)
				if err != nil {
					t.Fatal(err)
				}
				aggXOnly = tctx.XOnly()
			}
			msg := make([]byte, 32)
			rand.Read(msg)

			secs := make([]*SecNonce, n)
			pubsByPos := make([]PubNonce, n)
			for i := 0; i < n; i++ {
				sk := sks[i]
				s, p, err := NonceGen(nil, pks[i], &NonceGenOptions{SecretKey: sk[:], AggPubKey: aggXOnly[:], Msg: msg, HasMsg: true})
				if err != nil {
					t.Fatal(err)
				}
				secs[i], pubsByPos[pos[i]] = s, p
			}
			aggnonce, err := NonceAgg(pubsByPos)
			if err != nil {
				t.Fatal(err)
			}
			sess, err := NewSession(aggnonce, sorted, tweaks, isX, msg)
			if err != nil {
				t.Fatal(err)
			}
			psigsByPos := make([][32]byte, n)
			for i := 0; i < n; i++ {
				ps, err := sess.Sign(secs[i], sks[i])
				if err != nil {
					t.Fatal(err)
				}
				if _, err := sess.Sign(secs[i], sks[i]); err == nil {
					t.Fatal("second Sign with the same secnonce must fail")
				}
				psigsByPos[pos[i]] = ps
			}
			for j := 0; j < n; j++ {
				ok, err := PartialSigVerify(psigsByPos[j], pubsByPos, sorted, tweaks, isX, msg, j)
				if err != nil || !ok {
					t.Fatalf("psig %d: %v %v", j, ok, err)
				}
				// a partial signature is not valid for another signer
				ok, _ = PartialSigVerify(psigsByPos[j], pubsByPos, sorted, tweaks, isX, msg, (j+1)%n)
				if ok {
					t.Fatal("psig verified for wrong signer")
				}
			}
			sig, err := sess.PartialSigAgg(psigsByPos)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifySchnorr(aggXOnly, msg, sig) {
				t.Fatalf("aggregate signature invalid (tweaked=%v)", tweaked)
			}
			// Missing one partial signature => invalid.
			sig2, _ := sess.PartialSigAgg(psigsByPos[:2])
			if VerifySchnorr(aggXOnly, msg, sig2) {
				t.Fatal("2-of-3 aggregate must not verify")
			}
		}
	}
}

// Order matters for KeyAgg (callers sort).
func TestKeyAggOrderAndSecondKeyRule(t *testing.T) {
	a, _ := IndividualPubKey(randSK(t))
	b, _ := IndividualPubKey(randSK(t))
	x1, ctx, _ := KeyAgg([][33]byte{a, b})
	x2, _, _ := KeyAgg([][33]byte{b, a})
	if x1 == x2 {
		t.Fatal("KeyAgg should depend on key order")
	}
	if ctx.Coefficient(b) != ([32]byte{31: 1}) {
		t.Fatal("second distinct key must have coefficient 1")
	}
	if ctx.Coefficient(a) == ([32]byte{31: 1}) {
		t.Fatal("first key coefficient must be the hash")
	}
	if _, _, err := KeyAgg(nil); !errors.Is(err, ErrNoPubKeys) {
		t.Fatal("empty KeyAgg must fail")
	}
}

func TestNormalizeLegacyKey(t *testing.T) {
	sk := randSK(t)
	priv := secp.PrivKeyFromBytes(sk[:])
	pub := priv.PubKey()
	comp := pub.SerializeCompressed()
	unc := pub.SerializeUncompressed()
	var want [33]byte
	copy(want[:], comp)

	for name, in := range map[string][]byte{"compressed": comp, "uncompressed": unc} {
		got, err := NormalizeLegacyKey(in)
		if err != nil || got != want {
			t.Fatalf("%s: %x %v", name, got, err)
		}
	}
	// Hybrid with correct parity is accepted (legacy consensus accepts it).
	hyb := append([]byte(nil), unc...)
	if comp[0] == 0x03 {
		hyb[0] = 0x07
	} else {
		hyb[0] = 0x06
	}
	if got, err := NormalizeLegacyKey(hyb); err != nil || got != want {
		t.Fatalf("hybrid: %v", err)
	}
	// Hybrid with wrong parity is rejected.
	hyb[0] ^= 1
	if _, err := NormalizeLegacyKey(hyb); err == nil {
		t.Fatal("hybrid with wrong parity accepted")
	}
	bad := [][]byte{
		nil, {}, comp[:32], unc[:64],
		append([]byte{0x05}, comp[1:]...),
		append([]byte{0x04}, comp[1:]...), // 33 bytes with 04 prefix
		append([]byte{0x02}, unc[1:]...),  // 65 bytes with 02 prefix
	}
	offCurve := append([]byte(nil), unc...)
	offCurve[64] ^= 1
	bad = append(bad, offCurve)
	xTooBig, _ := hex.DecodeString("02FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30")
	bad = append(bad, xTooBig)
	notX, _ := hex.DecodeString("020000000000000000000000000000000000000000000000000000000000000005")
	bad = append(bad, notX)
	for i, b := range bad {
		if _, err := NormalizeLegacyKey(b); err == nil {
			t.Fatalf("bad[%d] accepted: %x", i, b)
		}
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	sk := randSK(t)
	xo, _ := XOnlyPubKey(sk)
	msg := bytes.Repeat([]byte{7}, 32)
	sig, err := SignSchnorr(sk, msg, [32]byte{})
	if err != nil || !VerifySchnorr(xo, msg, sig) {
		t.Fatal("roundtrip failed")
	}
	// r = p, s = n
	pBytes, _ := hex.DecodeString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")
	nBytes, _ := hex.DecodeString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	s1 := sig
	copy(s1[:32], pBytes)
	s2 := sig
	copy(s2[32:], nBytes)
	if VerifySchnorr(xo, msg, s1) || VerifySchnorr(xo, msg, s2) {
		t.Fatal("out-of-range r/s accepted")
	}
	if VerifySchnorr([32]byte{}, msg, sig) {
		t.Fatal("invalid pubkey accepted")
	}
}

func FuzzVerifySchnorr(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 32), make([]byte, 64))
	f.Add(mustHex(f, "a3d5b2bb03e158d9dd4f28a160b791f95767e111ae8bde8276d9fe6bf339823f"),
		mustHex(f, "7aed3247ae71b82378539c9b66db3b411c5f4c56f8becfc764e81d4f0991020b"),
		mustHex(f, "432c3a27b1d15b4ac7c832fdffc2993864ed994450d3f8340e52b07cf4f37f2a017501c170682f8942d1d730891b70c92f1f59ba86419d098163df8efcae91c4"))
	f.Fuzz(func(t *testing.T, pk, msg, sig []byte) {
		var p [32]byte
		var s [64]byte
		copy(p[:], pk)
		copy(s[:], sig)
		_ = VerifySchnorr(p, msg, s)
	})
}

func FuzzMuSigParsers(f *testing.F) {
	f.Add(make([]byte, 66), make([]byte, 33), make([]byte, 32))
	f.Fuzz(func(t *testing.T, nonce, pk, psig []byte) {
		var pn PubNonce
		var k [33]byte
		var ps [32]byte
		copy(pn[:], nonce)
		copy(k[:], pk)
		copy(ps[:], psig)
		_, _ = NormalizeLegacyKey(pk)
		_, _ = NonceAgg([]PubNonce{pn})
		_, _, _ = KeyAgg([][33]byte{k})
		_, _ = PartialSigVerify(ps, []PubNonce{pn}, [][33]byte{k}, nil, nil, psig, 0)
	})
}

func BenchmarkVerifySchnorr(b *testing.B) {
	var sk [32]byte
	sk[31] = 3
	xo, _ := XOnlyPubKey(sk)
	msg := make([]byte, 32)
	sig, _ := SignSchnorr(sk, msg, [32]byte{})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !VerifySchnorr(xo, msg, sig) {
			b.Fatal("verify failed")
		}
	}
}
