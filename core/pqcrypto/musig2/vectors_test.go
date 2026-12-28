// SPDX-License-Identifier: MIT

package musig2

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func h32(t testing.TB, s string) (o [32]byte) {
	t.Helper()
	b := mustHex(t, s)
	if len(b) != 32 {
		t.Fatalf("want 32 bytes, got %d", len(b))
	}
	copy(o[:], b)
	return
}

func h33(t testing.TB, s string) (o [33]byte) {
	t.Helper()
	b := mustHex(t, s)
	if len(b) != 33 {
		t.Fatalf("want 33 bytes, got %d", len(b))
	}
	copy(o[:], b)
	return
}

func h66(t testing.TB, s string) (o [66]byte) {
	t.Helper()
	b := mustHex(t, s)
	if len(b) != 66 {
		t.Fatalf("want 66 bytes, got %d", len(b))
	}
	copy(o[:], b)
	return
}

func loadJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

type vecError struct {
	Type    string `json:"type"`
	Signer  *int   `json:"signer"`
	Contrib string `json:"contrib"`
	Message string `json:"message"`
}

// checkErr asserts err matches the expected BIP 327 reference error.
func checkErr(t *testing.T, label string, err error, want vecError) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error %+v, got nil", label, want)
	}
	switch want.Type {
	case "invalid_contribution":
		var ice *InvalidContributionError
		if !errors.As(err, &ice) {
			t.Fatalf("%s: want InvalidContributionError, got %v", label, err)
		}
		wantSigner := NoSigner
		if want.Signer != nil {
			wantSigner = *want.Signer
		}
		if ice.Signer != wantSigner || (want.Contrib != "" && ice.Contrib != want.Contrib) {
			t.Fatalf("%s: got %+v, want signer=%d contrib=%s", label, ice, wantSigner, want.Contrib)
		}
	case "value":
		if err.Error() != want.Message {
			t.Fatalf("%s: got %q want %q", label, err.Error(), want.Message)
		}
	default:
		t.Fatalf("%s: unknown error type %s", label, want.Type)
	}
}

func pick33(t *testing.T, all []string, idx []int) [][33]byte {
	out := make([][33]byte, len(idx))
	for i, j := range idx {
		out[i] = h33(t, all[j])
	}
	return out
}

func pick32(t *testing.T, all []string, idx []int) [][32]byte {
	out := make([][32]byte, len(idx))
	for i, j := range idx {
		out[i] = h32(t, all[j])
	}
	return out
}

func pickNonces(t *testing.T, all []string, idx []int) []PubNonce {
	out := make([]PubNonce, len(idx))
	for i, j := range idx {
		out[i] = h66(t, all[j])
	}
	return out
}

// ---------------------------------------------------------------- BIP 340

func TestBIP340Vectors(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "bip340_test_vectors.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var nVerify, nSign int
	for _, r := range rows[1:] {
		idx, skHex, pkHex, auxHex, msgHex, sigHex, result := r[0], r[1], r[2], r[3], r[4], r[5], r[6]
		pkB := mustHex(t, pkHex)
		msg := mustHex(t, msgHex)
		var sig [64]byte
		copy(sig[:], mustHex(t, sigHex))
		want := result == "TRUE"
		if skHex != "" {
			sk := h32(t, skHex)
			xo, err := XOnlyPubKey(sk)
			if err != nil || !bytes.Equal(xo[:], pkB) {
				t.Fatalf("vector %s: pubkey mismatch", idx)
			}
			got, err := SignSchnorr(sk, msg, h32(t, auxHex))
			if err != nil {
				t.Fatalf("vector %s: sign: %v", idx, err)
			}
			if got != sig {
				t.Fatalf("vector %s: sig mismatch\n got %x\nwant %x", idx, got, sig)
			}
			nSign++
		}
		var pk [32]byte
		copy(pk[:], pkB) // all CSV pubkeys are 32 bytes
		if len(pkB) != 32 {
			t.Fatalf("vector %s: pubkey length %d", idx, len(pkB))
		}
		if got := VerifySchnorr(pk, msg, sig); got != want {
			t.Fatalf("vector %s: verify=%v want %v (%s)", idx, got, want, r[7])
		}
		nVerify++
	}
	t.Logf("BIP340: %d verify vectors, %d sign vectors passed", nVerify, nSign)
}

// ---------------------------------------------------------------- BIP 327

func TestKeySortVectors(t *testing.T) {
	var d struct {
		Pubkeys       []string `json:"pubkeys"`
		SortedPubkeys []string `json:"sorted_pubkeys"`
	}
	loadJSON(t, "key_sort_vectors.json", &d)
	in := make([][33]byte, len(d.Pubkeys))
	for i := range d.Pubkeys {
		in[i] = h33(t, d.Pubkeys[i])
	}
	got := KeySort(in)
	for i := range got {
		if got[i] != h33(t, d.SortedPubkeys[i]) {
			t.Fatalf("index %d mismatch", i)
		}
	}
}

func TestKeyAggVectors(t *testing.T) {
	var d struct {
		Pubkeys []string `json:"pubkeys"`
		Tweaks  []string `json:"tweaks"`
		Valid   []struct {
			KeyIndices []int  `json:"key_indices"`
			Expected   string `json:"expected"`
		} `json:"valid_test_cases"`
		Errors []struct {
			KeyIndices   []int    `json:"key_indices"`
			TweakIndices []int    `json:"tweak_indices"`
			IsXOnly      []bool   `json:"is_xonly"`
			Error        vecError `json:"error"`
			Comment      string   `json:"comment"`
		} `json:"error_test_cases"`
	}
	loadJSON(t, "key_agg_vectors.json", &d)
	for i, c := range d.Valid {
		xo, _, err := KeyAgg(pick33(t, d.Pubkeys, c.KeyIndices))
		if err != nil {
			t.Fatalf("valid %d: %v", i, err)
		}
		if xo != h32(t, c.Expected) {
			t.Fatalf("valid %d: got %x", i, xo)
		}
	}
	for i, c := range d.Errors {
		_, err := KeyAggAndTweak(pick33(t, d.Pubkeys, c.KeyIndices), pick32(t, d.Tweaks, c.TweakIndices), c.IsXOnly)
		checkErr(t, "error "+c.Comment, err, c.Error)
		_ = i
	}
	t.Logf("key_agg: %d valid, %d error cases passed", len(d.Valid), len(d.Errors))
}

func TestNonceGenVectors(t *testing.T) {
	var d struct {
		Cases []struct {
			Rand    string  `json:"rand_"`
			Sk      *string `json:"sk"`
			Pk      string  `json:"pk"`
			AggPk   *string `json:"aggpk"`
			Msg     *string `json:"msg"`
			ExtraIn *string `json:"extra_in"`
			ExpSec  string  `json:"expected_secnonce"`
			ExpPub  string  `json:"expected_pubnonce"`
			Comment string  `json:"comment"`
		} `json:"test_cases"`
	}
	loadJSON(t, "nonce_gen_vectors.json", &d)
	opt := func(s *string) []byte {
		if s == nil {
			return nil
		}
		b := mustHex(t, *s)
		if b == nil {
			b = []byte{}
		}
		return b
	}
	for i, c := range d.Cases {
		sec, pub, err := nonceGenInternal(h32(t, c.Rand), opt(c.Sk), h33(t, c.Pk), opt(c.AggPk), opt(c.Msg), c.Msg != nil, opt(c.ExtraIn))
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if !bytes.Equal(sec[:], mustHex(t, c.ExpSec)) || !bytes.Equal(pub[:], mustHex(t, c.ExpPub)) {
			t.Fatalf("case %d (%s): mismatch\nsec %x\npub %x", i, c.Comment, sec[:], pub[:])
		}
		// Same result through the public io.Reader API.
		o := &NonceGenOptions{SecretKey: opt(c.Sk), AggPubKey: opt(c.AggPk), Msg: opt(c.Msg), HasMsg: c.Msg != nil, ExtraIn: opt(c.ExtraIn)}
		sec2, pub2, err := NonceGen(bytes.NewReader(mustHex(t, c.Rand)), h33(t, c.Pk), o)
		if err != nil || *sec2 != *sec || pub2 != pub {
			t.Fatalf("case %d: NonceGen differs from internal: %v", i, err)
		}
	}
	t.Logf("nonce_gen: %d cases passed", len(d.Cases))
}

func TestNonceAggVectors(t *testing.T) {
	var d struct {
		Pnonces []string `json:"pnonces"`
		Valid   []struct {
			Idx      []int  `json:"pnonce_indices"`
			Expected string `json:"expected"`
		} `json:"valid_test_cases"`
		Errors []struct {
			Idx     []int    `json:"pnonce_indices"`
			Error   vecError `json:"error"`
			Comment string   `json:"comment"`
		} `json:"error_test_cases"`
	}
	loadJSON(t, "nonce_agg_vectors.json", &d)
	for i, c := range d.Valid {
		agg, err := NonceAgg(pickNonces(t, d.Pnonces, c.Idx))
		if err != nil || !bytes.Equal(agg[:], mustHex(t, c.Expected)) {
			t.Fatalf("valid %d: %x %v", i, agg, err)
		}
	}
	for _, c := range d.Errors {
		_, err := NonceAgg(pickNonces(t, d.Pnonces, c.Idx))
		checkErr(t, c.Comment, err, c.Error)
	}
	t.Logf("nonce_agg: %d valid, %d error cases passed", len(d.Valid), len(d.Errors))
}

func TestSignVerifyVectors(t *testing.T) {
	var d struct {
		Sk        string   `json:"sk"`
		Pubkeys   []string `json:"pubkeys"`
		Secnonces []string `json:"secnonces"`
		Pnonces   []string `json:"pnonces"`
		Aggnonces []string `json:"aggnonces"`
		Msgs      []string `json:"msgs"`
		Valid     []struct {
			KeyIdx    []int  `json:"key_indices"`
			NonceIdx  []int  `json:"nonce_indices"`
			AggIdx    int    `json:"aggnonce_index"`
			MsgIdx    int    `json:"msg_index"`
			SignerIdx int    `json:"signer_index"`
			Expected  string `json:"expected"`
		} `json:"valid_test_cases"`
		SignErr []struct {
			KeyIdx  []int    `json:"key_indices"`
			AggIdx  int      `json:"aggnonce_index"`
			MsgIdx  int      `json:"msg_index"`
			SecIdx  int      `json:"secnonce_index"`
			Error   vecError `json:"error"`
			Comment string   `json:"comment"`
		} `json:"sign_error_test_cases"`
		VerifyFail []struct {
			Sig       string `json:"sig"`
			KeyIdx    []int  `json:"key_indices"`
			NonceIdx  []int  `json:"nonce_indices"`
			MsgIdx    int    `json:"msg_index"`
			SignerIdx int    `json:"signer_index"`
			Comment   string `json:"comment"`
		} `json:"verify_fail_test_cases"`
		VerifyErr []struct {
			Sig       string   `json:"sig"`
			KeyIdx    []int    `json:"key_indices"`
			NonceIdx  []int    `json:"nonce_indices"`
			MsgIdx    int      `json:"msg_index"`
			SignerIdx int      `json:"signer_index"`
			Error     vecError `json:"error"`
			Comment   string   `json:"comment"`
		} `json:"verify_error_test_cases"`
	}
	loadJSON(t, "sign_verify_vectors.json", &d)
	sk := h32(t, d.Sk)
	if pk, _ := IndividualPubKey(sk); pk != h33(t, d.Pubkeys[0]) {
		t.Fatal("pubkey[0] mismatch")
	}
	secnonce := func(i int) *SecNonce {
		var s SecNonce
		copy(s[:], mustHex(t, d.Secnonces[i]))
		return &s
	}
	if agg, _ := NonceAgg(pickNonces(t, d.Pnonces, []int{0, 1, 2})); agg != h66(t, d.Aggnonces[0]) {
		t.Fatal("aggnonce[0] mismatch")
	}
	if agg, _ := NonceAgg(pickNonces(t, d.Pnonces, []int{0, 3})); agg != h66(t, d.Aggnonces[1]) {
		t.Fatal("aggnonce[1] mismatch")
	}
	for i, c := range d.Valid {
		pubkeys := pick33(t, d.Pubkeys, c.KeyIdx)
		pubnonces := pickNonces(t, d.Pnonces, c.NonceIdx)
		aggnonce := AggNonce(h66(t, d.Aggnonces[c.AggIdx]))
		if agg, err := NonceAgg(pubnonces); err != nil || agg != aggnonce {
			t.Fatalf("valid %d: aggnonce inconsistency", i)
		}
		msg := mustHex(t, d.Msgs[c.MsgIdx])
		sess, err := NewSession(aggnonce, pubkeys, nil, nil, msg)
		if err != nil {
			t.Fatalf("valid %d: %v", i, err)
		}
		sn := secnonce(0)
		psig, err := sess.Sign(sn, sk)
		if err != nil || psig != h32(t, c.Expected) {
			t.Fatalf("valid %d: psig %x err %v", i, psig, err)
		}
		if !bytes.Equal(sn[:64], make([]byte, 64)) {
			t.Fatalf("valid %d: secnonce not zeroed", i)
		}
		if _, err := sess.Sign(sn, sk); err == nil {
			t.Fatalf("valid %d: reusing a zeroed secnonce must fail", i)
		}
		ok, err := PartialSigVerify(psig, pubnonces, pubkeys, nil, nil, msg, c.SignerIdx)
		if err != nil || !ok {
			t.Fatalf("valid %d: verify %v %v", i, ok, err)
		}
	}
	for _, c := range d.SignErr {
		pubkeys := pick33(t, d.Pubkeys, c.KeyIdx)
		aggnonce := AggNonce(h66(t, d.Aggnonces[c.AggIdx]))
		msg := mustHex(t, d.Msgs[c.MsgIdx])
		sess, err := NewSession(aggnonce, pubkeys, nil, nil, msg)
		if err == nil {
			_, err = sess.Sign(secnonce(c.SecIdx), sk)
		}
		checkErr(t, c.Comment, err, c.Error)
	}
	for _, c := range d.VerifyFail {
		ok, err := PartialSigVerify(h32(t, c.Sig), pickNonces(t, d.Pnonces, c.NonceIdx), pick33(t, d.Pubkeys, c.KeyIdx), nil, nil, mustHex(t, d.Msgs[c.MsgIdx]), c.SignerIdx)
		if err != nil || ok {
			t.Fatalf("%s: got ok=%v err=%v", c.Comment, ok, err)
		}
	}
	for _, c := range d.VerifyErr {
		_, err := PartialSigVerify(h32(t, c.Sig), pickNonces(t, d.Pnonces, c.NonceIdx), pick33(t, d.Pubkeys, c.KeyIdx), nil, nil, mustHex(t, d.Msgs[c.MsgIdx]), c.SignerIdx)
		checkErr(t, c.Comment, err, c.Error)
	}
	t.Logf("sign_verify: %d valid, %d sign-error, %d verify-fail, %d verify-error cases passed",
		len(d.Valid), len(d.SignErr), len(d.VerifyFail), len(d.VerifyErr))
}

func TestTweakVectors(t *testing.T) {
	var d struct {
		Sk       string   `json:"sk"`
		Pubkeys  []string `json:"pubkeys"`
		Secnonce string   `json:"secnonce"`
		Pnonces  []string `json:"pnonces"`
		Aggnonce string   `json:"aggnonce"`
		Tweaks   []string `json:"tweaks"`
		Msg      string   `json:"msg"`
		Valid    []struct {
			KeyIdx    []int  `json:"key_indices"`
			NonceIdx  []int  `json:"nonce_indices"`
			TweakIdx  []int  `json:"tweak_indices"`
			IsXOnly   []bool `json:"is_xonly"`
			SignerIdx int    `json:"signer_index"`
			Expected  string `json:"expected"`
		} `json:"valid_test_cases"`
		Errors []struct {
			KeyIdx   []int    `json:"key_indices"`
			TweakIdx []int    `json:"tweak_indices"`
			IsXOnly  []bool   `json:"is_xonly"`
			Error    vecError `json:"error"`
			Comment  string   `json:"comment"`
		} `json:"error_test_cases"`
	}
	loadJSON(t, "tweak_vectors.json", &d)
	sk := h32(t, d.Sk)
	aggnonce := AggNonce(h66(t, d.Aggnonce))
	msg := mustHex(t, d.Msg)
	for i, c := range d.Valid {
		pubkeys := pick33(t, d.Pubkeys, c.KeyIdx)
		tweaks := pick32(t, d.Tweaks, c.TweakIdx)
		sess, err := NewSession(aggnonce, pubkeys, tweaks, c.IsXOnly, msg)
		if err != nil {
			t.Fatalf("valid %d: %v", i, err)
		}
		var sn SecNonce
		copy(sn[:], mustHex(t, d.Secnonce))
		psig, err := sess.Sign(&sn, sk)
		if err != nil || psig != h32(t, c.Expected) {
			t.Fatalf("valid %d: %x %v", i, psig, err)
		}
		ok, err := PartialSigVerify(psig, pickNonces(t, d.Pnonces, c.NonceIdx), pubkeys, tweaks, c.IsXOnly, msg, c.SignerIdx)
		if err != nil || !ok {
			t.Fatalf("valid %d: verify %v %v", i, ok, err)
		}
	}
	for _, c := range d.Errors {
		_, err := NewSession(aggnonce, pick33(t, d.Pubkeys, c.KeyIdx), pick32(t, d.Tweaks, c.TweakIdx), c.IsXOnly, msg)
		checkErr(t, c.Comment, err, c.Error)
	}
	t.Logf("tweak: %d valid, %d error cases passed", len(d.Valid), len(d.Errors))
}

func TestDetSignVectors(t *testing.T) {
	type tc struct {
		Rand          *string  `json:"rand"`
		AggOtherNonce string   `json:"aggothernonce"`
		KeyIdx        []int    `json:"key_indices"`
		Tweaks        []string `json:"tweaks"`
		IsXOnly       []bool   `json:"is_xonly"`
		MsgIdx        int      `json:"msg_index"`
		SignerIdx     int      `json:"signer_index"`
		Expected      []string `json:"expected"`
		Error         vecError `json:"error"`
		Comment       string   `json:"comment"`
	}
	var d struct {
		Sk      string   `json:"sk"`
		Pubkeys []string `json:"pubkeys"`
		Msgs    []string `json:"msgs"`
		Valid   []tc     `json:"valid_test_cases"`
		Errors  []tc     `json:"error_test_cases"`
	}
	loadJSON(t, "det_sign_vectors.json", &d)
	sk := h32(t, d.Sk)
	run := func(c tc) (PubNonce, [32]byte, error) {
		var rnd []byte
		if c.Rand != nil {
			rnd = mustHex(t, *c.Rand)
		}
		tw := make([][32]byte, len(c.Tweaks))
		for i := range c.Tweaks {
			tw[i] = h32(t, c.Tweaks[i])
		}
		return DeterministicSign(sk, h66(t, c.AggOtherNonce), pick33(t, d.Pubkeys, c.KeyIdx), tw, c.IsXOnly, mustHex(t, d.Msgs[c.MsgIdx]), rnd)
	}
	for i, c := range d.Valid {
		pub, psig, err := run(c)
		if err != nil {
			t.Fatalf("valid %d: %v", i, err)
		}
		if !bytes.Equal(pub[:], mustHex(t, c.Expected[0])) || psig != h32(t, c.Expected[1]) {
			t.Fatalf("valid %d: mismatch", i)
		}
	}
	for _, c := range d.Errors {
		_, _, err := run(c)
		checkErr(t, c.Comment, err, c.Error)
	}
	t.Logf("det_sign: %d valid, %d error cases passed", len(d.Valid), len(d.Errors))
}

func TestSigAggVectors(t *testing.T) {
	var d struct {
		Pubkeys []string `json:"pubkeys"`
		Pnonces []string `json:"pnonces"`
		Tweaks  []string `json:"tweaks"`
		Psigs   []string `json:"psigs"`
		Msg     string   `json:"msg"`
		Valid   []struct {
			Aggnonce string `json:"aggnonce"`
			NonceIdx []int  `json:"nonce_indices"`
			KeyIdx   []int  `json:"key_indices"`
			TweakIdx []int  `json:"tweak_indices"`
			IsXOnly  []bool `json:"is_xonly"`
			PsigIdx  []int  `json:"psig_indices"`
			Expected string `json:"expected"`
		} `json:"valid_test_cases"`
		Errors []struct {
			NonceIdx []int    `json:"nonce_indices"`
			KeyIdx   []int    `json:"key_indices"`
			TweakIdx []int    `json:"tweak_indices"`
			IsXOnly  []bool   `json:"is_xonly"`
			PsigIdx  []int    `json:"psig_indices"`
			Error    vecError `json:"error"`
			Comment  string   `json:"comment"`
		} `json:"error_test_cases"`
	}
	loadJSON(t, "sig_agg_vectors.json", &d)
	msg := mustHex(t, d.Msg)
	for i, c := range d.Valid {
		aggnonce := AggNonce(h66(t, c.Aggnonce))
		if agg, err := NonceAgg(pickNonces(t, d.Pnonces, c.NonceIdx)); err != nil || agg != aggnonce {
			t.Fatalf("valid %d: aggnonce mismatch", i)
		}
		pubkeys := pick33(t, d.Pubkeys, c.KeyIdx)
		tweaks := pick32(t, d.Tweaks, c.TweakIdx)
		sess, err := NewSession(aggnonce, pubkeys, tweaks, c.IsXOnly, msg)
		if err != nil {
			t.Fatalf("valid %d: %v", i, err)
		}
		sig, err := sess.PartialSigAgg(pick32(t, d.Psigs, c.PsigIdx))
		if err != nil || !bytes.Equal(sig[:], mustHex(t, c.Expected)) {
			t.Fatalf("valid %d: sig %x err %v", i, sig, err)
		}
		if !VerifySchnorr(sess.KeyAggContext().XOnly(), msg, sig) {
			t.Fatalf("valid %d: aggregate sig does not verify", i)
		}
	}
	for _, c := range d.Errors {
		aggnonce, err := NonceAgg(pickNonces(t, d.Pnonces, c.NonceIdx))
		if err != nil {
			t.Fatal(err)
		}
		sess, err := NewSession(aggnonce, pick33(t, d.Pubkeys, c.KeyIdx), pick32(t, d.Tweaks, c.TweakIdx), c.IsXOnly, msg)
		if err == nil {
			_, err = sess.PartialSigAgg(pick32(t, d.Psigs, c.PsigIdx))
		}
		checkErr(t, c.Comment, err, c.Error)
	}
	t.Logf("sig_agg: %d valid, %d error cases passed", len(d.Valid), len(d.Errors))
}
