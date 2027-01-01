// SPDX-License-Identifier: MIT

package shrincs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

// statefulLayout splits a stateful signature into its regions.
type statefulLayout struct {
	depth, width              int
	rOff, idxOff, ctrOff      int
	chainOff, authOff, sigEnd int
}

func layoutOf(t testing.TB, sig []byte) statefulLayout {
	t.Helper()
	if len(sig) == 0 || sig[0] == StatelessIndicator || len(sig) != SignatureSize(sig[0]) {
		t.Fatalf("not a well-formed stateful signature (len %d)", len(sig))
	}
	d := fxmssHeight - int(sig[0])
	w := indexWidth(d)
	return statefulLayout{
		depth: d, width: w,
		rOff: 1, idxOff: 17, ctrOff: 17 + w,
		chainOff: 17 + w + 2, authOff: 17 + w + 2 + wotsCBytes, sigEnd: len(sig),
	}
}

// statefulDigest recomputes the WOTS+C message digest exactly as
// VerifyContext does.
func statefulDigest(ctx, pk, sig []byte, msg [32]byte) (digest [32]byte, height uint8, index uint64) {
	var pkSeed, slRoot, sfRoot, r node
	copy(pkSeed[:], pk[0:16])
	copy(slRoot[:], pk[16:32])
	copy(sfRoot[:], pk[32:48])
	copy(r[:], sig[1:17])
	height = sig[0]
	w := indexWidth(fxmssHeight - int(height))
	var ib [8]byte
	copy(ib[8-w:], sig[17:17+w])
	index = binary.BigEndian.Uint64(ib[:])
	leaf := leafBytes(height, index)
	bound := contextualize(ctx, slRoot[:], msg[:])
	return hMsg(&r, &pkSeed, &sfRoot, leaf[:], bound, leaf[:]), height, index
}

// TestWotsCCounterSwap replaces the grinding counter with another counter
// whose digits also sum to WOTS_C_CONSTANT_SUM. The checksum condition still
// holds, so only the chain values can catch the swap.
func TestWotsCCounterSwap(t *testing.T) {
	for _, s := range []Structure{{Unbalanced, 3}, {Balanced, 4}} {
		pk, sk := testKey(t, s)
		for c := uint64(0); c < 2; c++ {
			m := [32]byte{0xc0, byte(c), byte(s.Shape)}
			sig, err := sk.SignStateful(m, c)
			if err != nil {
				t.Fatal(err)
			}
			if !Verify(pk[:], sig, m) {
				t.Fatal("baseline rejected")
			}
			l := layoutOf(t, sig)
			digest, height, index := statefulDigest([]byte(SegwitP2MRContext), pk[:], sig, m)
			orig := binary.BigEndian.Uint16(sig[l.ctrOff:])
			tw := newTweak((*node)(pk[0:16]))
			want, ok := tw.wotsCDigits(&digest, height, index, orig)
			if !ok {
				t.Fatal("signer's counter does not satisfy the sum")
			}
			swapped := 0
			for alt := 0; alt < 1<<16 && swapped < 8; alt++ {
				if uint16(alt) == orig {
					continue
				}
				d, ok := tw.wotsCDigits(&digest, height, index, uint16(alt))
				if !ok {
					continue
				}
				if d == want {
					continue // identical digits would be a 2^-128 event
				}
				b := append([]byte(nil), sig...)
				binary.BigEndian.PutUint16(b[l.ctrOff:], uint16(alt))
				if Verify(pk[:], b, m) {
					t.Fatalf("%+v ctr %d: alternative grinding counter %d accepted", s, c, alt)
				}
				swapped++
			}
			if swapped == 0 {
				t.Fatalf("%+v: no alternative counter with digit sum %d found", s, wotsCSum)
			}
		}
	}
}

func TestContextLengthLimits(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 2})
	m := [32]byte{0xcc}
	ctx255 := bytes.Repeat([]byte{0xa5}, 255)
	sig, err := sk.SignStatefulContext(ctx255, m, 0)
	if err != nil {
		t.Fatalf("255-byte context refused: %v", err)
	}
	if !VerifyContext(ctx255, pk[:], sig, m) {
		t.Fatal("255-byte context signature rejected")
	}
	if VerifyContext(ctx255[:254], pk[:], sig, m) || Verify(pk[:], sig, m) ||
		VerifyContext(append(append([]byte(nil), ctx255...), 0xa5), pk[:], sig, m) {
		t.Fatal("signature accepted under a different context")
	}
	if _, err := sk.SignStatefulContext(make([]byte, 256), m, 1); !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("256-byte context: %v", err)
	}
	// The refused 256-byte request must not burn counter 1.
	if sig1, err := sk.SignStatefulContext(nil, m, 1); err != nil || !VerifyContext([]byte{}, pk[:], sig1, m) {
		t.Fatalf("counter 1 after refused long context: %v", err)
	}
	// nil and empty contexts are the same 0-length context.
	sig2, err := sk.SignStatefulContext([]byte{}, m, 2)
	if err != nil || !VerifyContext(nil, pk[:], sig2, m) {
		t.Fatalf("empty context: %v", err)
	}
	// A StatefulSigner with a 256-byte context refuses without persisting.
	_, sk2 := testKey(t, Structure{Unbalanced, 1})
	persisted := 0
	st := NewStatefulSigner(sk2, 0, func(uint64) error { persisted++; return nil }).WithContext(make([]byte, 256))
	if _, _, err := st.Sign(m); !errors.Is(err, ErrContextTooLong) || persisted != 0 || st.Next() != 0 {
		t.Fatalf("signer with long context: %v persisted=%d next=%d", err, persisted, st.Next())
	}
	st.WithContext(ctx255)
	sig3, ctr, err := st.Sign(m)
	if pub2 := sk2.Public(); err != nil || ctr != 0 || !VerifyContext(ctx255, pub2[:], sig3, m) {
		t.Fatalf("signer with 255-byte context: %v", err)
	}
	if testing.Short() {
		return
	}
	ssig, err := sk.SignStatelessContext(ctx255, m, nil)
	if err != nil || !VerifyContext(ctx255, pk[:], ssig, m) {
		t.Fatalf("stateless 255-byte context: %v", err)
	}
	if VerifyContext(ctx255[:254], pk[:], ssig, m) {
		t.Fatal("stateless signature accepted under a shorter context")
	}
}

// TestUnbalancedDepth255 signs along the deepest unbalanced tree. From depth
// 32 the index field is 4 bytes (BIP-363); depth 255 has indicator 0.
func TestUnbalancedDepth255(t *testing.T) {
	s := Structure{Unbalanced, 255}
	pk, sk := testKey(t, s)
	for _, c := range []uint64{30, 31, 32, 39, 62, 63, 64, 254, 255} {
		m := [32]byte{0xdd, byte(c)}
		sig, err := sk.SignStateful(m, c)
		if err != nil {
			t.Fatal(err)
		}
		idx, depth, _ := s.Leaf(c)
		if sig[0] != byte(255-int(depth)) || len(sig) != SignatureSize(sig[0]) {
			t.Fatalf("ctr %d: indicator %d len %d", c, sig[0], len(sig))
		}
		if !Verify(pk[:], sig, m) {
			t.Fatalf("ctr %d (depth %d, index %d) rejected", c, depth, idx)
		}
		if w, want := layoutOf(t, sig).width, (min(int(depth), 32)+7)/8; w != want {
			t.Fatalf("ctr %d (depth %d): index width %d, want %d", c, depth, w, want)
		}
		if depth > 32 {
			// The old 64-bit layout (one more index byte) is rejected.
			old := append(append(append([]byte(nil), sig[:17]...), 0), sig[17:]...)
			if Verify(pk[:], old, m) {
				t.Fatalf("ctr %d (depth %d): old index width accepted", c, depth)
			}
		}
		if depth == 255 {
			if sig[0] != 0 || len(sig) != 4615 {
				t.Fatalf("depth 255: indicator %d len %d", sig[0], len(sig))
			}
			// trailing byte / truncation at the largest stateful size
			if Verify(pk[:], append(append([]byte(nil), sig...), 0), m) || Verify(pk[:], sig[:len(sig)-1], m) {
				t.Fatal("depth 255: wrong length accepted")
			}
		}
	}
	if _, err := sk.SignStateful([32]byte{}, 256); !errors.Is(err, ErrStateExhausted) {
		t.Fatalf("counter 256: %v", err)
	}
}

// syntheticBalancedKey builds a Balanced key of the given depth in which only
// the listed leaves are real WOTS+C public keys; every other leaf is a filler
// value. Signing with a real leaf and verifying exercise exactly the same
// code as a fully generated key, at a fraction of the key-generation cost.
func syntheticBalancedKey(t testing.TB, depth uint8, real []uint64) (PublicKey, *PrivateKey) {
	t.Helper()
	s := Structure{Balanced, depth}
	sk := &PrivateKey{structure: s}
	for i := range sk.skSeed {
		sk.skSeed[i], sk.skPrf[i], sk.pkSeed[i], sk.slRoot[i] = byte(i), byte(i+16), byte(i+32), byte(i+48)
	}
	tw := newTweak(&sk.pkSeed)
	d := int(depth)
	sk.levels = make([][]node, d+1)
	leaves := make([]node, 1<<d)
	for i := range leaves {
		binary.BigEndian.PutUint64(leaves[i][:8], uint64(i)^0xf111e7)
	}
	for _, i := range real {
		leaves[i] = tw.wotsCPkGen(&sk.skSeed, uint8(fxmssHeight-d), i, s)
	}
	sk.levels[d] = leaves
	for k := d - 1; k >= 0; k-- {
		lvl := make([]node, 1<<k)
		child := sk.levels[k+1]
		for i := range lvl {
			a := mkAddr(uint8(fxmssHeight-k), uint64(i), adrsFxmssTree, 0, 0, 0)
			lvl[i] = tw.h2(&a, &child[2*i], &child[2*i+1])
		}
		sk.levels[k] = lvl
	}
	sk.sfRoot = sk.levels[0][0]
	return sk.Public(), sk
}

// TestBalancedMaxDepth round-trips signatures at MaxBalancedDepth (2^20
// leaves, 3-byte index field). The default run uses a synthetic tree; set
// SHRINCS_FULL_KEYGEN=1 to also generate the real key (about 30 s).
func TestBalancedMaxDepth(t *testing.T) {
	ctrs := []uint64{0, 1<<20 - 1, 0x5a5a5}
	check := func(t *testing.T, pk PublicKey, sk *PrivateKey) {
		for _, c := range ctrs {
			m := [32]byte{0xba, byte(c)}
			sig, err := sk.SignStateful(m, c)
			if err != nil {
				t.Fatal(err)
			}
			l := layoutOf(t, sig)
			if l.depth != MaxBalancedDepth || l.width != 3 || len(sig) != 17+3+2+512+16*20 {
				t.Fatalf("ctr %d: depth %d width %d len %d", c, l.depth, l.width, len(sig))
			}
			if !Verify(pk[:], sig, m) {
				t.Fatalf("ctr %d rejected", c)
			}
			for bit := 20; bit < 24; bit++ { // index >= 2^20 in the 3-byte field
				b := append([]byte(nil), sig...)
				b[l.idxOff] |= 1 << (bit - 16)
				if Verify(pk[:], b, m) {
					t.Fatalf("index bit %d accepted", bit)
				}
			}
			for _, lvl := range []int{0, 19} { // first and last auth-path node
				b := append([]byte(nil), sig...)
				b[l.authOff+16*lvl] ^= 1
				if Verify(pk[:], b, m) {
					t.Fatalf("auth level %d flip accepted", lvl)
				}
			}
		}
		if _, err := sk.SignStateful([32]byte{}, 1<<20); !errors.Is(err, ErrStateExhausted) {
			t.Fatalf("counter 2^20: %v", err)
		}
	}
	t.Run("synthetic", func(t *testing.T) {
		pk, sk := syntheticBalancedKey(t, MaxBalancedDepth, ctrs)
		check(t, pk, sk)
	})
	t.Run("full", func(t *testing.T) {
		if os.Getenv("SHRINCS_FULL_KEYGEN") == "" {
			t.Skip("set SHRINCS_FULL_KEYGEN=1 for the 2^20-leaf key generation")
		}
		pk, sk := testKey(t, Structure{Balanced, MaxBalancedDepth})
		check(t, pk, sk)
	})
}

// TestIndexAtLeastTwoToDepth sets index bits at and above the tree depth.
func TestIndexAtLeastTwoToDepth(t *testing.T) {
	// Balanced depth 3 (1-byte field) and 10 (2-byte field).
	for _, s := range []Structure{{Balanced, 3}, {Balanced, 10}} {
		pk, sk := testKey(t, s)
		m := [32]byte{0x1d}
		sig, err := sk.SignStateful(m, 5)
		if err != nil {
			t.Fatal(err)
		}
		l := layoutOf(t, sig)
		for bit := l.depth; bit < 8*l.width; bit++ {
			b := append([]byte(nil), sig...)
			pos := l.idxOff + l.width - 1 - bit/8
			b[pos] |= 1 << (bit % 8)
			if Verify(pk[:], b, m) {
				t.Fatalf("%+v: index bit %d accepted", s, bit)
			}
		}
	}
	// Depth 31 (4-byte field): bit 31 must be rejected by the range check.
	s := Structure{Unbalanced, 255}
	pk, sk := testKey(t, s)
	m := [32]byte{0x31}
	sig, err := sk.SignStateful(m, 30) // depth 31, index 1
	if err != nil {
		t.Fatal(err)
	}
	l := layoutOf(t, sig)
	if l.depth != 31 || l.width != 4 {
		t.Fatalf("depth %d width %d", l.depth, l.width)
	}
	b := append([]byte(nil), sig...)
	b[l.idxOff] |= 0x80
	if Verify(pk[:], b, m) {
		t.Fatal("depth 31: index 2^31+1 accepted")
	}
	// Depth 40 (4-byte field, BIP-363): a changed index changes the leaf and
	// the signature fails.
	sig, err = sk.SignStateful(m, 39) // depth 40, index 1
	if err != nil {
		t.Fatal(err)
	}
	if l = layoutOf(t, sig); l.depth != 40 || l.width != 4 {
		t.Fatalf("depth %d width %d", l.depth, l.width)
	}
	b = append([]byte(nil), sig...)
	b[l.idxOff] |= 0x80
	if Verify(pk[:], b, m) {
		t.Fatal("depth 40: index 2^31+1 accepted")
	}
}

// TestMalformedEncodings covers lengths and indicators on freshly signed
// signatures.
func TestMalformedEncodings(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 4})
	m := [32]byte{0x3e}
	sig, err := sk.SignStateful(m, 2) // depth 3
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pk[:], sig, m) {
		t.Fatal("baseline")
	}
	for n := 0; n < len(sig); n++ {
		if Verify(pk[:], sig[:n], m) {
			t.Fatalf("truncated to %d accepted", n)
		}
	}
	for _, tail := range [][]byte{{0}, {0xff}, sig[len(sig)-16:], make([]byte, 5777-len(sig))} {
		if Verify(pk[:], append(append([]byte(nil), sig...), tail...), m) {
			t.Fatalf("trailing %d bytes accepted", len(tail))
		}
	}
	// Relabel as every other indicator, both as-is and resized to match.
	for ind := 0; ind < 256; ind++ {
		if byte(ind) == sig[0] {
			continue
		}
		b := append([]byte(nil), sig...)
		b[0] = byte(ind)
		if Verify(pk[:], b, m) {
			t.Fatalf("indicator %d accepted", ind)
		}
		r := make([]byte, SignatureSize(byte(ind)))
		copy(r, sig)
		r[0] = byte(ind)
		if Verify(pk[:], r, m) {
			t.Fatalf("resized indicator %d accepted", ind)
		}
	}
	// A signature padded to the stateless length with indicator 255.
	st := make([]byte, StatelessSignatureSize)
	copy(st, sig)
	st[0] = StatelessIndicator
	if Verify(pk[:], st, m) {
		t.Fatal("stateful body as stateless accepted")
	}
}

func TestStatelessHedgedEdge(t *testing.T) {
	if testing.Short() {
		t.Skip("stateless signing")
	}
	pk, sk := testKey(t, Structure{Unbalanced, 2})
	m := [32]byte{0x48}
	det, err := sk.SignStateless(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	// opt_rand = pk_seed reproduces the deterministic signature.
	same, err := sk.SignStateless(m, pk[:16])
	if err != nil || !bytes.Equal(det, same) {
		t.Fatalf("explicit pk_seed randomness differs from deterministic: %v", err)
	}
	for _, r := range [][]byte{make([]byte, 16), bytes.Repeat([]byte{0xff}, 16)} {
		h, err := sk.SignStateless(m, r)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(h, det) || !Verify(pk[:], h, m) {
			t.Fatalf("hedged %x", r[0])
		}
		m2 := m
		m2[31] ^= 1
		if Verify(pk[:], h, m2) {
			t.Fatal("hedged signature accepted for another message")
		}
	}
	for _, n := range []int{0, 15, 17, 32} {
		if _, err := sk.SignStateless(m, make([]byte, n)); !errors.Is(err, ErrInvalidRandomness) {
			t.Fatalf("%d-byte randomness: %v", n, err)
		}
	}
}

// TestBitFlipRegions flips every bit of every region of a fresh stateful
// signature, of the public key and of the message.
func TestBitFlipRegions(t *testing.T) {
	for _, s := range []Structure{{Unbalanced, 4}, {Balanced, 4}} {
		pk, sk := testKey(t, s)
		m := [32]byte{0xb1, 0x7f}
		sig, err := sk.SignStateful(m, 3)
		if err != nil {
			t.Fatal(err)
		}
		if !Verify(pk[:], sig, m) {
			t.Fatal("baseline")
		}
		l := layoutOf(t, sig)
		regions := []struct {
			name   string
			lo, hi int
		}{
			{"indicator", 0, 1},
			{"R", l.rOff, l.idxOff},
			{"index", l.idxOff, l.ctrOff},
			{"counter", l.ctrOff, l.chainOff},
			{"chains", l.chainOff, l.authOff},
			{"auth path", l.authOff, l.sigEnd},
		}
		for _, r := range regions {
			if r.hi <= r.lo {
				t.Fatalf("%s: empty region", r.name)
			}
			for bit := r.lo * 8; bit < r.hi*8; bit++ {
				b := append([]byte(nil), sig...)
				b[bit/8] ^= 1 << (bit % 8)
				if Verify(pk[:], b, m) {
					t.Fatalf("%+v: %s bit %d accepted", s, r.name, bit)
				}
			}
		}
		for bit := 0; bit < 8*PublicKeySize; bit++ {
			p := pk
			p[bit/8] ^= 1 << (bit % 8)
			if Verify(p[:], sig, m) {
				t.Fatalf("%+v: pk bit %d accepted", s, bit)
			}
		}
		for bit := 0; bit < 256; bit++ {
			mm := m
			mm[bit/8] ^= 1 << (bit % 8)
			if Verify(pk[:], sig, mm) {
				t.Fatalf("%+v: msg bit %d accepted", s, bit)
			}
		}
	}
}

// TestRepeatedDigestDistinctLeaves signs the same digest through a
// StatefulSigner several times: each signature uses a fresh leaf.
func TestRepeatedDigestDistinctLeaves(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 3})
	st := NewStatefulSigner(sk, 0, nil) // nil persist: tests only
	m := [32]byte{0x77}
	var sigs [][]byte
	for i := uint64(0); i < 4; i++ {
		sig, ctr, err := st.Sign(m)
		if err != nil || ctr != i || !Verify(pk[:], sig, m) {
			t.Fatalf("sign %d: ctr %d %v", i, ctr, err)
		}
		for _, prev := range sigs {
			if bytes.Equal(prev, sig) {
				t.Fatal("identical signature at two counters")
			}
		}
		sigs = append(sigs, sig)
	}
	if _, _, err := st.Sign(m); !errors.Is(err, ErrStateExhausted) || st.Next() != 4 || st.Remaining() != 0 {
		t.Fatalf("exhaustion with nil persist: %v next %d", err, st.Next())
	}
	// The key itself refuses a used counter even for the same digest.
	if _, err := sk.SignStateful(m, 1); !errors.Is(err, ErrCounterReused) {
		t.Fatalf("same digest, same counter: %v", err)
	}
}

// TestSignerCrashAfterPersist simulates a crash after the reservation was
// persisted but before the signature was produced: the restarted signer
// must start past the burned counter.
func TestSignerCrashAfterPersist(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 4})
	var disk uint64 // the durable record
	type crash struct{}
	persist := func(n uint64) error { disk = n; return nil }

	st := NewStatefulSigner(sk, disk, persist)
	if _, ctr, err := st.Sign([32]byte{1}); err != nil || ctr != 0 {
		t.Fatalf("first sign: %d %v", ctr, err)
	}
	burned := disk // 1
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("no crash")
			}
		}()
		crashing := NewStatefulSigner(sk, disk, func(n uint64) error {
			disk = n // the write reached the disk ...
			panic(crash{})
		})
		crashing.Sign([32]byte{2}) // ... and the process died
	}()
	if disk != burned+1 {
		t.Fatalf("persisted %d, want %d", disk, burned+1)
	}
	// Restart: a fresh key object (empty in-memory guard) from the disk record.
	_, sk2 := testKey(t, Structure{Unbalanced, 4})
	re := NewStatefulSigner(sk2, disk, persist)
	sig, ctr, err := re.Sign([32]byte{3})
	if err != nil || ctr <= burned || !Verify(pk[:], sig, [32]byte{3}) {
		t.Fatalf("after restart: ctr %d (burned %d) %v", ctr, burned, err)
	}
	if disk != ctr+1 {
		t.Fatalf("disk %d after ctr %d", disk, ctr)
	}
}

// TestSignerPersistFailure: no signature, no counter consumed, and the next
// successful Sign does not reuse a counter that produced a signature.
func TestSignerPersistFailure(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 3})
	fail := true
	var disk uint64
	st := NewStatefulSigner(sk, 0, func(n uint64) error {
		if fail {
			return errors.New("io error")
		}
		disk = n
		return nil
	})
	sig, ctr, err := st.Sign([32]byte{1})
	if err == nil || sig != nil || ctr != 0 || st.Next() != 0 || st.Remaining() != 4 {
		t.Fatalf("persist failure: sig=%v ctr=%d next=%d err=%v", sig != nil, ctr, st.Next(), err)
	}
	fail = false
	used := map[uint64]bool{}
	for i := 0; i < 4; i++ {
		m := [32]byte{byte(i + 10)}
		sig, ctr, err := st.Sign(m)
		if err != nil || used[ctr] || !Verify(pk[:], sig, m) || disk != ctr+1 {
			t.Fatalf("sign %d: ctr %d disk %d %v", i, ctr, disk, err)
		}
		used[ctr] = true
	}
}

// TestSignerExhaustionFallsBackToStateless checks the documented behaviour:
// ErrStateExhausted without persisting, after which stateless signing works.
func TestSignerExhaustionFallsBackToStateless(t *testing.T) {
	pk, sk := testKey(t, Structure{Unbalanced, 1})
	calls := 0
	st := NewStatefulSigner(sk, 0, func(uint64) error { calls++; return nil })
	for i := 0; i < 2; i++ {
		if _, _, err := st.Sign([32]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if _, _, err := st.Sign([32]byte{9}); !errors.Is(err, ErrStateExhausted) {
			t.Fatalf("exhausted: %v", err)
		}
	}
	if calls != 2 || st.Next() != 2 || st.Remaining() != 0 {
		t.Fatalf("persist calls %d next %d", calls, st.Next())
	}
	// A signer resumed from a corrupt, too-large position is also exhausted.
	if _, _, err := NewStatefulSigner(sk, 1<<63, nil).Sign([32]byte{}); !errors.Is(err, ErrStateExhausted) {
		t.Fatalf("huge position: %v", err)
	}
	if _, _, err := NewStatefulSigner(sk, ^uint64(0), nil).Sign([32]byte{}); !errors.Is(err, ErrStateExhausted) {
		t.Fatalf("max position: %v", err)
	}
	if testing.Short() {
		return
	}
	sig, err := sk.SignStateless([32]byte{9}, nil)
	if err != nil || !Verify(pk[:], sig, [32]byte{9}) || IsStateful(sig[0]) {
		t.Fatalf("stateless fallback: %v", err)
	}
}

// FuzzVerifyNoAccept mutates valid signatures, public keys and messages and
// asserts that Verify never accepts anything but the exact original triple.
func FuzzVerifyNoAccept(f *testing.F) {
	type base struct {
		pk  []byte
		sig []byte
		m   [32]byte
	}
	var bases []base
	for _, c := range []struct {
		key string
		idx int
	}{{"unbalanced8", 0}, {"unbalanced8", 2}, {"balanced10", 0}, {"unbalanced255", 3}, {"unbalanced8", 4}} {
		pk, m, sig := fixture(f, c.key, c.idx)
		bases = append(bases, base{pk, sig, m})
	}
	f.Add(uint8(0), uint16(0), []byte{1}, []byte{}, []byte{}, int8(0))
	f.Add(uint8(1), uint16(17), []byte{0, 1}, []byte{}, []byte{}, int8(0))
	f.Add(uint8(2), uint16(18), []byte{0xff, 0xff}, []byte{}, []byte{}, int8(0))
	f.Add(uint8(3), uint16(4000), []byte{}, []byte{1}, []byte{}, int8(0))
	f.Add(uint8(4), uint16(100), []byte{}, []byte{}, []byte{0, 0, 1}, int8(1))
	f.Add(uint8(1), uint16(0), []byte{}, []byte{}, []byte{}, int8(-1))
	f.Fuzz(func(t *testing.T, which uint8, pos uint16, sigX, msgX, pkX []byte, resize int8) {
		b := bases[int(which)%len(bases)]
		sig := append([]byte(nil), b.sig...)
		for i, x := range sigX {
			sig[(int(pos)+i)%len(sig)] ^= x
		}
		switch {
		case resize > 0:
			sig = append(sig, make([]byte, int(resize))...)
		case resize < 0:
			sig = sig[:max(0, len(sig)+int(resize))]
		}
		m := b.m
		for i, x := range msgX {
			m[i%32] ^= x
		}
		pk := append([]byte(nil), b.pk...)
		for i, x := range pkX {
			pk[i%len(pk)] ^= x
		}
		if !Verify(pk, sig, m) {
			return
		}
		if m != b.m {
			t.Fatalf("accepted a different message %x", m)
		}
		if !bytes.Equal(pk, b.pk) {
			t.Fatalf("accepted under a different public key")
		}
		if !bytes.Equal(sig, b.sig) {
			t.Fatalf("accepted a different signature for the same message")
		}
	})
}
