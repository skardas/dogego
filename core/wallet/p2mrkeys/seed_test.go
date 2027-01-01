// SPDX-License-Identifier: MIT
package p2mrkeys

import (
	"encoding/hex"
	"testing"

	"dogego/consensus/p2mr"
)

// BIP39 seed of "abandon ... about" with an empty passphrase.
const abandonSeed = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"

func seedRoot(t *testing.T, policy, purpose string, index uint32) (string, [32]byte) {
	t.Helper()
	seed, _ := hex.DecodeString(abandonSeed)
	node, err := AccountNode(seed, 0)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := p2mr.ParsePolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	e := &Entry{Policy: policy}
	var first [32]byte
	for i, suite := range pol.Suites() {
		anchor, err := node.Anchor(policy, purpose, index, i)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = anchor
		}
		secret, err := ClauseSecret(suite, anchor)
		if err != nil {
			t.Fatal(err)
		}
		e.Keys = append(e.Keys, Key{Suite: suite, Secret: hex.EncodeToString(secret)})
	}
	signers, err := (&Store{}).signersLocked(e, false)
	if err != nil {
		t.Fatal(err)
	}
	_, root, err := p2mr.LeafForSigners(signers)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(root[:]), first
}

// Vectors from Dogecoin Core src/wallet/test/dipsign_tests.cpp (seed_vectors).
func TestSeedVectorsMatchCore(t *testing.T) {
	_, anchor := seedRoot(t, "A", "receive", 0)
	if got := hex.EncodeToString(anchor[:]); got != "8b8b132614e99ee4fe280eff261e676f3ab761b21280f0d256805d524259bff4" {
		t.Fatalf("anchor A/receive/0/0 = %s", got)
	}
	for _, v := range []struct {
		policy, purpose string
		index           uint32
		root            string
	}{
		{"A", "receive", 0, "6869cd2c305de5ad8d58e6bac86270d4d7113c4a0b884538f5b1801de829e669"},
		{"B", "receive", 0, "3f30f79d5ebb1b6cfed5fffe6e75583b96ad7fd37ff355883d69708383e96c41"},
		{"C", "receive", 0, "f00fe2adc29d2f471bab82ffe6fd8f947f39323f533c3f08d58ef9b1376c5535"},
		{"D", "receive", 0, "8849ffb9a7551832779a6f067619074d79a41d66a2d66c0b705ae3e36688ca01"},
		{"B", "change", 1, "b08da63347a71e396bcfa994de246422d521886b7d6ec1e649791e3e0f8f97a3"},
	} {
		if got, _ := seedRoot(t, v.policy, v.purpose, v.index); got != v.root {
			t.Errorf("%s/%s/%d root = %s, want %s", v.policy, v.purpose, v.index, got, v.root)
		}
	}
	if p := SeedPath(0, "D", "change", 7); p != "m/44'/3'/0'/5'/3'/1'/7'" {
		t.Fatal(p)
	}
}

func TestSeededStore(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(abandonSeed)
	if err := s.SetSeed(seed, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSeed(seed, 0); err == nil {
		t.Fatal("second seed accepted")
	}
	a0, err := s.New("A", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if a0.Root != "6869cd2c305de5ad8d58e6bac86270d4d7113c4a0b884538f5b1801de829e669" || a0.SeedPath != "m/44'/3'/0'/5'/0'/0'/0'" {
		t.Fatalf("first seeded key %s %s", a0.Root, a0.SeedPath)
	}
	a1, err := s.New("A", false, "")
	if err != nil || a1.SeedPath != "m/44'/3'/0'/5'/0'/0'/1'" {
		t.Fatalf("second key %+v %v", a1, err)
	}
	// Recovery of an existing index is idempotent and does not move Next.
	again, err := s.NewAt("A", "receive", 0)
	if err != nil || again.Root != a0.Root || len(s.Entries()) != 2 {
		t.Fatalf("NewAt: %v %d", err, len(s.Entries()))
	}
	if c, err := s.NewAt("B", "change", 1); err != nil || c.Root != "b08da63347a71e396bcfa994de246422d521886b7d6ec1e649791e3e0f8f97a3" {
		t.Fatalf("NewAt change: %v", err)
	}
	if err := s.SetNext("B", "change", 2); err != nil {
		t.Fatal(err)
	}
	// Indexes 2 and 4 are reserved: no name reaches them.
	for _, purpose := range []string{"pmkb", "pstb-refund", ""} {
		if _, err := s.NewAt("A", purpose, 0); err == nil {
			t.Fatalf("purpose %q got a path", purpose)
		}
	}
	st := s.Seed()
	if st.Next["A/receive"] != 2 || st.Next["B/change"] != 2 {
		t.Fatalf("next %v", st.Next)
	}
	// A stateful seeded key enrols in the guard like a random one.
	d, err := s.New("D", true, "")
	if err != nil || !d.Stateful || d.Root != "8849ffb9a7551832779a6f067619074d79a41d66a2d66c0b705ae3e36688ca01" {
		t.Fatalf("stateful D %+v %v", d, err)
	}
}
