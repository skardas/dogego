// SPDX-License-Identifier: MIT

package pstbrecords

import "testing"

// Public keys of watched addresses survive a restart.
func TestLKMSWatchPubKeys(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenLKMS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddWatchPubKey([]string{"h1", "h2"}, "02ab"); err != nil {
		t.Fatal(err)
	}
	s = reopenLKMS(t, dir)
	for _, h := range []string{"h1", "h2"} {
		if v, ok := s.WatchPubKey(h); !ok || v != "02ab" {
			t.Fatalf("%s: %q %v", h, v, ok)
		}
	}
	if _, ok := s.WatchPubKey("h3"); ok {
		t.Fatal("unknown hash found")
	}
}
