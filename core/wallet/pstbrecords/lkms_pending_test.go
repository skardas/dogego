// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"reflect"
	"testing"
)

// A record signed for a group that was never saved (crash) stays listed
// as pending across a restart, takes no lock, and is cleared when a group
// that owns it is saved.
func TestLKMSPendingPlans(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenLKMS(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"p2", "p1", "p2"} {
		if err := s.AddPendingPlan(p); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.PendingPlans(); !reflect.DeepEqual(got, []string{"p1", "p2"}) {
		t.Fatal(got)
	}
	if len(s.Locks()) != 0 {
		t.Fatal("a pending plan took a lock")
	}
	s = reopenLKMS(t, dir)
	if got := s.PendingPlans(); !reflect.DeepEqual(got, []string{"p1", "p2"}) {
		t.Fatalf("pending plans lost on restart: %v", got)
	}
	if err := s.PutGroup(group("g1", map[string][]string{"p1": {"a:0"}})); err != nil {
		t.Fatal(err)
	}
	if got := s.PendingPlans(); !reflect.DeepEqual(got, []string{"p2"}) {
		t.Fatalf("after the group: %v", got)
	}
	if err := s.DropPendingPlans([]string{"p2", "zz"}); err != nil {
		t.Fatal(err)
	}
	s = reopenLKMS(t, dir)
	if got := s.PendingPlans(); len(got) != 0 {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(s.Holders("a:0"), []string{"p1"}) {
		t.Fatal(s.Locks())
	}
}
