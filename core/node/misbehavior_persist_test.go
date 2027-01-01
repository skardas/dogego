// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"os"
	"path/filepath"
	"testing"

	"dogego/rpc"
)

func TestMisbehaviorPersistRoundtrip(t *testing.T) {
	// Core keeps a misbehaviour score only for the life of a connection
	// (CNodeState::nMisbehavior starts at 0, net_processing.cpp:230) and
	// never writes it to disk. Save writes nothing; an old file from an
	// earlier DogeGo is read, applies nothing and is removed.
	dir := t.TempDir()
	path := filepath.Join(dir, "misbehavior_scores.json")
	m1 := NewMisbehaviorTracker(rpc.NewMemoryBanManager())
	m1.Note("203.0.113.9:22556", 15, "test")
	if err := SaveMisbehaviorScores(m1, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("score file written: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"scores":{"203.0.113.9":15}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := NewMisbehaviorTracker(rpc.NewMemoryBanManager())
	LoadMisbehaviorScores(m2, path)
	if got := m2.Score("203.0.113.9:22556"); got != 0 {
		t.Fatalf("score %d", got)
	}
	if got := m2.Score("203.0.113.9"); got != 0 {
		t.Fatalf("host score %d", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("old score file kept: %v", err)
	}
}
