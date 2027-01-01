// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"encoding/json"
	"fmt"
	"os"

	"dogego/applog"
)

// misbehaviorFile is the old misbehavior_scores.json format. Older DogeGo
// versions kept per-IP scores across restarts; Core keeps a score only for
// the life of a connection (CNodeState::nMisbehavior, net_processing.cpp:230),
// so the file is no longer used.
type misbehaviorFile struct {
	Scores map[string]int `json:"scores"`
}

// LoadMisbehaviorScores reads an old score file, applies nothing from it and
// removes it. A missing or broken file is ignored.
func LoadMisbehaviorScores(m *MisbehaviorTracker, path string) {
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f misbehaviorFile
	n := 0
	if json.Unmarshal(b, &f) == nil {
		n = len(f.Scores)
	}
	if err := os.Remove(path); err == nil {
		applog.Line("net", fmt.Sprintf("misbehavior: ignored %d persisted score(s) from %s (scores are per connection, as in Core)", n, path))
	}
	_ = m
}

// SaveMisbehaviorScores writes nothing: scores are not persisted.
func SaveMisbehaviorScores(m *MisbehaviorTracker, path string) error {
	_, _ = m, path
	return nil
}
