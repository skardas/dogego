// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestCoreScriptTestsJSONCatalog documents coverage of Core's script_tests.json corpus
// (EvalScript runner + template verifier; witness rows intentionally skipped).
func TestCoreScriptTestsJSONCatalog(t *testing.T) {
	path := coreScriptTestsJSONPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("Core script_tests.json not found at %s: %v", path, err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	var cases, comments int
	for _, row := range rows {
		var cells []json.RawMessage
		if err := json.Unmarshal(row, &cells); err != nil {
			continue
		}
		if len(cells) < 4 {
			comments++
			continue
		}
		var scriptSig string
		if err := json.Unmarshal(cells[0], &scriptSig); err != nil {
			comments++
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(scriptSig), "Format") || strings.HasPrefix(scriptSig, "It is") {
			comments++
			continue
		}
		cases++
	}
	if cases < 100 {
		t.Fatalf("expected large script_tests corpus, got %d cases", cases)
	}
	supported := len(loadCoreScriptVectors(t))
	t.Logf("Core script_tests.json: %d executable cases, %d header/comment rows; DogeGo template vectors: %d", cases, comments, supported)
}

func coreScriptTestsJSONPath() string {
	return coreVectorPath("script_tests.json")
}

// coreVectorPath supports Core sources in the same checkout or a sibling
// dogecoin checkout. DOGEGO_CORE_TESTDATA can point directly to src/test/data.
func coreVectorPath(name string) string {
	if dir := os.Getenv("DOGEGO_CORE_TESTDATA"); dir != "" {
		return filepath.Join(dir, name)
	}
	_, file, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(file), "..", "..")
	local := filepath.Join(repo, "src", "test", "data", name)
	if _, err := os.Stat(local); !os.IsNotExist(err) {
		return local
	}
	return filepath.Join(repo, "..", "dogecoin", "src", "test", "data", name)
}
