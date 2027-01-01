// SPDX-License-Identifier: MIT

package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWalletPSTBMigrationPanel(t *testing.T) {
	cfg, _, _ := testWalletFastSetup(t)
	warn := "This migration does not cover all known coins controlled by the same legacy key. Releasing it may expose the remaining coins."
	info := map[string]any{"pstb_height": int64(130), "tip_height": int64(120), "warning_text": warn, "lock_note": "local lock",
		"summary": map[string]any{"legacy_key_count": 1, "coverage_status": "incomplete", "blocking_reasons": []string{"coverage_incomplete", "no_group"}},
		"groups":  []any{}}
	var called []string
	cfg.RPCInvoke = func(method string, params []json.RawMessage) map[string]interface{} {
		called = append(called, method)
		return map[string]interface{}{"result": info}
	}
	mux := http.NewServeMux()
	registerWalletPSTBMigrationRoute(mux, cfg, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	get := func() map[string]any {
		resp, err := http.Get(srv.URL + "/api/wallet/pstb-migration")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := get()
	if out["enabled"] != true || out["warning"] != warn || out["summary"].(map[string]any)["coverage_status"] != "incomplete" {
		t.Fatalf("%v", out)
	}
	// Read only: only getlegacymigrationinfo is called.
	if strings.Join(called, ",") != "getlegacymigrationinfo" {
		t.Fatal(called)
	}
	// Complete coverage: no warning.
	info["summary"].(map[string]any)["coverage_status"] = "complete"
	if out := get(); out["warning"] != nil {
		t.Fatal(out)
	}
	// PSTB not scheduled: the panel is off.
	info["pstb_height"] = int64(0)
	if out := get(); out["enabled"] != false {
		t.Fatal(out)
	}
	// A POST is refused.
	resp, err := http.Post(srv.URL+"/api/wallet/pstb-migration", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal(resp.StatusCode)
	}
}
