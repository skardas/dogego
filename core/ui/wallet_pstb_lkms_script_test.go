// SPDX-License-Identifier: MIT

package ui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// index.html loads /pstb-panel.js: the route must serve it.
func TestWalletPSTBMigrationPanelScript(t *testing.T) {
	cfg, _, _ := testWalletFastSetup(t)
	mux := http.NewServeMux()
	registerWalletPSTBMigrationRoute(mux, cfg, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/pstb-panel.js?v=lkms1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "javascript") || !strings.Contains(string(b), "pstb-migration-card") {
		t.Fatalf("pstb-panel.js: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}
