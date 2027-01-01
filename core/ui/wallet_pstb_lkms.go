// SPDX-License-Identifier: MIT

package ui

import (
	"encoding/json"
	"net/http"

	"dogego/consensus"
	"dogego/ui/websecurity"
)

// registerWalletPSTBMigrationRoute serves the read-only PSTB migration
// panel: the getlegacymigrationinfo summary and the groups. It never
// signs, releases or shows signed bytes.
func registerWalletPSTBMigrationRoute(mux *http.ServeMux, cfg StartConfig, webGate *websecurity.Gate) {
	// The panel script (index.html loads it before app.js).
	serveStaticFile(mux, "/pstb-panel.js", "static/pstb-panel.js", "application/javascript; charset=utf-8")
	mux.HandleFunc("/api/wallet/pstb-migration", func(w http.ResponseWriter, r *http.Request) {
		if webGate != nil && !webGate.RequireUnlocked(w, r) {
			return
		}
		if !requireWalletRead(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(walletPSTBMigration(cfg))
	})
}

func walletPSTBMigration(cfg StartConfig) map[string]any {
	off := map[string]any{"enabled": false}
	if cfg.RPCInvoke == nil || cfg.ActiveWallet() == nil {
		return off
	}
	res := cfg.RPCInvoke("getlegacymigrationinfo", nil)
	if msg, code := rpcResultErr(res); code != 0 {
		off["error"] = msg
		return off
	}
	// Plain JSON values, whatever types the in-process result holds.
	b, err := json.Marshal(res["result"])
	if err != nil {
		return off
	}
	var info struct {
		Summary     map[string]any `json:"summary"`
		Groups      []any          `json:"groups"`
		PSTBHeight  int64          `json:"pstb_height"`
		TipHeight   int64          `json:"tip_height"`
		WarningText string         `json:"warning_text"`
		LockNote    string         `json:"lock_note"`
	}
	if json.Unmarshal(b, &info) != nil || info.Summary == nil {
		return off
	}
	if info.PSTBHeight <= 0 || info.PSTBHeight == consensus.NoActivationHeight {
		return off
	}
	out := map[string]any{"enabled": true, "summary": info.Summary, "groups": info.Groups, "pstb_height": info.PSTBHeight,
		"tip_height": info.TipHeight, "lock_note": info.LockNote}
	if info.Groups == nil {
		out["groups"] = []any{}
	}
	if info.Summary["coverage_status"] != "complete" {
		out["warning"] = info.WarningText
	}
	return out
}
