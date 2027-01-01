// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import (
	"reflect"
	"sync"

	"dogego/chain"
	"dogego/consensus"
)

// BuildSoftforksForTip returns Core-shaped softforks and bip9_softforks for getblockchaininfo.
// When j is non-nil, bip9 entries are computed with the BIP9 version-bits state machine (Core versionbits.cpp).
func BuildSoftforksForTip(j consensus.HeaderChain, tip int64, net chain.Network) ([]interface{}, map[string]interface{}) {
	if tip < 0 {
		tip = 0
	}
	dc := consensus.LookupConsensus(net, tip)
	soft := []interface{}{
		softForkDesc("bip34", 2, dc.BIP34Height, tip),
		softForkDesc("bip66", 3, dc.BIP66Height, tip),
		softForkDesc("bip65", 4, dc.BIP65Height, tip),
	}
	if h := consensus.P2MRActivationHeight(net); h != consensus.NoActivationHeight {
		soft = append(soft, map[string]interface{}{"id": "p2mr", "height": h, "reject": map[string]interface{}{"status": tip >= h}})
	}
	if h := consensus.PSTBActivationHeight(net); h != consensus.NoActivationHeight {
		hc := consensus.PSTBCommitHeight(net)
		soft = append(soft, map[string]interface{}{"id": "pstbcommit", "height": hc, "reject": map[string]interface{}{"status": tip >= hc}})
		soft = append(soft, map[string]interface{}{"id": "pstb", "height": h, "reject": map[string]interface{}{"status": tip >= h}})
	}
	bip9 := map[string]interface{}{}
	p := consensus.BIP9ParamsForNetwork(net)
	for _, dep := range p.Deployments {
		bip9[dep.Name] = bip9DeploymentDesc(j, net, dep, p, tip, dc.CSVHeight)
	}
	return soft, bip9
}

func softForkDesc(id string, version, activationHeight int, tip int64) map[string]interface{} {
	active := tip >= int64(activationHeight)
	return map[string]interface{}{
		"id":      id,
		"version": version,
		"reject": map[string]interface{}{
			"status": active,
		},
	}
}

func bip9DeploymentDesc(j consensus.HeaderChain, net chain.Network, dep consensus.BIP9Deployment, p consensus.BIP9Params, tip int64, csvHeight int) map[string]interface{} {
	if dep.Timeout == 0 {
		return map[string]interface{}{
			"status":    consensus.ThresholdDefined.String(),
			"bit":       dep.Bit,
			"startTime": dep.StartTime,
			"timeout":   dep.Timeout,
			"since":     int64(0),
		}
	}
	// Buried CSV height is Core's post-activation source of truth. Walking
	// version bits from genesis on every getblockchaininfo froze Core-shaped
	// dashboards (difficulty / size_on_disk / mempool) behind a 10s timeout.
	if dep.Name == "csv" && csvHeight > 0 && tip >= int64(csvHeight) {
		return bip9CSVHeightFallback(csvHeight, tip, dep)
	}
	if out, ok := bip9TerminalCached(j, net, dep, tip); ok {
		return out
	}
	if j != nil {
		r, err := consensus.EvaluateBIP9AtHeight(j, tip, net, dep, p.Period, p.Threshold)
		if err == nil {
			if r.Status == consensus.ThresholdActive || r.Status == consensus.ThresholdFailed {
				bip9TerminalStore(j, net, dep, tip, r)
			}
			since := r.Since
			if dep.Name == "csv" && r.Status == consensus.ThresholdActive && int64(csvHeight) > since {
				since = int64(csvHeight)
			}
			out := map[string]interface{}{
				"status":    r.Status.String(),
				"bit":       r.Bit,
				"startTime": r.StartTime,
				"timeout":   r.Timeout,
				"since":     since,
			}
			if stats := bip9Statistics(j, net, dep, p, tip, r.Status); stats != nil {
				out["statistics"] = stats
			}
			return out
		}
	}
	if dep.Name == "csv" {
		return bip9CSVHeightFallback(csvHeight, tip, dep)
	}
	return map[string]interface{}{
		"status":    consensus.ThresholdDefined.String(),
		"bit":       dep.Bit,
		"startTime": dep.StartTime,
		"timeout":   dep.Timeout,
		"since":     int64(0),
	}
}

func bip9CSVHeightFallback(csvHeight int, tip int64, dep consensus.BIP9Deployment) map[string]interface{} {
	status := consensus.ThresholdDefined.String()
	since := int64(0)
	if tip >= int64(csvHeight) {
		status = consensus.ThresholdActive.String()
		since = int64(csvHeight)
	}
	return map[string]interface{}{
		"status":    status,
		"bit":       dep.Bit,
		"startTime": dep.StartTime,
		"timeout":   dep.Timeout,
		"since":     since,
	}
}

// bip9Terminal remembers a final BIP9 state (active or failed) per header
// chain, like Core's versionbits cache: once the state is known it is not
// computed again, so getblockchaininfo reads no header for it. A final state
// holds for every later tip of the same chain.
type bip9TerminalKey struct {
	j    uintptr
	net  chain.Network
	name string
}

type bip9TerminalEntry struct {
	knownAt int64
	out     map[string]interface{}
}

var bip9Terminal sync.Map

func bip9TerminalKeyFor(j consensus.HeaderChain, net chain.Network, dep consensus.BIP9Deployment) (bip9TerminalKey, bool) {
	if j == nil {
		return bip9TerminalKey{}, false
	}
	v := reflect.ValueOf(j)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return bip9TerminalKey{}, false
	}
	return bip9TerminalKey{j: v.Pointer(), net: net, name: dep.Name}, true
}

func bip9TerminalStore(j consensus.HeaderChain, net chain.Network, dep consensus.BIP9Deployment, tip int64, r consensus.BIP9Result) {
	k, ok := bip9TerminalKeyFor(j, net, dep)
	if !ok {
		return
	}
	bip9Terminal.Store(k, bip9TerminalEntry{knownAt: tip, out: map[string]interface{}{
		"status":    r.Status.String(),
		"bit":       r.Bit,
		"startTime": r.StartTime,
		"timeout":   r.Timeout,
		"since":     r.Since,
	}})
}

func bip9TerminalCached(j consensus.HeaderChain, net chain.Network, dep consensus.BIP9Deployment, tip int64) (map[string]interface{}, bool) {
	k, ok := bip9TerminalKeyFor(j, net, dep)
	if !ok {
		return nil, false
	}
	v, ok := bip9Terminal.Load(k)
	if !ok {
		return nil, false
	}
	e := v.(bip9TerminalEntry)
	if tip < e.knownAt {
		return nil, false
	}
	out := make(map[string]interface{}, len(e.out))
	for key, val := range e.out {
		out[key] = val
	}
	return out, true
}
