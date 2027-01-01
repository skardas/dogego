// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"dogego/applog"
	"dogego/rpc"
)

// Misbehavior scoring as Core Misbehaving (net_processing.cpp:771-788) and
// SendRejectsAndCheckIfBanned (net_processing.cpp:2805-2830).
const (
	// misbehaviorBanThreshold is DEFAULT_BANSCORE_THRESHOLD (validation.h:146).
	misbehaviorBanThreshold = 100
	// misbehaviorDefaultBanSec is DEFAULT_MISBEHAVING_BANTIME (net.h:94).
	misbehaviorDefaultBanSec = int64(86400)

	misbehaviorInvalidHeaders = 20
	misbehaviorReject         = 10
	misbehaviorInvalidBlock   = 50
	misbehaviorInvalidTx      = 10

	misbehaviorMaxTracked = 4096
)

// MisbehaviorTracker keeps Core's per-connection misbehaviour score
// (CNodeState::nMisbehavior). A score lives as long as the connection: it
// starts at 0 for every new connection (net_processing.cpp:230) and is
// dropped on disconnect. When a score crosses -banscore the connection is
// closed and the peer's IP banned for -bantime, except for addnode peers
// (never punished) and local addresses (disconnected, not banned).
type MisbehaviorTracker struct {
	mu        sync.Mutex
	ban       rpc.BanManager
	pm        *PeerMgr
	scores    map[string]int // connection address -> score
	threshold int
	banSec    int64
}

// NewMisbehaviorTracker creates a tracker backed by the node ban manager.
func NewMisbehaviorTracker(ban rpc.BanManager) *MisbehaviorTracker {
	return &MisbehaviorTracker{
		ban:       ban,
		scores:    make(map[string]int),
		threshold: misbehaviorBanThreshold,
		banSec:    misbehaviorDefaultBanSec,
	}
}

// SetPeerMgr enables disconnecting misbehaving sessions (set after PeerMgr is constructed).
func (m *MisbehaviorTracker) SetPeerMgr(pm *PeerMgr) {
	if m != nil {
		m.pm = pm
	}
}

// SetBanPolicy sets -banscore and -bantime (0 keeps Core's default).
func (m *MisbehaviorTracker) SetBanPolicy(banScore int, banTimeSec int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if banScore > 0 {
		m.threshold = banScore
	}
	if banTimeSec > 0 {
		m.banSec = banTimeSec
	}
}

// SetPersistPath is kept for callers. Scores are per connection as in Core
// and are no longer written to disk.
func (m *MisbehaviorTracker) SetPersistPath(string) {}

// misbehaviorKey is the connection key of addr.
func misbehaviorKey(addr string) string {
	addr = strings.TrimSpace(addr)
	if host, port, err := net.SplitHostPort(addr); err == nil {
		return net.JoinHostPort(strings.ToLower(host), port)
	}
	return strings.ToLower(addr)
}

// isLocalPeerIP is Core CNetAddr::IsLocal (netaddress.cpp:117-128):
// 0.0.0.0/8, 127.0.0.0/8 and ::1.
func isLocalPeerIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 0 || v4[0] == 127
	}
	return ip.Equal(net.IPv6loopback)
}

// Note adds amount to the score of the connection addr (host:port).
func (m *MisbehaviorTracker) Note(addr string, amount int, reason string) {
	if m == nil || amount <= 0 || addr == "" {
		return
	}
	key := misbehaviorKey(addr)
	m.mu.Lock()
	if _, ok := m.scores[key]; !ok && len(m.scores) >= misbehaviorMaxTracked {
		for k := range m.scores {
			delete(m.scores, k)
			if len(m.scores) < misbehaviorMaxTracked*3/4 {
				break
			}
		}
	}
	before := m.scores[key]
	m.scores[key] = before + amount
	score := m.scores[key]
	threshold, banSec := m.threshold, m.banSec
	m.mu.Unlock()
	// fShouldBan is set when the score crosses the threshold
	// (net_processing.cpp:779-783).
	if score < threshold || before >= threshold {
		applog.Line("net", fmt.Sprintf("misbehavior %s +%d (%s, score %d/%d)", key, amount, reason, score, threshold))
		return
	}
	applog.Line("net", fmt.Sprintf("misbehavior %s +%d (%s, score %d/%d) BAN THRESHOLD EXCEEDED", key, amount, reason, score, threshold))
	m.punish(addr, key, score, banSec, reason)
}

// punish is SendRejectsAndCheckIfBanned for a peer that should be banned.
func (m *MisbehaviorTracker) punish(addr, key string, score int, banSec int64, reason string) {
	m.mu.Lock()
	delete(m.scores, key)
	m.mu.Unlock()
	if m.pm != nil && m.pm.isAddnodeConnection(addr) {
		applog.Line("net", "warning: not punishing addnoded peer "+addr)
		return
	}
	ip := peerHostIP(addr)
	if ip == nil || isLocalPeerIP(ip) {
		applog.Line("net", "warning: not banning local peer "+addr)
		if m.pm != nil {
			_ = m.pm.DisconnectPeerForBan(addr)
		}
		return
	}
	host := strings.ToLower(ip.String())
	if m.ban != nil {
		autoReason := fmt.Sprintf("auto banned: misbehavior (score %d, %s)", score, reason)
		if err := m.ban.SetBanWithReason(host, "add", banSec, false, autoReason); err != nil {
			if !strings.Contains(err.Error(), "already banned") {
				applog.Line("net", "misbehavior ban failed: "+err.Error())
			}
		} else {
			applog.Line("net", fmt.Sprintf("misbehavior ban %s for %d sec (score %d): %s", host, banSec, score, reason))
		}
	}
	if m.pm != nil {
		// CConnman::Ban disconnects every connection of the banned address
		// (net.cpp:494-502), the primary sync peer included.
		m.pm.disconnectHost(ip)
	}
}

// Forget drops the score of a closed connection (CNodeState is destroyed
// on disconnect, net_processing.cpp:296).
func (m *MisbehaviorTracker) Forget(addr string) {
	if m == nil || addr == "" {
		return
	}
	m.mu.Lock()
	delete(m.scores, misbehaviorKey(addr))
	m.mu.Unlock()
}

// DropSaturatedScores removes scores that already reached the ban line.
func (m *MisbehaviorTracker) DropSaturatedScores() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, v := range m.scores {
		if v >= m.threshold {
			delete(m.scores, k)
			n++
		}
	}
	return n
}

// ForgetHosts drops the scores of every connection from the given hosts
// (lowercase IPs). Used when a policy ban is lifted.
func (m *MisbehaviorTracker) ForgetHosts(keys []string) {
	if m == nil || len(keys) == 0 {
		return
	}
	hosts := map[string]bool{}
	for _, k := range keys {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" {
			hosts[k] = true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.scores {
		h := k
		if host, _, err := net.SplitHostPort(k); err == nil {
			h = host
		}
		if hosts[h] {
			delete(m.scores, k)
		}
	}
}

// Score returns the misbehaviour score of the connection addr (0 if unknown).
func (m *MisbehaviorTracker) Score(addr string) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.scores[misbehaviorKey(addr)]
}

func peerHostIP(hostport string) net.IP {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	return net.ParseIP(host)
}

// isAddnodeConnection is Core CNode::fAddnode: an outbound connection to an
// -addnode / addnode RPC address.
func (pm *PeerMgr) isAddnodeConnection(addr string) bool {
	if pm == nil || addr == "" {
		return false
	}
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if l := pm.sessions[addr]; l != nil && l.inbound {
		return false
	}
	for _, a := range pm.preferredAddrs {
		if addnodeMatchesSession(a, addr) {
			return true
		}
	}
	return false
}

// disconnectHost closes every session whose remote IP is ip, the primary
// included.
func (pm *PeerMgr) disconnectHost(ip net.IP) {
	if pm == nil || ip == nil {
		return
	}
	pm.mu.RLock()
	var targets []string
	for addr := range pm.sessions {
		if h := peerHostIP(addr); h != nil && h.Equal(ip) {
			targets = append(targets, addr)
		}
	}
	pm.mu.RUnlock()
	for _, addr := range targets {
		_ = pm.DisconnectPeerForBan(addr)
	}
}
