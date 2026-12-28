// SPDX-License-Identifier: MIT

package node

import "dogego/chain"

// pmkbLastSlotSample is how many extra addresses are sampled for the last
// automatic outbound slot when no PMKB relay peer is connected (DIP-PMKB
// "Peer selection").
const pmkbLastSlotSample = 32

// choosePMKBCandidate returns the first candidate known to advertise
// NODE_PMKB and NODE_WITNESS, or original when none does.
func choosePMKBCandidate(original string, candidates []string, servicesOf func(string) (uint64, bool)) string {
	for _, c := range candidates {
		if s, ok := servicesOf(c); ok && chain.IsPMKBRelayPeer(s) {
			return c
		}
	}
	return original
}

// hasPMKBRelayOutbound reports whether any automatic outbound session is a
// PMKB relay peer.
func (pm *PeerMgr) hasPMKBRelayOutbound() bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	for _, l := range pm.sessions {
		if l.inbound || l.primary || l.peer == nil {
			continue
		}
		if chain.IsPMKBRelayPeer(l.peer.Services) {
			return true
		}
	}
	return false
}

// preferPMKBForLastSlot applies the PMKB outbound preference: when only the
// last automatic outbound slot is free and no outbound peer relays PMKB
// sweeps, sample up to 32 more addresses and dial one advertising PMKB and
// witness support instead of the original candidate. It never disconnects
// a peer to make room.
func (pm *PeerMgr) preferPMKBForLastSlot(addrs []string, want int) []string {
	if pm == nil || len(addrs) != 1 || !chain.PMKBRelayEnabled(pm.params.Net) {
		return addrs
	}
	if want-pm.outboundCount() != 1 || pm.hasPMKBRelayOutbound() {
		return addrs
	}
	pm.mu.RLock()
	book := pm.addrs
	pm.mu.RUnlock()
	if book == nil {
		return addrs
	}
	skip := map[string]struct{}{addrs[0]: {}}
	var sample []string
	for len(sample) < pmkbLastSlotSample {
		a := pm.pickDialCandidateSkipping(skip)
		if a == "" {
			break
		}
		skip[a] = struct{}{}
		if peerAddrBanned(a) || (!pm.preferredHostPort(a) && !pm.defaultP2PPort(a)) {
			continue
		}
		sample = append(sample, a)
	}
	// Only service bits a peer reported itself in a past handshake count;
	// gossiped NODE_PMKB bits would let an addr flood win this slot.
	return []string{choosePMKBCandidate(addrs[0], sample, book.VerifiedServicesOf)}
}
