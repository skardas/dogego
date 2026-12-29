// SPDX-License-Identifier: MIT

package node

import "dogego/chain"

// pstbLastSlotSample is how many extra addresses are sampled for the last
// automatic outbound slot when no PSTB relay peer is connected (DIP-PSTB
// "Peer selection").
const pstbLastSlotSample = 32

// choosePSTBCandidate returns the first candidate known to advertise
// NODE_PSTB and NODE_WITNESS, or original when none does.
func choosePSTBCandidate(original string, candidates []string, servicesOf func(string) (uint64, bool)) string {
	for _, c := range candidates {
		if s, ok := servicesOf(c); ok && chain.IsPSTBRelayPeer(s) {
			return c
		}
	}
	return original
}

// hasPSTBRelayOutbound reports whether any automatic outbound session is a
// PSTB relay peer.
func (pm *PeerMgr) hasPSTBRelayOutbound() bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	for _, l := range pm.sessions {
		if l.inbound || l.primary || l.peer == nil {
			continue
		}
		if chain.IsPSTBRelayPeer(l.peer.Services) {
			return true
		}
	}
	return false
}

// preferPSTBForLastSlot applies the PSTB outbound preference: when only the
// last automatic outbound slot is free and no outbound peer relays PSTB
// sweeps, sample up to 32 more addresses and dial one advertising PSTB and
// witness support instead of the original candidate. It never disconnects
// a peer to make room.
func (pm *PeerMgr) preferPSTBForLastSlot(addrs []string, want int) []string {
	if pm == nil || len(addrs) != 1 || !chain.PSTBRelayEnabled(pm.params.Net) {
		return addrs
	}
	if want-pm.outboundCount() != 1 || pm.hasPSTBRelayOutbound() {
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
	for len(sample) < pstbLastSlotSample {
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
	// gossiped NODE_PSTB bits would let an addr flood win this slot.
	return []string{choosePSTBCandidate(addrs[0], sample, book.VerifiedServicesOf)}
}
