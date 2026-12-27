// SPDX-License-Identifier: MIT

package node

import "dogego/chain"

// dmbLastSlotSample is how many extra addresses are sampled for the last
// automatic outbound slot when no DMB relay peer is connected (DIP-DMB
// "Peer selection").
const dmbLastSlotSample = 32

// chooseDMBCandidate returns the first candidate known to advertise
// NODE_DMB and NODE_WITNESS, or original when none does.
func chooseDMBCandidate(original string, candidates []string, servicesOf func(string) (uint64, bool)) string {
	for _, c := range candidates {
		if s, ok := servicesOf(c); ok && chain.IsDMBRelayPeer(s) {
			return c
		}
	}
	return original
}

// hasDMBRelayOutbound reports whether any automatic outbound session is a
// DMB relay peer.
func (pm *PeerMgr) hasDMBRelayOutbound() bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	for _, l := range pm.sessions {
		if l.inbound || l.primary || l.peer == nil {
			continue
		}
		if chain.IsDMBRelayPeer(l.peer.Services) {
			return true
		}
	}
	return false
}

// preferDMBForLastSlot applies the DMB outbound preference: when only the
// last automatic outbound slot is free and no outbound peer relays DMB
// sweeps, sample up to 32 more addresses and dial one advertising DMB and
// witness support instead of the original candidate. It never disconnects
// a peer to make room.
func (pm *PeerMgr) preferDMBForLastSlot(addrs []string, want int) []string {
	if pm == nil || len(addrs) != 1 || !chain.DMBRelayEnabled(pm.params.Net) {
		return addrs
	}
	if want-pm.outboundCount() != 1 || pm.hasDMBRelayOutbound() {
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
	for len(sample) < dmbLastSlotSample {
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
	// gossiped NODE_DMB bits would let an addr flood win this slot.
	return []string{chooseDMBCandidate(addrs[0], sample, book.VerifiedServicesOf)}
}
