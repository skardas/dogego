// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package chain

import "sync/atomic"

// P2P NODE_* service bits (Bitcoin Core protocol.h / BIP157).
const (
	ServiceNetwork        uint64 = 1 << 0 // NODE_NETWORK
	ServiceGetUTXO        uint64 = 1 << 1 // NODE_GETUTXO
	ServiceBloom          uint64 = 1 << 2 // NODE_BLOOM
	ServiceWitness        uint64 = 1 << 3 // NODE_WITNESS (advertised once DIP-P2MR is scheduled)
	ServiceCompactFilters uint64 = 1 << 6 // NODE_COMPACT_FILTERS (BIP157)
	ServiceNetworkLimited uint64 = 1 << 10
	// ServicePMKB is the optional DIP-PMKB relay hint (experimental bit 24; no
	// permanent bit is assigned). It changes no consensus rule.
	ServicePMKB uint64 = 1 << 24 // NODE_PMKB
	// ServiceDogeGoRelayCGNAT marks a public DogeGo QUIC reachability relay (rdogego).
	ServiceDogeGoRelayCGNAT uint64 = 1 << 29 // NODE_DOGEGO_RELAY_CGNAT
)

// WitnessScheduled reports whether SegWit/P2MR is scheduled on a network. The
// consensus package installs it; nil means never.
var WitnessScheduled func(Network) bool

// IsWitnessScheduled reports whether this node enforces witness rules on n at
// some height, and therefore serves and requests witness data.
func IsWitnessScheduled(n Network) bool {
	return WitnessScheduled != nil && WitnessScheduled(n)
}

// PMKBScheduled reports whether DIP-PMKB is scheduled on a network. The
// consensus package installs it; nil means never.
var PMKBScheduled func(Network) bool

var pmkbRelay atomic.Bool

func init() { pmkbRelay.Store(true) }

// SetPMKBRelay sets -pmkbrelay: false disables the NODE_PMKB hint, the PMKB
// outbound peer preference and the wallet rebroadcast trigger.
func SetPMKBRelay(on bool) { pmkbRelay.Store(on) }

// PMKBRelayEnabled reports whether this node acts as a PMKB relay peer on n:
// PMKB and witness rules are scheduled and -pmkbrelay is on.
func PMKBRelayEnabled(n Network) bool {
	return pmkbRelay.Load() && IsWitnessScheduled(n) && PMKBScheduled != nil && PMKBScheduled(n)
}

// HasPMKB reports NODE_PMKB on a peer version/addr.
func HasPMKB(services uint64) bool {
	return services&ServicePMKB != 0
}

// IsPMKBRelayPeer reports a peer advertising both NODE_PMKB and NODE_WITNESS.
func IsPMKBRelayPeer(services uint64) bool {
	return HasPMKB(services) && HasWitness(services)
}

// HasWitness reports NODE_WITNESS on a peer version/addr.
func HasWitness(services uint64) bool {
	return services&ServiceWitness != 0
}

// EffectiveP2PServices returns service bits advertised on version/addr for this run.
func EffectiveP2PServices(p Params, advertiseCompactFilters, advertiseRelayCGNAT, advertiseBloom bool) uint64 {
	s := p.NodeNetwork
	if IsWitnessScheduled(p.Net) {
		s |= ServiceWitness
	}
	if PMKBRelayEnabled(p.Net) {
		s |= ServicePMKB
	}
	if advertiseCompactFilters {
		s |= ServiceCompactFilters
	}
	if advertiseRelayCGNAT {
		s |= ServiceDogeGoRelayCGNAT
	}
	if advertiseBloom {
		s |= ServiceBloom
	}
	return s
}

// HasDogeGoRelayCGNAT reports NODE_DOGEGO_RELAY_CGNAT on a peer version/addr.
func HasDogeGoRelayCGNAT(services uint64) bool {
	return services&ServiceDogeGoRelayCGNAT != 0
}

// HasFullBlockRelay reports NODE_NETWORK (historical blocks), not limited-relay only.
func HasFullBlockRelay(services uint64) bool {
	return services&ServiceNetwork != 0
}

// limitedPeerPruneBase is how far below a peer's start height BIP159 limited relay reaches
// (288 block buffer + Core BLOCK_DOWNLOAD_WINDOW).
func limitedPeerPruneBase(peerStartHeight int32) int64 {
	if peerStartHeight <= 0 {
		return 0
	}
	const limitedKeep = 288 + 1024
	base := int64(peerStartHeight) - limitedKeep
	if base < 0 {
		return 0
	}
	return base
}

// PeerLikelyHasBlock estimates whether a peer can serve wantHeight (Core pruned / BIP159 limited peers).
// NODE_NETWORK_LIMITED is checked before NODE_NETWORK: many pruned peers set both bits but cannot serve ancient blocks.
func PeerLikelyHasBlock(services uint64, peerStartHeight int32, wantHeight int64) bool {
	if wantHeight < 0 {
		return true
	}
	if services&ServiceNetworkLimited != 0 {
		if peerStartHeight <= 0 {
			return false
		}
		return wantHeight >= limitedPeerPruneBase(peerStartHeight)
	}
	if HasFullBlockRelay(services) {
		if wantHeight >= 0 && peerStartHeight > 0 && int64(peerStartHeight) < wantHeight {
			return false
		}
		return true
	}
	return true // unknown service bits - do not exclude
}
