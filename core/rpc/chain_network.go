// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package rpc

import "dogego/chain"

// networkFromChainName maps an RPC chain name ("main", "test", "regtest" or
// a CLI slug) to its network. Unknown names keep the historical testnet
// fallback; regtest is always recognised explicitly.
func networkFromChainName(chainName string) chain.Network {
	if n, err := networkFromRPCChainName(chainName); err == nil {
		return n
	}
	if n, err := chain.ParseNetwork(chainName); err == nil {
		return n
	}
	return chain.RebootTestnet
}
