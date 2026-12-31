//go:build go1.25

// SPDX-License-Identifier: MIT
package rpc

import "testing/synctest"

func init() {
	// Freeze time.Now as well as the node clock: BuildCoinbaseTx uses
	// UnixNano for its extra nonce, which changes the Merkle root.
	miningClock = synctest.Test
}
