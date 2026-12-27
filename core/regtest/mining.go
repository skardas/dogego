// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package regtest

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"

	"dogego/pow"
	"dogego/wire"
)

// SolveAuxBlock builds a merge-mining proof for the block whose display hash
// is blockHash (as returned by createauxblock) with Core's minimal layout
// (CAuxPow::initAuxPow: parent coinbase scriptSig push(hash || 01 00..00),
// no merkle branches) and grinds the parent nonce against bitsHex on the
// regtest pow limit. It returns the serialized CAuxPow hex for submitauxblock.
func SolveAuxBlock(blockHash, bitsHex string) (string, error) {
	hb, err := hex.DecodeString(blockHash)
	if err != nil || len(hb) != 32 {
		return "", fmt.Errorf("bad block hash %q", blockHash)
	}
	bits64, err := strconv.ParseUint(bitsHex, 16, 32)
	if err != nil {
		return "", fmt.Errorf("bad bits %q", bitsHex)
	}
	input := append(append([]byte{}, hb...), 1, 0, 0, 0, 0, 0, 0, 0) // display order == reversed LE
	cb := &wire.Tx{
		Version: 1,
		Vin: []wire.TxIn{{
			PrevIdx:  0xffffffff,
			Script:   append([]byte{byte(len(input))}, input...),
			Sequence: 0xffffffff,
		}},
	}
	merkle := cb.TxHash()
	ap := &wire.AuxPow{Coinbase: cb}
	binary.LittleEndian.PutUint32(ap.ParentHeader80[0:4], 1)
	copy(ap.ParentHeader80[36:68], merkle[:])
	limit := pow.RegtestPowLimitHex
	for nonce := uint32(0); nonce < 1_000_000; nonce++ {
		binary.LittleEndian.PutUint32(ap.ParentHeader80[76:80], nonce)
		if pow.CheckProofOfWorkLE(pow.ScryptHashLE(ap.ParentHeader80[:]), uint32(bits64), limit) == nil {
			raw, err := wire.SerializeAuxPow(ap)
			if err != nil {
				return "", err
			}
			return hex.EncodeToString(raw), nil
		}
	}
	return "", fmt.Errorf("no auxpow solution found")
}
