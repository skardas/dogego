// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"fmt"

	"dogego/wire"
)

// MaxMoney is Dogecoin Core MAX_MONEY (amount.h).
const MaxMoney = 10_000_000_000 * KoinuPerCoin

// MaxBlockBaseSize is consensus.h MAX_BLOCK_BASE_SIZE.
const MaxBlockBaseSize = 1_000_000

// CheckTransaction applies context-free checks from Core CheckTransaction.
// Witness data is rejected; use CheckTransactionFlags with ScriptVerifyP2MR
// from the first block enforcing DIP-P2MR.
func CheckTransaction(tx *wire.Tx, checkDuplicateInputs bool) error {
	return CheckTransactionFlags(tx, checkDuplicateInputs, 0)
}

// CheckTransactionFlags is CheckTransaction with witness data allowed when
// flags contains ScriptVerifyP2MR.
func CheckTransactionFlags(tx *wire.Tx, checkDuplicateInputs bool, flags ScriptVerifyFlags) error {
	if tx == nil {
		return fmt.Errorf("bad-txns: nil transaction")
	}
	if len(tx.Vin) == 0 {
		return fmt.Errorf("bad-txns-vin-empty")
	}
	if len(tx.Vout) == 0 {
		return fmt.Errorf("bad-txns-vout-empty")
	}
	if len(tx.SerializeForHash()) > MaxBlockBaseSize {
		return fmt.Errorf("bad-txns-oversize")
	}
	if tx.HasWitness() && flags&ScriptVerifyP2MR == 0 {
		return fmt.Errorf("bad-txns-witness-not-supported")
	}
	if err := CheckPMKBOutputs(tx, flags); err != nil {
		return err
	}
	var totalOut int64
	for i, o := range tx.Vout {
		if len(o.PkScript) == 0 {
			return fmt.Errorf("bad-txns-vout-empty-scriptpubkey")
		}
		// Core CheckTransaction does not reject OP_RETURN / unspendable outputs with
		// non-zero value (coins may be burned on-chain). Non-zero OP_RETURN is mempool
		// policy only (IsStandardTx → non-zero-op-return).
		if o.Value < 0 {
			return fmt.Errorf("bad-txns-vout-negative")
		}
		if o.Value > MaxMoney {
			return fmt.Errorf("bad-txns-vout-toolarge")
		}
		totalOut += o.Value
		if totalOut < 0 || totalOut > MaxMoney {
			return fmt.Errorf("bad-txns-txouttotal-toolarge")
		}
		if len(o.PkScript) > MaxBlockBaseSize {
			return fmt.Errorf("bad-txns-vout-script-toolarge at %d", i)
		}
	}
	if checkDuplicateInputs {
		seen := make(map[[36]byte]struct{}, len(tx.Vin))
		for _, in := range tx.Vin {
			var k [36]byte
			copy(k[:32], in.PrevHash[:])
			copy(k[32:], []byte{byte(in.PrevIdx), byte(in.PrevIdx >> 8), byte(in.PrevIdx >> 16), byte(in.PrevIdx >> 24)})
			if _, ok := seen[k]; ok {
				return fmt.Errorf("bad-txns-inputs-duplicate")
			}
			seen[k] = struct{}{}
		}
	}
	if IsCoinbaseTx(tx) {
		if len(tx.Vin[0].Script) < 2 || len(tx.Vin[0].Script) > 100 {
			return fmt.Errorf("bad-cb-length")
		}
	} else {
		for i := range tx.Vin {
			if IsNullOutpoint(&tx.Vin[i]) {
				return fmt.Errorf("bad-txns-prevout-null")
			}
		}
	}
	return nil
}

// IsCoinbaseTx reports whether tx is a coinbase (single null prevout).
func IsCoinbaseTx(tx *wire.Tx) bool {
	return len(tx.Vin) == 1 && IsNullOutpoint(&tx.Vin[0])
}

// IsNullOutpoint reports the coinbase null prevout (Core COutPoint::IsNull).
func IsNullOutpoint(in *wire.TxIn) bool {
	if in == nil {
		return false
	}
	var z [32]byte
	return in.PrevHash == z && in.PrevIdx == 0xffffffff
}
