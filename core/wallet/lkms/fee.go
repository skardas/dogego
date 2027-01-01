// SPDX-License-Identifier: MIT

package lkms

import (
	"fmt"

	"dogego/consensus"
)

// UnexpectedFeeFactor: a sweep fee rate above this many times the relay
// floor is unexpected and needs an explicit confirmation.
const UnexpectedFeeFactor = 100

// FeeCheck is the fee safety result for one batch.
type FeeCheck struct {
	SweepFee      int64   `json:"sweep_fee"`
	VSize         int     `json:"vsize"`
	FeeRate       float64 `json:"fee_rate"` // koinu per 1000 vbytes
	RelayMinFee   int64   `json:"relay_min_fee"`
	NeedsCPFP     bool    `json:"needs_cpfp"`
	Refundable    int64   `json:"refundable"`
	WalletMaxFee  int64   `json:"wallet_max_fee"`
	UserMaxFee    int64   `json:"user_max_fee,omitempty"`
	Unexpected    bool    `json:"unexpected"`
	NeedsConfirm  bool    `json:"needs_confirm"`
	OK            bool    `json:"ok"`
	Reason        string  `json:"reason,omitempty"`
	FundingAmount int64   `json:"funding_amount"`
}

// FeeInput is one batch with the chosen funding.
type FeeInput struct {
	LegacyTotal  int64
	Funding      int64
	Output       int64
	VSize        int
	RelayPerKB   uint64
	WalletMaxFee int64 // the node's max fee (-maxtxfee equivalent)
	UserMaxFee   int64 // 0 = none
	Confirmed    bool  // the user confirmed an unexpected fee
}

// CheckFee applies sweep_fee = legacy_input_total + commitment_funding_value
// - migration_output_value, the wallet max fee and the user max fee. A
// fee that is unexpectedly high needs Confirmed. A fee below the relay
// floor is allowed but needs CPFP.
func CheckFee(in FeeInput) FeeCheck {
	fc := FeeCheck{VSize: in.VSize, WalletMaxFee: in.WalletMaxFee, UserMaxFee: in.UserMaxFee, Refundable: in.Funding, FundingAmount: in.Funding}
	fc.SweepFee = in.LegacyTotal + in.Funding - in.Output
	if in.VSize > 0 {
		fc.FeeRate = float64(fc.SweepFee) * 1000 / float64(in.VSize)
	}
	fc.RelayMinFee = consensus.FeeForSize(in.RelayPerKB, in.VSize)
	fc.NeedsCPFP = fc.SweepFee < fc.RelayMinFee
	fc.Unexpected = fc.RelayMinFee > 0 && fc.SweepFee > UnexpectedFeeFactor*fc.RelayMinFee
	fc.OK = true
	switch {
	case in.Funding <= 0:
		fc.OK, fc.Reason = false, "no positive commitment funding"
	case fc.SweepFee < 0:
		fc.OK, fc.Reason = false, "negative sweep fee"
	case in.WalletMaxFee > 0 && fc.SweepFee > in.WalletMaxFee:
		fc.OK, fc.Reason = false, fmt.Sprintf("fee %d is above the wallet max fee %d", fc.SweepFee, in.WalletMaxFee)
	case in.UserMaxFee > 0 && fc.SweepFee > in.UserMaxFee:
		fc.OK, fc.Reason = false, fmt.Sprintf("fee %d is above the user max fee %d", fc.SweepFee, in.UserMaxFee)
	case fc.Unexpected && !in.Confirmed:
		fc.NeedsConfirm = true
		fc.OK, fc.Reason = false, fmt.Sprintf("fee %d is more than %d times the relay floor %d: confirm it explicitly", fc.SweepFee, UnexpectedFeeFactor, fc.RelayMinFee)
	}
	return fc
}
