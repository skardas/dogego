// SPDX-License-Identifier: MIT

package consensus

import (
	"errors"
	"fmt"
	"sync/atomic"

	"dogego/chain"
	"dogego/consensus/dmb"
	"dogego/consensus/p2mr"
	"dogego/wire"
)

// ScriptVerifyDMB enables the DIP-DMB rules: every P2PKH spend must be a
// verified sweep, mixed P2PKH and non-P2PKH inputs are rejected, sweeps are
// charged to the shared verification budget and new exact P2PKH outputs are
// forbidden. It is set together with ScriptVerifyP2MR from H_D.
const ScriptVerifyDMB ScriptVerifyFlags = 1 << 21

// regtestDMBHeight is H_D on regtest (-dmbheight). DIP-DMB leaves mainnet
// and testnet heights unassigned.
var regtestDMBHeight atomic.Int64

func init() {
	regtestDMBHeight.Store(NoActivationHeight)
	chain.DMBScheduled = func(n chain.Network) bool {
		return DMBActivationHeight(n) != NoActivationHeight
	}
}

// SetRegtestDMBHeight schedules DMB on regtest at height h. It must be
// above the P2MR activation height (H_D > H_P).
func SetRegtestDMBHeight(h int64) error {
	if h == NoActivationHeight {
		regtestDMBHeight.Store(h)
		return nil
	}
	hp := regtestP2MRHeight.Load()
	if hp == NoActivationHeight {
		return fmt.Errorf("dmb activation requires a p2mr activation height")
	}
	if h <= hp {
		return fmt.Errorf("dmb activation height %d must be above the p2mr activation height %d", h, hp)
	}
	regtestDMBHeight.Store(h)
	return nil
}

// DMBActivationHeight returns H_D for net, or NoActivationHeight.
func DMBActivationHeight(net chain.Network) int64 {
	if isRegtestNetwork(net) {
		return regtestDMBHeight.Load()
	}
	return NoActivationHeight
}

// DMBActive reports whether the block at height enforces DIP-DMB. It needs
// an active P2MR prerequisite and H_D > H_P.
func DMBActive(height int64, net chain.Network) bool {
	hd := DMBActivationHeight(net)
	if hd == NoActivationHeight || hd <= P2MRActivationHeight(net) {
		return false
	}
	return height >= hd && P2MRActive(height, net)
}

// DMBDelay is the record maturity delay of net in blocks.
func DMBDelay(net chain.Network) int64 {
	switch net {
	case chain.Regtest:
		return dmb.DelayRegtest
	case chain.RebootTestnet:
		return dmb.DelayTestnet
	default:
		return dmb.DelayMainnet
	}
}

// DMB consensus errors.
var (
	ErrDMBP2PKHOutput  = dmb.ErrP2PKHOutput
	ErrDMBMixedInputs  = dmb.ErrMixedInputs
	ErrDMBMissingSweep = dmb.ErrMissingSweep
	ErrDMBContext      = errors.New("dmb-missing-chain-context")
)

// CheckDMBOutputs rejects every new exact P2PKH output once DMB is enforced,
// including zero-value outputs, change and Dogecoin coinbase rewards.
func CheckDMBOutputs(tx *wire.Tx, flags ScriptVerifyFlags) error {
	if flags&ScriptVerifyDMB == 0 {
		return nil
	}
	for i, o := range tx.Vout {
		if IsExactP2PKH(o.PkScript) {
			return fmt.Errorf("%w: output %d", ErrDMBP2PKHOutput, i)
		}
	}
	return nil
}

func anySpentP2PKH(spent []PrevOut) bool {
	for _, p := range spent {
		if IsExactP2PKH(p.PkScript) {
			return true
		}
	}
	return false
}

// checkDMBInputs applies the DMB input-type rules: if any spent output is
// exact P2PKH, all must be, and the transaction must carry the sweep
// witness. It reports whether tx is a sweep.
func checkDMBInputs(tx *wire.Tx, spent []PrevOut) (bool, error) {
	if !anySpentP2PKH(spent) {
		return false, nil
	}
	if !allSpentP2PKH(spent) {
		return false, ErrDMBMixedInputs
	}
	if !tx.HasWitness() {
		return false, ErrDMBMissingSweep
	}
	if !DMSReservationFramingOK(tx) {
		return false, ErrBadDMSReservation
	}
	return true, nil
}

// dmbSweepCost frame-checks the sweep witness and returns its cost: Q on
// input zero against the input limit, plus the joint and legacy hashing
// cost at transaction level.
func dmbSweepCost(tx *wire.Tx) (int64, error) {
	w, err := dmb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return 0, err
	}
	q, rest, err := dmb.SweepCost(tx, w.PaymentSig)
	if err != nil {
		return 0, err
	}
	if q > p2mr.MaxInputCost {
		return 0, fmt.Errorf("%w: input cost above %d", ErrVerificationBudget, p2mr.MaxInputCost)
	}
	total := q
	if !p2mr.AddCost(&total, rest, p2mr.MaxTxCost) {
		return 0, fmt.Errorf("%w: sweep cost above %d", ErrVerificationBudget, p2mr.MaxTxCost)
	}
	return total, nil
}

// DMBEnv is the chain context a sweep check needs: the height of the block
// being validated (or the next block, for the mempool) and the header chain
// of that block's branch, which supplies the anchor Merkle roots.
type DMBEnv struct {
	Height  int64
	Journal HeaderChain
}

func (e *DMBEnv) context(net chain.Network) (dmb.Context, error) {
	if e == nil || e.Journal == nil {
		return dmb.Context{}, ErrDMBContext
	}
	j := e.Journal
	return dmb.Context{
		Genesis:          GenesisWire(net),
		Height:           e.Height,
		ActivationHeight: DMBActivationHeight(net),
		Delay:            DMBDelay(net),
		MerkleRootAt: func(h int64) ([32]byte, bool) {
			var r [32]byte
			if h < 0 || h >= e.Height {
				return r, false
			}
			raw, err := j.ReadHeaderAt(h)
			if err != nil || len(raw) < 68 {
				return r, false
			}
			copy(r[:], raw[36:68])
			return r, true
		},
	}, nil
}

// scriptPushes returns the data pushes of a push-only script.
func scriptPushes(script []byte) ([][]byte, error) {
	var out [][]byte
	for off := 0; off < len(script); {
		data, n, err := ReadScriptPush(script, off)
		if err != nil {
			return nil, err
		}
		out = append(out, data)
		off = n
	}
	return out, nil
}

// verifyDMBSweep runs the full sweep check on input zero: proof, record,
// delay, birth height, joint MuSig2 signature and SHRINCS payment
// signature. The ECDSA signatures are checked per input by the legacy path.
func verifyDMBSweep(tx *wire.Tx, w *witnessTxContext) error {
	ctx, err := w.dmbEnv.context(w.net)
	if err != nil {
		return err
	}
	keys, err := dmb.LegacyKeys(tx, scriptPushes)
	if err != nil {
		return err
	}
	spent := make([]dmb.SpentOutput, len(w.spent))
	for i, p := range w.spent {
		spent[i] = dmb.SpentOutput{Value: p.Value, PkScript: p.PkScript}
	}
	_, err = dmb.VerifySweep(ctx, tx, spent, keys, w.spent[0].Height)
	return err
}

// IsDMBSweep reports whether tx carries a DMS2 sweep witness on a P2PKH-only
// input set.
func IsDMBSweep(tx *wire.Tx, view PrevOutView) bool {
	if tx == nil || !tx.HasWitness() || view == nil {
		return false
	}
	spent, err := resolveSpent(tx, view)
	if err != nil {
		return false
	}
	return HasDMSReservation(tx, spent)
}

// DMBRecordHeight returns the publication height a sweep's proof names.
func DMBRecordHeight(tx *wire.Tx) (int64, bool) {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return 0, false
	}
	w, err := dmb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return 0, false
	}
	return int64(w.Proof.Height), true
}

// RecheckMempoolTxDMB re-validates a pooled transaction against the DMB
// rules for the next block on the selected branch: the P2PKH output ban,
// the input-type rule and, for P2PKH spends, the full sweep check (record,
// Merkle proof, first coin's birth height and delay). It is the
// removeForReorg / activation-edge check of DIP-DMB "Automatic mempool
// checks".
func RecheckMempoolTxDMB(tx *wire.Tx, adm MempoolAdmission) error {
	next := adm.nextBlockHeight()
	if !DMBActive(next, adm.Net) {
		// DMB turned off (reorg below H_D): the reserved witness is opaque
		// again and nonstandard, so a sweep cannot stay in the pool.
		if adm.View != nil && IsDMBSweep(tx, adm.View) && !adm.AcceptNonStandard {
			return fmt.Errorf("%w: dmb inactive for the next block", ErrNonStandardWitness)
		}
		return nil
	}
	flags := ScriptFlagsForMempool(next, adm.Net, adm.Journal)
	if err := CheckTransactionFlags(tx, true, flags); err != nil {
		return err
	}
	if adm.View == nil {
		return nil
	}
	spent, err := resolveSpent(tx, adm.View)
	if err != nil {
		return err
	}
	if !anySpentP2PKH(spent) {
		return nil
	}
	return VerifyScriptFlagsEnv(tx, adm.View, flags, adm.Net, &DMBEnv{Height: next, Journal: adm.Journal})
}

// ErrDMBOlderRecord is the relay rejection of DIP-DMB "Older commitment
// preference": a mempool sweep spending the same coins under a different,
// earlier-published record is kept even against a higher fee.
var ErrDMBOlderRecord = fmt.Errorf("%w: dmb-older-record-in-mempool", ErrNonStandardTx)

func sweepRecord(tx *wire.Tx) (c [32]byte, h int64, ok bool) {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return c, 0, false
	}
	w, err := dmb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return c, 0, false
	}
	c, ok = dmb.ParseRecordScript(w.CarrierTx.Vout[w.Proof.Vout].PkScript)
	return c, int64(w.Proof.Height), ok
}

// CheckOlderRecordPreference applies the optional relay rule after DMB
// activation: if a sweep already in the mempool spends any of the same
// coins under a different record with a lower publication height, the new
// sweep is declined. Equal heights and fee changes under the same record
// fall through to the ordinary replacement rules. Miners may still include
// a different valid sweep.
func (a MempoolAdmission) CheckOlderRecordPreference(tx *wire.Tx) error {
	if a.RBFPool == nil || !DMBActive(a.nextBlockHeight(), a.Net) {
		return nil
	}
	newC, newH, ok := sweepRecord(tx)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for _, in := range tx.Vin {
		id := a.RBFPool.SpenderOfOutpoint(txidDisplayFromLE(in.PrevHash), in.PrevIdx)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		raw, err := a.RBFPool.GetRawByTxID(id)
		if err != nil {
			continue
		}
		old, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		oldC, oldH, ok := sweepRecord(old)
		if ok && oldC != newC && oldH < newH {
			return fmt.Errorf("%w: %s uses a record from height %d (new record %d)", ErrDMBOlderRecord, id, oldH, newH)
		}
	}
	return nil
}

// CheckDMBInputs applies the DMB input-type rules for the next block before
// relay policy, so a consensus failure (mixed inputs, a P2PKH spend without
// a sweep, bad framing) is reported as such rather than as nonstandard.
func (a MempoolAdmission) CheckDMBInputs(tx *wire.Tx) error {
	if a.View == nil || !DMBActive(a.nextBlockHeight(), a.Net) {
		return nil
	}
	spent, err := resolveSpent(tx, a.View)
	if err != nil {
		return nil // missing inputs are reported elsewhere
	}
	_, err = checkDMBInputs(tx, spent)
	return err
}
