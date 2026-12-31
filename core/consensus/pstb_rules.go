// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"errors"
	"fmt"
	"sync/atomic"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/wire"
)

// ScriptVerifyPSTB enables the DIP-PSTB rules: every P2PKH spend must be a
// verified sweep, only the final d6 companion is allowed, sweeps are
// charged to the shared verification budget and new exact P2PKH outputs are
// forbidden. It is set together with ScriptVerifyP2MR from H_S.
const ScriptVerifyPSTB ScriptVerifyFlags = 1 << 21

// During preparation enforce d6 spending rules without retiring P2PKH.
const ScriptVerifyPSTBPrepare ScriptVerifyFlags = 1 << 22
const pstbFlags = ScriptVerifyPSTBPrepare | ScriptVerifyPSTB

type pstbDeployment struct{ commit, sweep int64 }

var regtestPSTB atomic.Pointer[pstbDeployment]

func init() {
	chain.PSTBScheduled = func(n chain.Network) bool {
		return PSTBActivationHeight(n) != NoActivationHeight
	}
}

// SetRegtestPSTBHeights publishes both heights together at startup. The
// second height must be fixed before anyone signs a preparation template.
func SetRegtestPSTBHeights(hc, hs int64) error {
	if hc == NoActivationHeight && hs == NoActivationHeight {
		regtestPSTB.Store(nil)
		return nil
	}
	hp := regtestP2MRHeight.Load()
	if hp == NoActivationHeight || hc <= hp || hs <= hc || hs-hc < pstb.DelayRegtest || hs > wire.LocktimeThreshold {
		return fmt.Errorf("require -p2mrheight < -pstbcommitheight < -pstbheight, at least %d preparation blocks and a height-based locktime", pstb.DelayRegtest)
	}
	regtestPSTB.Store(&pstbDeployment{commit: hc, sweep: hs})
	return nil
}

func pstbHeights(net chain.Network) (int64, int64) {
	if d := regtestPSTB.Load(); isRegtestNetwork(net) && d != nil {
		return d.commit, d.sweep
	}
	return NoActivationHeight, NoActivationHeight
}

func PSTBCommitHeight(net chain.Network) int64 {
	h, _ := pstbHeights(net)
	return h
}

// PSTBActivationHeight is the mandatory migration height H_S.
func PSTBActivationHeight(net chain.Network) int64 {
	_, h := pstbHeights(net)
	return h
}

func pstbFlagsAt(height int64, net chain.Network) ScriptVerifyFlags {
	hc, hs := pstbHeights(net)
	if hc == NoActivationHeight || hc <= P2MRActivationHeight(net) || height < hc || !P2MRActive(height, net) || !BIP68ActiveAt(height, net) {
		return 0
	}
	if height < hs {
		return ScriptVerifyPSTBPrepare
	}
	return ScriptVerifyPSTB
}

func PSTBCommitActive(height int64, net chain.Network) bool {
	return pstbFlagsAt(height, net) != 0
}

func PSTBActive(height int64, net chain.Network) bool {
	return pstbFlagsAt(height, net) == ScriptVerifyPSTB
}

// PSTBDelay is the record maturity delay of net in blocks.
func PSTBDelay(net chain.Network) int64 {
	switch net {
	case chain.Regtest:
		return pstb.DelayRegtest
	case chain.RebootTestnet:
		return pstb.DelayTestnet
	default:
		return pstb.DelayMainnet
	}
}

// PSTB consensus errors.
var (
	ErrPSTBP2PKHOutput  = pstb.ErrP2PKHOutput
	ErrPSTBMixedInputs  = pstb.ErrMixedInputs
	ErrPSTBMissingSweep = pstb.ErrMissingSweep
	ErrPSTBContext      = errors.New("pstb-missing-chain-context")
)

// CheckPSTBOutputs rejects every new exact P2PKH output once PSTB is enforced,
// including zero-value outputs, change and Dogecoin coinbase rewards.
func CheckPSTBOutputs(tx *wire.Tx, flags ScriptVerifyFlags) error {
	if flags&ScriptVerifyPSTB == 0 {
		return nil
	}
	for i, o := range tx.Vout {
		if IsExactP2PKH(o.PkScript) {
			return fmt.Errorf("%w: output %d", ErrPSTBP2PKHOutput, i)
		}
	}
	return nil
}

// Detect either side of the pair. A reserved leaf with an annex must
// also trigger this rule, even when no legacy coin is present.
func checkPSTBInputs(tx *wire.Tx, spent []PrevOut, flags ScriptVerifyFlags) (bool, error) {
	if len(spent) != len(tx.Vin) {
		return false, ErrPSTBContext
	}
	mandatory := flags&ScriptVerifyPSTB != 0
	// Classify the legacy prefix and detect a reserved leaf in one pass.
	legacy := 0
	required := false
	for i, p := range spent {
		if IsExactP2PKH(p.PkScript) {
			legacy++
			if mandatory {
				required = true
			}
		} else if !required && pstb.IsLeaf(tx.Vin[i].Witness) {
			_, required = p2mr.ParseScriptPubKey(p.PkScript)
		}
	}
	if !required {
		return false, nil
	}
	if len(tx.Vin) == 1 && legacy == 0 {
		if err := pstb.CheckRefundFrame(tx); err != nil {
			return false, err
		}
		root := p2mr.LeafHash(pstb.LeafVersion, tx.Vin[0].Witness[1])
		if !bytes.Equal(spent[0].PkScript, p2mr.ScriptPubKey(root)) {
			return false, pstb.ErrAnchor
		}
		return true, nil
	}
	if !mandatory {
		return false, pstb.ErrImmature
	}
	if len(tx.Vin) < 2 || !tx.HasWitness() {
		return false, ErrPSTBMissingSweep
	}
	n := len(tx.Vin) - 1
	if legacy != n {
		return false, ErrPSTBMixedInputs
	}
	root, ok := p2mr.ParseScriptPubKey(spent[n].PkScript)
	if !ok {
		return false, ErrPSTBMixedInputs
	}
	if err := pstb.CheckFrame(tx); err != nil {
		return false, err
	}
	if p2mr.LeafHash(pstb.LeafVersion, tx.Vin[n].Witness[1]) != root {
		return false, pstb.ErrAnchor
	}
	return true, nil
}

// The standalone cost entry point also accepts untrusted transactions.
func pstbSpendCost(tx *wire.Tx) (int64, error) {
	if len(tx.Vin) == 1 {
		if err := pstb.CheckRefundFrame(tx); err != nil {
			return 0, err
		}
	} else if err := pstb.CheckFrame(tx); err != nil {
		return 0, err
	}
	return checkedPSTBCost(tx)
}

// Called only after the sweep or refund frame passed for this transaction.
func checkedPSTBCost(tx *wire.Tx) (int64, error) {
	if len(tx.Vin) == 1 {
		q := pstb.PaymentQ(tx.Vin[0].Witness[0])
		if q > p2mr.MaxInputCost || q > p2mr.MaxTxCost {
			return 0, ErrVerificationBudget
		}
		return q, nil
	}
	q, rest, err := pstb.SweepCost(tx, tx.Vin[len(tx.Vin)-1].Witness[0])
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

// PSTBEnv carries only the candidate height. The worker already has
// the branch-specific heights and scripts in its prevout snapshot.
type PSTBEnv struct{ Height int64 }

func verifyPSTBSpend(tx *wire.Tx, w *witnessTxContext) error {
	if w.pstbEnv == nil {
		return ErrPSTBContext
	}
	ctx := pstb.Context{Genesis: w.genesis, Height: w.pstbEnv.Height, CommitHeight: PSTBCommitHeight(w.net), ActivationHeight: PSTBActivationHeight(w.net), Delay: PSTBDelay(w.net)}
	spent := make([]pstb.SpentOutput, len(w.spent))
	for i, p := range w.spent {
		spent[i] = pstb.SpentOutput{Height: p.Height, Value: p.Value, PkScript: p.PkScript}
	}
	if len(tx.Vin) == 1 && len(spent) == 1 {
		return pstb.VerifyRefund(ctx, tx, spent[0])
	}
	return pstb.VerifySweep(ctx, tx, spent)
}

func IsPSTBSweep(tx *wire.Tx, view PrevOutView) bool {
	if view == nil || pstb.CheckFrame(tx) != nil {
		return false
	}
	spent, err := resolveSpent(tx, view)
	if err != nil {
		return false
	}
	ok, err := checkPSTBInputs(tx, spent, ScriptVerifyPSTB)
	return ok && err == nil
}

// PSTBFundingMaturity is the first sweep height, including H_S and coinbase maturity.
func PSTBFundingMaturity(net chain.Network, height int64, coinbase bool) int64 {
	return max(PSTBActivationHeight(net), PSTBCoinMaturity(net, height, coinbase))
}

// PSTBCoinMaturity applies N and any later coinbase maturity.
func PSTBCoinMaturity(net chain.Network, height int64, coinbase bool) int64 {
	delay := PSTBDelay(net)
	if coinbase {
		delay = max(delay, coinbaseMaturityForCoin(net, height))
	}
	return height + delay
}

// RecheckMempoolTxPSTB re-validates a pooled transaction against the PSTB
// rules for the next block on the selected branch: the P2PKH output ban,
// the input-type rule and, for P2PKH spends, the full sweep check (record,
// funding outpoint, coin heights and delay). It is the
// removeForReorg / activation-edge check of DIP-PSTB "Automatic mempool
// checks".
func RecheckMempoolTxPSTB(tx *wire.Tx, adm MempoolAdmission) error {
	next := adm.nextBlockHeight()
	if !PSTBCommitActive(next, adm.Net) {
		// PSTB turned off (reorg below H_C): the reserved witness is opaque
		// again and nonstandard, so a sweep cannot stay in the pool.
		if pstb.CheckFrame(tx) == nil || pstb.CheckRefundFrame(tx) == nil {
			return fmt.Errorf("%w: pstb inactive for the next block", ErrNonStandardWitness)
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
	if ok, e := checkPSTBInputs(tx, spent, flags); e != nil {
		return e
	} else if !ok {
		return nil
	}
	return VerifyScriptFlagsEnv(tx, adm.View, flags, adm.Net, &PSTBEnv{Height: next})
}

// ErrPSTBOlderRecord is the relay rejection of Optional relay policy "Older commitment
// preference": a mempool sweep spending the same coins under a different,
// earlier-published record is kept even against a higher fee.
var ErrPSTBOlderRecord = fmt.Errorf("%w: pstb-older-record-in-mempool", ErrNonStandardTx)

func sweepRecord(tx *wire.Tx, view PrevOutView) (c [32]byte, h int64, ok bool) {
	if view == nil || pstb.CheckFrame(tx) != nil {
		return
	}
	in := tx.Vin[len(tx.Vin)-1]
	coin, found := view.Lookup(in.PrevHash, in.PrevIdx)
	if !found || coin.Height <= 0 {
		return
	}
	c = pstb.BodyRecord(in.Witness[1])
	return c, coin.Height, true
}

// CheckOlderRecordPreference applies the optional relay rule after PSTB
// activation: if a sweep already in the mempool spends any of the same
// coins under a different record with a lower publication height, the new
// sweep is declined. Equal heights and duplicate publications of the same record
// fall through to the ordinary replacement rules. Miners may still include
// a different valid sweep.
func (a MempoolAdmission) CheckOlderRecordPreference(tx *wire.Tx) error {
	if a.RBFPool == nil || !PSTBActive(a.nextBlockHeight(), a.Net) {
		return nil
	}
	newC, newH, ok := sweepRecord(tx, a.View)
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
		oldC, oldH, ok := sweepRecord(old, a.View)
		if ok && oldC != newC && oldH < newH {
			return fmt.Errorf("%w: %s uses a record from height %d (new record %d)", ErrPSTBOlderRecord, id, oldH, newH)
		}
	}
	return nil
}

// CheckPSTBInputs applies the PSTB input-type rules for the next block before
// relay policy, so a consensus failure (mixed inputs, a P2PKH spend without
// a sweep, bad framing) is reported as such rather than as nonstandard.
func (a MempoolAdmission) CheckPSTBInputs(tx *wire.Tx) error {
	if a.View == nil || !PSTBCommitActive(a.nextBlockHeight(), a.Net) {
		return nil
	}
	spent, err := resolveSpent(tx, a.View)
	if err != nil {
		return nil // missing inputs are reported elsewhere
	}
	_, err = checkPSTBInputs(tx, spent, pstbFlagsAt(a.nextBlockHeight(), a.Net))
	return err
}
