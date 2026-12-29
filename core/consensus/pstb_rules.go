// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pow"
	"dogego/wire"
)

// ScriptVerifyPSTB enables the DIP-PSTB rules: every P2PKH spend must be a
// verified sweep, mixed P2PKH and non-P2PKH inputs are rejected, sweeps are
// charged to the shared verification budget and new exact P2PKH outputs are
// forbidden. It is set together with ScriptVerifyP2MR from H_S.
const ScriptVerifyPSTB ScriptVerifyFlags = 1 << 21

// regtestPSTBHeight is H_S on regtest (-pstbheight). DIP-PSTB leaves mainnet
// and testnet heights unassigned.
var regtestPSTBHeight atomic.Int64

func init() {
	regtestPSTBHeight.Store(NoActivationHeight)
	chain.PSTBScheduled = func(n chain.Network) bool {
		return PSTBActivationHeight(n) != NoActivationHeight
	}
}

// SetRegtestPSTBHeight schedules PSTB on regtest at height h. It must be
// above the P2MR activation height (H_S > H_P).
func SetRegtestPSTBHeight(h int64) error {
	if h == NoActivationHeight {
		regtestPSTBHeight.Store(h)
		return nil
	}
	hp := regtestP2MRHeight.Load()
	if hp == NoActivationHeight {
		return fmt.Errorf("pstb activation requires a p2mr activation height")
	}
	if h <= hp {
		return fmt.Errorf("pstb activation height %d must be above the p2mr activation height %d", h, hp)
	}
	regtestPSTBHeight.Store(h)
	return nil
}

// PSTBActivationHeight returns H_S for net, or NoActivationHeight.
func PSTBActivationHeight(net chain.Network) int64 {
	if isRegtestNetwork(net) {
		return regtestPSTBHeight.Load()
	}
	return NoActivationHeight
}

// PSTBActive reports whether the block at height enforces DIP-PSTB. It needs
// an active P2MR prerequisite and H_S > H_P.
func PSTBActive(height int64, net chain.Network) bool {
	hd := PSTBActivationHeight(net)
	if hd == NoActivationHeight || hd <= P2MRActivationHeight(net) {
		return false
	}
	return height >= hd && P2MRActive(height, net)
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

func anySpentP2PKH(spent []PrevOut) bool {
	for _, p := range spent {
		if IsExactP2PKH(p.PkScript) {
			return true
		}
	}
	return false
}

// checkPSTBInputs applies the PSTB input-type rules: if any spent output is
// exact P2PKH, all must be, and the transaction must carry the sweep
// witness. It reports whether tx is a sweep.
func checkPSTBInputs(tx *wire.Tx, spent []PrevOut) (bool, error) {
	if !anySpentP2PKH(spent) {
		return false, nil
	}
	if !allSpentP2PKH(spent) {
		return false, ErrPSTBMixedInputs
	}
	if !tx.HasWitness() {
		return false, ErrPSTBMissingSweep
	}
	if !PMKBReservationFramingOK(tx) {
		return false, ErrBadPMKBReservation
	}
	return true, nil
}

// pstbSweepCost frame-checks the sweep witness and returns its cost: Q on
// input zero against the input limit, plus the legacy hashing
// cost at transaction level.
func pstbSweepCost(tx *wire.Tx) (int64, error) {
	if !PMKBReservationFramingOK(tx) {
		return 0, ErrBadPMKBReservation
	}
	w, err := pstb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return 0, err
	}
	q, rest, err := pstb.SweepCost(tx, w.PaymentSig)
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

// PSTBEnv is the chain context a sweep check needs: the height of the block
// being validated (or the next block, for the mempool) and the header chain
// of that block's branch, which supplies the anchor Merkle roots.
//
// For a block, use NewBlockPSTBEnv: anchor roots are then read on the connect
// thread (Resolve) and script workers see only those snapshots, and Confirm
// checks that the snapshots still belong to the block's own branch. A header reorg racing the connect cannot hand a worker
// a root from another branch.
type PSTBEnv struct {
	Height  int64
	Journal HeaderChain

	header []byte   // the block's 80-byte header (block mode only)
	roots  sync.Map // int64 -> [32]byte anchor roots resolved for the block
}

// NewBlockPSTBEnv returns the PSTB context for connecting the block whose
// header is header80 at height.
func NewBlockPSTBEnv(height int64, journal HeaderChain, header80 []byte) *PSTBEnv {
	return &PSTBEnv{Height: height, Journal: journal, header: append([]byte(nil), header80...)}
}

func (e *PSTBEnv) readRoot(h int64) ([32]byte, bool) {
	var r [32]byte
	if e == nil || e.Journal == nil || isNilIface(e.Journal) || h < 0 || h >= e.Height {
		return r, false
	}
	raw, err := e.Journal.ReadHeaderAt(h)
	if err != nil || len(raw) < 68 {
		return r, false
	}
	copy(r[:], raw[36:68])
	return r, true
}

// Resolve snapshots the anchor root a sweep's proof names. Call it on the
// connect thread before the transaction's script check is queued.
func (e *PSTBEnv) Resolve(tx *wire.Tx) {
	if e == nil || e.header == nil {
		return
	}
	h, ok := PSTBRecordHeight(tx)
	if !ok {
		return
	}
	if _, done := e.roots.Load(h); done {
		return
	}
	if r, ok := e.readRoot(h); ok {
		e.roots.Store(h, r)
	}
}

// Confirm checks that every resolved anchor root still belongs to the
// block's branch: the block's parent is on the header chain at Height-1
// both before and after the roots are re-read. Headers are hash-linked, so
// the parent fixes all of the block's ancestors. (No lock is taken: header
// truncation holds the header lock while waiting on chainstate, so waiting
// for it from a connect could deadlock.)
func (e *PSTBEnv) Confirm() error {
	if e == nil || e.header == nil {
		return nil
	}
	// Nothing was read from the header chain: no sweep, nothing to confirm.
	resolved := false
	e.roots.Range(func(any, any) bool { resolved = true; return false })
	if !resolved {
		return nil
	}
	if err := e.parentOnChain(); err != nil {
		return err
	}
	var bad error
	e.roots.Range(func(k, v any) bool {
		if r, ok := e.readRoot(k.(int64)); !ok || r != v.([32]byte) {
			bad = fmt.Errorf("%w: anchor at height %d changed during validation", ErrPSTBContext, k.(int64))
			return false
		}
		return true
	})
	if bad != nil {
		return bad
	}
	return e.parentOnChain()
}

// parentOnChain reports whether the header chain holds the block's parent
// at Height-1 (a proposal's block is not appended yet, so check the parent).
func (e *PSTBEnv) parentOnChain() error {
	if e.Journal == nil || isNilIface(e.Journal) {
		return ErrPSTBContext
	}
	parent, err := e.Journal.ReadHeaderAt(e.Height - 1)
	if err != nil || len(parent) != 80 {
		return fmt.Errorf("%w: header chain moved while the block was validated", ErrPSTBContext)
	}
	if ph := pow.BlockHashLE(parent); !bytes.Equal(ph[:], e.header[4:36]) {
		return fmt.Errorf("%w: header chain moved while the block was validated", ErrPSTBContext)
	}
	return nil
}

func (e *PSTBEnv) context(net chain.Network) (pstb.Context, error) {
	if e == nil || e.Journal == nil || isNilIface(e.Journal) {
		return pstb.Context{}, ErrPSTBContext
	}
	return pstb.Context{
		Genesis:          GenesisWire(net),
		Height:           e.Height,
		ActivationHeight: PSTBActivationHeight(net),
		Delay:            PSTBDelay(net),
		MerkleRootAt: func(h int64) ([32]byte, bool) {
			if e.header != nil {
				// Block mode: only roots resolved on the connect thread.
				v, ok := e.roots.Load(h)
				if !ok {
					return [32]byte{}, false
				}
				return v.([32]byte), true
			}
			return e.readRoot(h)
		},
	}, nil
}

// verifyPSTBSweep runs the full sweep check on input zero: proof, record,
// delay, birth height, signed transaction and SHRINCS payment
// signature. The ECDSA signatures are checked per input by the legacy path.
func verifyPSTBSweep(tx *wire.Tx, w *witnessTxContext) error {
	ctx, err := w.pstbEnv.context(w.net)
	if err != nil {
		return err
	}
	keys, err := pstb.LegacyKeys(tx)
	if err != nil {
		return err
	}
	spent := make([]pstb.SpentOutput, len(w.spent))
	for i, p := range w.spent {
		spent[i] = pstb.SpentOutput{Value: p.Value, PkScript: p.PkScript}
	}
	// Height 0 means the view did not know the coin's confirmation height
	// (a height-0 coin is unspendable). Without it the record cannot be
	// checked, so the sweep fails instead of being judged with birth 0.
	birth := w.spent[0].Height
	if birth <= 0 {
		return fmt.Errorf("%w: birth height of the first coin unknown", ErrPSTBContext)
	}
	_, err = pstb.VerifySweep(ctx, tx, spent, keys, birth)
	return err
}

// IsPSTBSweep reports whether tx carries a PSTB sweep witness on a P2PKH-only
// input set.
func IsPSTBSweep(tx *wire.Tx, view PrevOutView) bool {
	if tx == nil || !tx.HasWitness() || view == nil {
		return false
	}
	spent, err := resolveSpent(tx, view)
	if err != nil {
		return false
	}
	return HasPMKBReservation(tx, spent)
}

// PSTBRecordHeight returns the publication height a sweep's proof names.
func PSTBRecordHeight(tx *wire.Tx) (int64, bool) {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return 0, false
	}
	w, err := pstb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return 0, false
	}
	return int64(w.Proof.Height), true
}

// RecheckMempoolTxPSTB re-validates a pooled transaction against the PSTB
// rules for the next block on the selected branch: the P2PKH output ban,
// the input-type rule and, for P2PKH spends, the full sweep check (record,
// Merkle proof, first coin's birth height and delay). It is the
// removeForReorg / activation-edge check of DIP-PSTB "Automatic mempool
// checks".
func RecheckMempoolTxPSTB(tx *wire.Tx, adm MempoolAdmission) error {
	next := adm.nextBlockHeight()
	if !PSTBActive(next, adm.Net) {
		// PSTB turned off (reorg below H_S): the reserved witness is opaque
		// again and nonstandard, so a sweep cannot stay in the pool.
		if adm.View != nil && IsPSTBSweep(tx, adm.View) && !adm.AcceptNonStandard {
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
	if !anySpentP2PKH(spent) {
		return nil
	}
	return VerifyScriptFlagsEnv(tx, adm.View, flags, adm.Net, &PSTBEnv{Height: next, Journal: adm.Journal})
}

// ErrPSTBOlderRecord is the relay rejection of Optional relay policy "Older commitment
// preference": a mempool sweep spending the same coins under a different,
// earlier-published record is kept even against a higher fee.
var ErrPSTBOlderRecord = fmt.Errorf("%w: pstb-older-record-in-mempool", ErrNonStandardTx)

func sweepRecord(tx *wire.Tx) (c [32]byte, h int64, ok bool) {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return c, 0, false
	}
	w, err := pstb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return c, 0, false
	}
	c, ok = pstb.ParseRecordScript(w.CarrierTx.Vout[w.Proof.Vout].PkScript)
	return c, int64(w.Proof.Height), ok
}

// CheckOlderRecordPreference applies the optional relay rule after PSTB
// activation: if a sweep already in the mempool spends any of the same
// coins under a different record with a lower publication height, the new
// sweep is declined. Equal heights and fee changes under the same record
// fall through to the ordinary replacement rules. Miners may still include
// a different valid sweep.
func (a MempoolAdmission) CheckOlderRecordPreference(tx *wire.Tx) error {
	if a.RBFPool == nil || !PSTBActive(a.nextBlockHeight(), a.Net) {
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
			return fmt.Errorf("%w: %s uses a record from height %d (new record %d)", ErrPSTBOlderRecord, id, oldH, newH)
		}
	}
	return nil
}

// CheckPSTBInputs applies the PSTB input-type rules for the next block before
// relay policy, so a consensus failure (mixed inputs, a P2PKH spend without
// a sweep, bad framing) is reported as such rather than as nonstandard.
func (a MempoolAdmission) CheckPSTBInputs(tx *wire.Tx) error {
	if a.View == nil || !PSTBActive(a.nextBlockHeight(), a.Net) {
		return nil
	}
	spent, err := resolveSpent(tx, a.View)
	if err != nil {
		return nil // missing inputs are reported elsewhere
	}
	_, err = checkPSTBInputs(tx, spent)
	return err
}
