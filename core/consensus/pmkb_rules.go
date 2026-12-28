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
	"dogego/consensus/pmkb"
	"dogego/pow"
	"dogego/wire"
)

// ScriptVerifyPMKB enables the DIP-PMKB rules: every P2PKH spend must be a
// verified sweep, mixed P2PKH and non-P2PKH inputs are rejected, sweeps are
// charged to the shared verification budget and new exact P2PKH outputs are
// forbidden. It is set together with ScriptVerifyP2MR from H_D.
const ScriptVerifyPMKB ScriptVerifyFlags = 1 << 21

// regtestPMKBHeight is H_D on regtest (-pmkbheight). DIP-PMKB leaves mainnet
// and testnet heights unassigned.
var regtestPMKBHeight atomic.Int64

func init() {
	regtestPMKBHeight.Store(NoActivationHeight)
	chain.PMKBScheduled = func(n chain.Network) bool {
		return PMKBActivationHeight(n) != NoActivationHeight
	}
}

// SetRegtestPMKBHeight schedules PMKB on regtest at height h. It must be
// above the P2MR activation height (H_D > H_P).
func SetRegtestPMKBHeight(h int64) error {
	if h == NoActivationHeight {
		regtestPMKBHeight.Store(h)
		return nil
	}
	hp := regtestP2MRHeight.Load()
	if hp == NoActivationHeight {
		return fmt.Errorf("pmkb activation requires a p2mr activation height")
	}
	if h <= hp {
		return fmt.Errorf("pmkb activation height %d must be above the p2mr activation height %d", h, hp)
	}
	regtestPMKBHeight.Store(h)
	return nil
}

// PMKBActivationHeight returns H_D for net, or NoActivationHeight.
func PMKBActivationHeight(net chain.Network) int64 {
	if isRegtestNetwork(net) {
		return regtestPMKBHeight.Load()
	}
	return NoActivationHeight
}

// PMKBActive reports whether the block at height enforces DIP-PMKB. It needs
// an active P2MR prerequisite and H_D > H_P.
func PMKBActive(height int64, net chain.Network) bool {
	hd := PMKBActivationHeight(net)
	if hd == NoActivationHeight || hd <= P2MRActivationHeight(net) {
		return false
	}
	return height >= hd && P2MRActive(height, net)
}

// PMKBDelay is the record maturity delay of net in blocks.
func PMKBDelay(net chain.Network) int64 {
	switch net {
	case chain.Regtest:
		return pmkb.DelayRegtest
	case chain.RebootTestnet:
		return pmkb.DelayTestnet
	default:
		return pmkb.DelayMainnet
	}
}

// PMKB consensus errors.
var (
	ErrPMKBP2PKHOutput  = pmkb.ErrP2PKHOutput
	ErrPMKBMixedInputs  = pmkb.ErrMixedInputs
	ErrPMKBMissingSweep = pmkb.ErrMissingSweep
	ErrPMKBContext      = errors.New("pmkb-missing-chain-context")
)

// CheckPMKBOutputs rejects every new exact P2PKH output once PMKB is enforced,
// including zero-value outputs, change and Dogecoin coinbase rewards.
func CheckPMKBOutputs(tx *wire.Tx, flags ScriptVerifyFlags) error {
	if flags&ScriptVerifyPMKB == 0 {
		return nil
	}
	for i, o := range tx.Vout {
		if IsExactP2PKH(o.PkScript) {
			return fmt.Errorf("%w: output %d", ErrPMKBP2PKHOutput, i)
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

// checkPMKBInputs applies the PMKB input-type rules: if any spent output is
// exact P2PKH, all must be, and the transaction must carry the sweep
// witness. It reports whether tx is a sweep.
func checkPMKBInputs(tx *wire.Tx, spent []PrevOut) (bool, error) {
	if !anySpentP2PKH(spent) {
		return false, nil
	}
	if !allSpentP2PKH(spent) {
		return false, ErrPMKBMixedInputs
	}
	if !tx.HasWitness() {
		return false, ErrPMKBMissingSweep
	}
	if !PMKBReservationFramingOK(tx) {
		return false, ErrBadPMKBReservation
	}
	return true, nil
}

// pmkbSweepCost frame-checks the sweep witness and returns its cost: Q on
// input zero against the input limit, plus the joint and legacy hashing
// cost at transaction level.
func pmkbSweepCost(tx *wire.Tx) (int64, error) {
	if !PMKBReservationFramingOK(tx) {
		return 0, ErrBadPMKBReservation
	}
	w, err := pmkb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return 0, err
	}
	q, rest, err := pmkb.SweepCost(tx, w.PaymentSig)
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

// PMKBEnv is the chain context a sweep check needs: the height of the block
// being validated (or the next block, for the mempool) and the header chain
// of that block's branch, which supplies the anchor Merkle roots.
//
// For a block, use NewBlockPMKBEnv: anchor roots are then read on the connect
// thread (Resolve) and script workers see only those snapshots, and Confirm
// checks that the snapshots still belong to the block's own branch. A header reorg racing the connect cannot hand a worker
// a root from another branch.
type PMKBEnv struct {
	Height  int64
	Journal HeaderChain

	header []byte   // the block's 80-byte header (block mode only)
	roots  sync.Map // int64 -> [32]byte anchor roots resolved for the block
}

// NewBlockPMKBEnv returns the PMKB context for connecting the block whose
// header is header80 at height.
func NewBlockPMKBEnv(height int64, journal HeaderChain, header80 []byte) *PMKBEnv {
	return &PMKBEnv{Height: height, Journal: journal, header: append([]byte(nil), header80...)}
}

func (e *PMKBEnv) readRoot(h int64) ([32]byte, bool) {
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
func (e *PMKBEnv) Resolve(tx *wire.Tx) {
	if e == nil || e.header == nil {
		return
	}
	h, ok := PMKBRecordHeight(tx)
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
func (e *PMKBEnv) Confirm() error {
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
			bad = fmt.Errorf("%w: anchor at height %d changed during validation", ErrPMKBContext, k.(int64))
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
func (e *PMKBEnv) parentOnChain() error {
	if e.Journal == nil || isNilIface(e.Journal) {
		return ErrPMKBContext
	}
	parent, err := e.Journal.ReadHeaderAt(e.Height - 1)
	if err != nil || len(parent) != 80 {
		return fmt.Errorf("%w: header chain moved while the block was validated", ErrPMKBContext)
	}
	if ph := pow.BlockHashLE(parent); !bytes.Equal(ph[:], e.header[4:36]) {
		return fmt.Errorf("%w: header chain moved while the block was validated", ErrPMKBContext)
	}
	return nil
}

func (e *PMKBEnv) context(net chain.Network) (pmkb.Context, error) {
	if e == nil || e.Journal == nil || isNilIface(e.Journal) {
		return pmkb.Context{}, ErrPMKBContext
	}
	return pmkb.Context{
		Genesis:          GenesisWire(net),
		Height:           e.Height,
		ActivationHeight: PMKBActivationHeight(net),
		Delay:            PMKBDelay(net),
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

// verifyPMKBSweep runs the full sweep check on input zero: proof, record,
// delay, birth height, joint MuSig2 signature and SHRINCS payment
// signature. The ECDSA signatures are checked per input by the legacy path.
func verifyPMKBSweep(tx *wire.Tx, w *witnessTxContext) error {
	ctx, err := w.pmkbEnv.context(w.net)
	if err != nil {
		return err
	}
	keys, err := pmkb.LegacyKeys(tx, scriptPushes)
	if err != nil {
		return err
	}
	spent := make([]pmkb.SpentOutput, len(w.spent))
	for i, p := range w.spent {
		spent[i] = pmkb.SpentOutput{Value: p.Value, PkScript: p.PkScript}
	}
	// Height 0 means the view did not know the coin's confirmation height
	// (a height-0 coin is unspendable). Without it the record cannot be
	// checked, so the sweep fails instead of being judged with birth 0.
	birth := w.spent[0].Height
	if birth <= 0 {
		return fmt.Errorf("%w: birth height of the first coin unknown", ErrPMKBContext)
	}
	_, err = pmkb.VerifySweep(ctx, tx, spent, keys, birth)
	return err
}

// IsPMKBSweep reports whether tx carries a PMKB sweep witness on a P2PKH-only
// input set.
func IsPMKBSweep(tx *wire.Tx, view PrevOutView) bool {
	if tx == nil || !tx.HasWitness() || view == nil {
		return false
	}
	spent, err := resolveSpent(tx, view)
	if err != nil {
		return false
	}
	return HasPMKBReservation(tx, spent)
}

// PMKBRecordHeight returns the publication height a sweep's proof names.
func PMKBRecordHeight(tx *wire.Tx) (int64, bool) {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return 0, false
	}
	w, err := pmkb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return 0, false
	}
	return int64(w.Proof.Height), true
}

// RecheckMempoolTxPMKB re-validates a pooled transaction against the PMKB
// rules for the next block on the selected branch: the P2PKH output ban,
// the input-type rule and, for P2PKH spends, the full sweep check (record,
// Merkle proof, first coin's birth height and delay). It is the
// removeForReorg / activation-edge check of DIP-PMKB "Automatic mempool
// checks".
func RecheckMempoolTxPMKB(tx *wire.Tx, adm MempoolAdmission) error {
	next := adm.nextBlockHeight()
	if !PMKBActive(next, adm.Net) {
		// PMKB turned off (reorg below H_D): the reserved witness is opaque
		// again and nonstandard, so a sweep cannot stay in the pool.
		if adm.View != nil && IsPMKBSweep(tx, adm.View) && !adm.AcceptNonStandard {
			return fmt.Errorf("%w: pmkb inactive for the next block", ErrNonStandardWitness)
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
	return VerifyScriptFlagsEnv(tx, adm.View, flags, adm.Net, &PMKBEnv{Height: next, Journal: adm.Journal})
}

// ErrPMKBOlderRecord is the relay rejection of DIP-PMKB "Older commitment
// preference": a mempool sweep spending the same coins under a different,
// earlier-published record is kept even against a higher fee.
var ErrPMKBOlderRecord = fmt.Errorf("%w: pmkb-older-record-in-mempool", ErrNonStandardTx)

func sweepRecord(tx *wire.Tx) (c [32]byte, h int64, ok bool) {
	if tx == nil || len(tx.Vin) == 0 || len(tx.Vin[0].Witness) != 1 {
		return c, 0, false
	}
	w, err := pmkb.ParseWitness(tx.Vin[0].Witness[0])
	if err != nil {
		return c, 0, false
	}
	c, ok = pmkb.ParseRecordScript(w.CarrierTx.Vout[w.Proof.Vout].PkScript)
	return c, int64(w.Proof.Height), ok
}

// CheckOlderRecordPreference applies the optional relay rule after PMKB
// activation: if a sweep already in the mempool spends any of the same
// coins under a different record with a lower publication height, the new
// sweep is declined. Equal heights and fee changes under the same record
// fall through to the ordinary replacement rules. Miners may still include
// a different valid sweep.
func (a MempoolAdmission) CheckOlderRecordPreference(tx *wire.Tx) error {
	if a.RBFPool == nil || !PMKBActive(a.nextBlockHeight(), a.Net) {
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
			return fmt.Errorf("%w: %s uses a record from height %d (new record %d)", ErrPMKBOlderRecord, id, oldH, newH)
		}
	}
	return nil
}

// CheckPMKBInputs applies the PMKB input-type rules for the next block before
// relay policy, so a consensus failure (mixed inputs, a P2PKH spend without
// a sweep, bad framing) is reported as such rather than as nonstandard.
func (a MempoolAdmission) CheckPMKBInputs(tx *wire.Tx) error {
	if a.View == nil || !PMKBActive(a.nextBlockHeight(), a.Net) {
		return nil
	}
	spent, err := resolveSpent(tx, a.View)
	if err != nil {
		return nil // missing inputs are reported elsewhere
	}
	_, err = checkPMKBInputs(tx, spent)
	return err
}
