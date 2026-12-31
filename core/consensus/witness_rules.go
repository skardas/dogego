// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/wire"
)

// ScriptVerifyP2MR enables the DIP-P2MR rules: the witness container, native
// witness version 2 P2MR spends, the reserved witness versions and the
// P2PKH witness reservation. It is set together with ScriptVerifyWitness
// from the first block enforcing P2MR.
const ScriptVerifyP2MR ScriptVerifyFlags = 1 << 20

// NoActivationHeight marks a deployment that is not scheduled.
const NoActivationHeight int64 = math.MaxInt64

// Activation heights. DIP-P2MR leaves mainnet and testnet heights and the
// signalling mechanism unassigned, so both networks keep the existing rules.
// Regtest heights are set from the command line (-p2mrheight).
var regtestP2MRHeight atomic.Int64

func init() {
	regtestP2MRHeight.Store(NoActivationHeight)
	chain.WitnessScheduled = func(n chain.Network) bool {
		return P2MRActivationHeight(n) != NoActivationHeight
	}
}

func isRegtestNetwork(net chain.Network) bool {
	return net == chain.Regtest
}

// SetRegtestP2MRHeight schedules P2MR on regtest at height h (the first block
// enforcing it). Use NoActivationHeight to disable.
func SetRegtestP2MRHeight(h int64) error {
	if h < 1 {
		return fmt.Errorf("p2mr activation height must be at least 1")
	}
	regtestP2MRHeight.Store(h)
	return nil
}

// P2MRActivationHeight returns H_P for net, or NoActivationHeight.
func P2MRActivationHeight(net chain.Network) int64 {
	if isRegtestNetwork(net) {
		return regtestP2MRHeight.Load()
	}
	return NoActivationHeight
}

// P2MRActive reports whether the block at height (whose parent is height-1)
// enforces DIP-P2MR. Deployment state is a function of the parent's height.
func P2MRActive(height int64, net chain.Network) bool {
	return height >= P2MRActivationHeight(net)
}

// IsWitnessEnabledAt reports whether witness data is valid in a block at
// height. Dogecoin activates SegWit only together with P2MR.
func IsWitnessEnabledAt(height int64, net chain.Network) bool {
	return P2MRActive(height, net)
}

var genesisWireCache sync.Map // chain.Network -> [32]byte

// GenesisWire returns the genesis block hash of net in wire (Core
// serialization) byte order, as bound by the P2MR and PSTB digests.
func GenesisWire(net chain.Network) [32]byte {
	if v, ok := genesisWireCache.Load(net); ok {
		return v.([32]byte)
	}
	var g [32]byte
	if p, err := chain.ParamsFor(net); err == nil {
		if b, err := hex.DecodeString(p.GenesisBlockHashHex); err == nil && len(b) == 32 {
			for i := range b {
				g[i] = b[31-i]
			}
		}
	}
	genesisWireCache.Store(net, g)
	return g
}

// Witness rule errors.
var (
	ErrUnexpectedWitness  = errors.New("unexpected-witness")
	ErrWitnessV0          = errors.New("witness-version-0-not-allowed")
	ErrWitnessProgramSize = errors.New("witness-program-wrong-length")
	ErrWitnessMalleated   = errors.New("witness-malleated")
	ErrWitnessMalleatedSH = errors.New("witness-malleated-p2sh")
	ErrWrappedP2MR        = errors.New("p2mr-p2sh-wrapped")
	ErrBadPMKBReservation = errors.New("bad-pmkb-reservation")
	ErrSuperfluousWitness = errors.New("superfluous-witness")
)

// PMKB reservation framing (DIP-P2MR "P2PKH witness reservation").
const (
	PMKBPrefix       = "PMKB"
	PMKBMinItemSize  = 4
	PMKBMaxItemSize  = 8192
	p2pkhScriptBytes = 25
)

// IsExactP2PKH matches exactly 76 a9 14 <20 bytes> 88 ac.
func IsExactP2PKH(s []byte) bool {
	return len(s) == p2pkhScriptBytes && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac
}

// witnessProgram parses a native witness program (BIP141 template).
func witnessProgram(spk []byte) (version int, program []byte, ok bool) {
	v, ok := ParseWitnessProgram(spk)
	if !ok {
		return 0, nil, false
	}
	return v, spk[2:], true
}

// allSpentP2PKH reports whether every spent output is an exact P2PKH script.
func allSpentP2PKH(spent []PrevOut) bool {
	if len(spent) == 0 {
		return false
	}
	for _, p := range spent {
		if !IsExactP2PKH(p.PkScript) {
			return false
		}
	}
	return true
}

// PMKBReservationFramingOK checks the reserved witness layout on a P2PKH-only
// transaction: input zero carries exactly one item that starts with "PMKB"
// and is 4..8,192 bytes; every other input's witness is empty.
func PMKBReservationFramingOK(tx *wire.Tx) bool {
	if len(tx.Vin) == 0 {
		return false
	}
	w0 := tx.Vin[0].Witness
	if len(w0) != 1 {
		return false
	}
	item := w0[0]
	if len(item) < PMKBMinItemSize || len(item) > PMKBMaxItemSize || !bytes.HasPrefix(item, []byte(PMKBPrefix)) {
		return false
	}
	for i := 1; i < len(tx.Vin); i++ {
		if len(tx.Vin[i].Witness) != 0 {
			return false
		}
	}
	return true
}

// HasPMKBReservation reports whether tx carries the reserved P2PKH witness:
// every spent output is exact P2PKH and the framing matches.
func HasPMKBReservation(tx *wire.Tx, spent []PrevOut) bool {
	return tx.HasWitness() && allSpentP2PKH(spent) && PMKBReservationFramingOK(tx)
}

// CheckWitnessContainer applies the transaction-level witness rules that do
// not need signatures. Before activation any witness is invalid. From
// activation, a transaction spending only exact P2PKH outputs may carry a
// witness only in the reserved PMKB framing; witnesses on other non-witness
// inputs are rejected per input during script verification.
func CheckWitnessContainer(tx *wire.Tx, spent []PrevOut, flags ScriptVerifyFlags) error {
	_, err := inspectWitness(tx, spent, flags)
	return err
}

// A successful PSTB classification includes the frame and funding script.
// Its only witness is d6, so the all-P2PKH reservation cannot apply.
func inspectWitness(tx *wire.Tx, spent []PrevOut, flags ScriptVerifyFlags) (bool, error) {
	if flags&pstbFlags != 0 && !IsCoinbaseTx(tx) {
		ok, err := checkPSTBInputs(tx, spent, flags)
		if err != nil {
			return false, err
		}
		if ok {
			if flags&ScriptVerifyP2MR == 0 {
				return false, ErrWitnessNotSupported
			}
			return true, nil
		}
	}
	if !tx.HasWitness() {
		return false, nil
	}
	if flags&ScriptVerifyP2MR == 0 {
		return false, ErrWitnessNotSupported
	}
	if IsCoinbaseTx(tx) {
		// The coinbase reserved value is checked with the block commitment.
		return false, nil
	}
	if allSpentP2PKH(spent) && !PMKBReservationFramingOK(tx) {
		return false, ErrBadPMKBReservation
	}
	return false, nil
}

// witnessTxContext carries the per-transaction data that witness input
// verification needs. It is immutable once built and safe to share between
// script-check workers.
type witnessTxContext struct {
	spent     []PrevOut
	p2pkhOnly bool
	cache     *p2mr.SigHashCache
	genesis   [32]byte
	net       chain.Network
	// pstbEnv is the branch context for DIP-PSTB sweep checks.
	pstbEnv     *PSTBEnv
	pstbChecked bool
}

// Keep the classification local to this immutable transaction and UTXO snapshot.
// A d6 spend uses its own release/refund digest, never the P2MR sighash cache.
func checkedWitnessContext(tx *wire.Tx, spent []PrevOut, net chain.Network, isPSTB bool) (*witnessTxContext, error) {
	if isPSTB {
		return &witnessTxContext{spent: spent, genesis: GenesisWire(net), net: net, pstbChecked: true}, nil
	}
	return newWitnessTxContext(tx, spent, net)
}

func newWitnessTxContext(tx *wire.Tx, spent []PrevOut, net chain.Network) (*witnessTxContext, error) {
	w := &witnessTxContext{spent: spent, p2pkhOnly: allSpentP2PKH(spent), genesis: GenesisWire(net), net: net}
	needCache := false
	for _, p := range spent {
		if _, ok := p2mr.ParseScriptPubKey(p.PkScript); ok {
			needCache = true
			break
		}
	}
	if needCache {
		so := make([]p2mr.SpentOutput, len(spent))
		for i, p := range spent {
			so[i] = p2mr.SpentOutput{Value: p.Value, PkScript: p.PkScript}
		}
		c, err := p2mr.NewSigHashCache(tx, so)
		if err != nil {
			return nil, err
		}
		w.cache = c
	}
	return w, nil
}

// verifyWitnessAwareInput verifies one input under the P2MR rules. It handles
// native witness programs and P2SH-wrapped programs itself and falls back to
// the legacy verifier for every other script, after rejecting an unexpected
// witness. With ScriptVerifyP2MR clear it is the legacy verifier.
func verifyWitnessAwareInput(tx *wire.Tx, idx int, pk []byte, flags ScriptVerifyFlags, w *witnessTxContext) error {
	if flags&ScriptVerifyP2MR == 0 || w == nil {
		return verifyInput(tx, idx, pk, flags)
	}
	in := &tx.Vin[idx]
	if ver, prog, ok := witnessProgram(pk); ok {
		if len(in.Script) != 0 {
			return ErrWitnessMalleated
		}
		// Core evaluates the scriptPubKey first: OP_n <program> must leave a
		// true value, so an all-zero (or negative zero) program fails.
		if !scriptCastToBool(prog) {
			return fmt.Errorf("script-verify: witness program evaluates false")
		}
		if flags&pstbFlags != 0 && ver == p2mr.WitnessVersion && pstb.IsLeaf(in.Witness) {
			if !w.pstbChecked {
				if ok, err := checkPSTBInputs(tx, w.spent, flags); err != nil {
					return err
				} else if !ok {
					return pstb.ErrAnchor
				}
			}
			return verifyPSTBSpend(tx, w)
		}
		return verifyWitnessProgram(tx, idx, ver, prog, w)
	}
	if isP2SHScript(pk) {
		// Core VerifyScript: when the P2SH redeem script (the last push of a
		// push-only scriptSig) is a witness program, the scriptSig must be
		// exactly the canonical single push of it (WITNESS_MALLEATED_P2SH),
		// and the program must leave a true value as the redeem result.
		if redeem, err := LastScriptPush(in.Script); err == nil && isPushOnly(in.Script) {
			if ver, prog, ok := witnessProgram(redeem); ok {
				var want [20]byte
				copy(want[:], pk[2:22])
				if hash160(redeem) != want {
					return fmt.Errorf("script-verify: p2sh hash mismatch")
				}
				if !bytes.Equal(in.Script, buildSinglePushScript(redeem)) {
					return ErrWitnessMalleatedSH
				}
				if !scriptCastToBool(prog) {
					return fmt.Errorf("script-verify: p2sh witness program evaluates false")
				}
				if ver == p2mr.WitnessVersion {
					return ErrWrappedP2MR
				}
				if ver == 0 {
					return ErrWitnessV0
				}
				return nil // reserved upgrade semantics
			}
		}
	}
	// Non-witness input: an empty witness, or the PMKB item on input zero of a
	// P2PKH-only transaction (framing checked by CheckWitnessContainer). The
	// legacy checker sees an empty witness view for that input.
	if len(in.Witness) != 0 && !(w.p2pkhOnly && idx == 0) {
		return ErrUnexpectedWitness
	}
	return verifyInput(tx, idx, pk, flags)
}

func verifyWitnessProgram(tx *wire.Tx, idx, ver int, prog []byte, w *witnessTxContext) error {
	switch ver {
	case 0:
		return ErrWitnessV0
	case p2mr.WitnessVersion:
		if len(prog) != p2mr.ProgramSize {
			return ErrWitnessProgramSize
		}
		var root [32]byte
		copy(root[:], prog)
		if w.cache == nil {
			return fmt.Errorf("p2mr: missing sighash cache")
		}
		_, err := p2mr.VerifyInput(p2mr.InputContext{Tx: tx, Index: idx, Cache: w.cache, Genesis: w.genesis}, root)
		return err
	default:
		// Versions 1 and 3..16 keep reserved upgrade semantics (valid,
		// nonstandard for relay).
		return nil
	}
}

// resolveSpent looks up every input's prevout.
func resolveSpent(tx *wire.Tx, view PrevOutView) ([]PrevOut, error) {
	spent := make([]PrevOut, len(tx.Vin))
	for i := range tx.Vin {
		p, ok := view.Lookup(tx.Vin[i].PrevHash, tx.Vin[i].PrevIdx)
		if !ok {
			return nil, fmt.Errorf("%w (input %d)", ErrMissingPrevout, i)
		}
		spent[i] = p
	}
	return spent, nil
}

// TxVerificationCost prices the signatures of tx under the shared budget and
// applies the input and transaction limits. Native P2MR spends and any active
// PSTB spend share the block budget. Errors are consensus failures.
func TxVerificationCost(tx *wire.Tx, spent []PrevOut, flags ScriptVerifyFlags) (int64, error) {
	if flags&ScriptVerifyP2MR == 0 || IsCoinbaseTx(tx) {
		return 0, nil
	}
	if flags&pstbFlags != 0 {
		ok, err := checkPSTBInputs(tx, spent, flags)
		if err != nil {
			return 0, err
		}
		if ok {
			return checkedPSTBCost(tx)
		}
	}
	return p2mrVerificationCost(tx, spent)
}

func witnessPrecheck(tx *wire.Tx, spent []PrevOut, flags ScriptVerifyFlags) (bool, int64, error) {
	isPSTB, err := inspectWitness(tx, spent, flags)
	if err != nil {
		return false, 0, err
	}
	if flags&ScriptVerifyP2MR == 0 || IsCoinbaseTx(tx) {
		return false, 0, nil
	}
	if isPSTB {
		cost, err := checkedPSTBCost(tx)
		return true, cost, err
	}
	cost, err := p2mrVerificationCost(tx, spent)
	return false, cost, err
}

func p2mrVerificationCost(tx *wire.Tx, spent []PrevOut) (int64, error) {
	var total int64
	for i := range tx.Vin {
		ver, prog, ok := witnessProgram(spent[i].PkScript)
		if !ok || ver != p2mr.WitnessVersion {
			continue
		}
		if len(prog) != p2mr.ProgramSize {
			return 0, fmt.Errorf("input %d: %w", i, ErrWitnessProgramSize)
		}
		var root [32]byte
		copy(root[:], prog)
		c, err := p2mr.InputCost(&tx.Vin[i], root, nil)
		if err != nil {
			return 0, fmt.Errorf("input %d: %w", i, err)
		}
		if !p2mr.AddCost(&total, c, p2mr.MaxTxCost) {
			return 0, fmt.Errorf("%w: tx cost above %d", ErrVerificationBudget, p2mr.MaxTxCost)
		}
	}
	return total, nil
}

// ErrVerificationBudget reports a shared verification budget violation.
var ErrVerificationBudget = errors.New("bad-verification-budget")

// WitnessMerkleRoot computes the BIP141 witness merkle root (coinbase wtxid
// is all zero).
func WitnessMerkleRoot(txs []*wire.Tx) [32]byte {
	if len(txs) == 0 {
		return [32]byte{}
	}
	level := make([][32]byte, len(txs))
	for i, tx := range txs {
		if i == 0 {
			continue
		}
		level[i] = tx.WTxHash()
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		for i := range next {
			var buf [64]byte
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			h := sha256.Sum256(buf[:])
			next[i] = sha256.Sum256(h[:])
		}
		level = next
	}
	return level[0]
}

// WitnessCommitmentHeader prefixes the BIP141 coinbase commitment output.
var WitnessCommitmentHeader = []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}

// WitnessCommitmentIndex returns the index of the last coinbase output that
// carries a witness commitment, or -1.
func WitnessCommitmentIndex(coinbase *wire.Tx) int {
	idx := -1
	for i, o := range coinbase.Vout {
		if len(o.PkScript) >= 38 && bytes.Equal(o.PkScript[:6], WitnessCommitmentHeader) {
			idx = i
		}
	}
	return idx
}

// WitnessCommitment returns SHA256d(witness_root || reserved_value).
func WitnessCommitment(witnessRoot [32]byte, reserved []byte) [32]byte {
	buf := append(append([]byte(nil), witnessRoot[:]...), reserved...)
	h := sha256.Sum256(buf)
	return sha256.Sum256(h[:])
}

// WitnessCommitmentScript builds the coinbase commitment output script.
func WitnessCommitmentScript(commitment [32]byte) []byte {
	return append(append([]byte(nil), WitnessCommitmentHeader...), commitment[:]...)
}

// ErrStrippedWitness marks a commitment in a completely stripped block.
// A legacy peer may legitimately serve that serialization.
var ErrStrippedWitness = errors.New("bad-witness-nonce-size")

// CheckBlockWitness applies the block-level witness rules at height: before
// activation no transaction may carry a witness; from activation, witness
// data requires a valid commitment in the Dogecoin coinbase (also for AuxPoW
// blocks; a parent-chain coinbase never counts) and the coinbase witness must
// be exactly the 32-byte reserved value when a commitment is present.
func CheckBlockWitness(txs []*wire.Tx, height int64, net chain.Network) error {
	if len(txs) == 0 {
		return nil
	}
	anyWitness := false
	for _, tx := range txs {
		if tx.HasWitness() {
			anyWitness = true
			break
		}
	}
	if !IsWitnessEnabledAt(height, net) {
		if anyWitness {
			return ErrUnexpectedWitness
		}
		return nil
	}
	cb := txs[0]
	ci := WitnessCommitmentIndex(cb)
	if ci < 0 {
		if anyWitness {
			return fmt.Errorf("%w: witness data without commitment", ErrUnexpectedWitness)
		}
		return nil
	}
	if !anyWitness {
		return ErrStrippedWitness
	}
	if len(cb.Vin) == 0 || len(cb.Vin[0].Witness) != 1 || len(cb.Vin[0].Witness[0]) != 32 {
		return errors.New("bad-witness-nonce-size")
	}
	want := WitnessCommitment(WitnessMerkleRoot(txs), cb.Vin[0].Witness[0])
	if !bytes.Equal(cb.Vout[ci].PkScript[6:38], want[:]) {
		return errors.New("bad-witness-merkle-match")
	}
	return nil
}

// consensusWitnessFlags returns ScriptVerifyP2MR when witness data is valid
// at height, for checks that run even when script execution is skipped.
func consensusWitnessFlags(height int64, net chain.Network) ScriptVerifyFlags {
	if phase := pstbFlagsAt(height, net); phase != 0 {
		return ScriptVerifyWitness | ScriptVerifyP2MR | phase
	}
	if P2MRActive(height, net) {
		return ScriptVerifyWitness | ScriptVerifyP2MR
	}
	return 0
}

// PrecheckBlockBudget prices every transaction of a block before any
// signature check (DIP-P2MR "Block-wide budget precheck"). It resolves
// previous outputs in transaction order with the parent UTXO view plus a
// temporary view of earlier transactions in the block, applies coinbase
// maturity, rejects missing inputs, forward references and double spends,
// checks the witness framing and leaf-version rules, and enforces the input,
// transaction and block limits. Temporary accounting is discarded on return.
func PrecheckBlockBudget(txs []*wire.Tx, height int64, net chain.Network, chainView PrevOutView) error {
	flags := consensusWitnessFlags(height, net)
	if flags&ScriptVerifyP2MR == 0 {
		return nil
	}
	intra := &blockUndoView{}
	view := MultiPrevOutView{intra, chainView}
	seen := make(map[[36]byte]struct{})
	var total int64
	for i, tx := range txs {
		if i == 0 {
			intra.addTx(tx, height)
			continue
		}
		for _, in := range tx.Vin {
			k := outpointKey(in.PrevHash, in.PrevIdx)
			if _, dup := seen[k]; dup {
				return fmt.Errorf("tx %d: bad-txns-spent-after-spent", i)
			}
			seen[k] = struct{}{}
		}
		spent, err := resolveSpent(tx, view)
		if err != nil {
			return fmt.Errorf("tx %d: %w", i, err)
		}
		if _, err := checkTxInputsAtHeight(tx, view, height, net, true); err != nil {
			return fmt.Errorf("tx %d: %w", i, err)
		}
		_, c, err := witnessPrecheck(tx, spent, flags)
		if err != nil {
			return fmt.Errorf("tx %d: %w", i, err)
		}
		if !p2mr.AddCost(&total, c, p2mr.MaxBlockCost) {
			return fmt.Errorf("tx %d: %w: block cost above %d", i, ErrVerificationBudget, p2mr.MaxBlockCost)
		}
		intra.addTx(tx, height)
	}
	return nil
}

// TxPolicySize is the size used for fee rates and package limits: the
// virtual size ceil(weight/4). For a transaction without witness data it
// equals the stripped serialized size, so legacy policy is unchanged.
func TxPolicySize(tx *wire.Tx) int {
	if tx == nil {
		return 0
	}
	if !tx.HasWitness() {
		return len(tx.SerializeForHash())
	}
	vs, err := wire.TransactionVirtualSize(tx)
	if err != nil || vs <= 0 {
		return len(tx.SerializeForHash())
	}
	return vs
}

// ErrNonStandardWitness is the relay rejection for nonstandard witness data.
var ErrNonStandardWitness = fmt.Errorf("%w: bad-witness-nonstandard", ErrNonStandardTx)

// IsWitnessStandard applies relay policy to witness data (Core
// IsWitnessStandard analogue for DIP-P2MR):
//   - a P2MR spend is standard only without an annex and with an active
//     (non-reserved) leaf version;
//   - spending witness versions 1 and 3..16, or P2SH-wrapped programs, is
//     nonstandard;
//   - the reserved PMKB item is nonstandard unless explicitly allowed;
//   - any other witness is nonstandard.
func IsWitnessStandard(tx *wire.Tx, view PrevOutView, pol StandardPolicy) error {
	if tx == nil || IsCoinbaseTx(tx) || view == nil {
		return nil
	}
	spent, err := resolveSpent(tx, view)
	if err != nil {
		return nil // missing inputs are reported elsewhere
	}
	if tx.HasWitness() && allSpentP2PKH(spent) {
		if !pol.AllowPMKBReservation {
			return fmt.Errorf("%w: reserved-pmkb-witness", ErrNonStandardWitness)
		}
		return nil
	}
	for i, p := range spent {
		ver, prog, ok := witnessProgram(p.PkScript)
		if !ok {
			if len(tx.Vin[i].Witness) != 0 {
				return fmt.Errorf("%w: input %d", ErrNonStandardWitness, i)
			}
			if isP2SHScript(p.PkScript) {
				if redeem, err := LastScriptPush(tx.Vin[i].Script); err == nil {
					if _, _, wp := witnessProgram(redeem); wp {
						return fmt.Errorf("%w: input %d spends a P2SH-wrapped witness program", ErrNonStandardWitness, i)
					}
				}
			}
			continue
		}
		if ver != p2mr.WitnessVersion || len(prog) != p2mr.ProgramSize || !pol.P2MR {
			return fmt.Errorf("%w: input %d spends a reserved witness program", ErrNonStandardWitness, i)
		}
		var root [32]byte
		copy(root[:], prog)
		if pol.PSTBFlags&pstbFlags != 0 && pstb.IsLeaf(tx.Vin[i].Witness) {
			if ok, err := checkPSTBInputs(tx, spent, pol.PSTBFlags); err == nil && ok {
				continue
			}
		}
		if !p2mr.IsStandardSpend(tx.Vin[i].Witness, root) {
			return fmt.Errorf("%w: input %d p2mr annex or reserved leaf", ErrNonStandardWitness, i)
		}
	}
	return nil
}

// AddWitnessCommitment completes a block's coinbase for DIP-P2MR: when the
// block at height enforces witness rules and any transaction carries witness
// data, it sets the coinbase reserved value (32 zero bytes) and appends the
// BIP141 commitment output. txs[0] must be the coinbase; it is modified in
// place. It reports whether a commitment was added. Call it after the
// transaction list is final and before computing the merkle root.
func AddWitnessCommitment(txs []*wire.Tx, height int64, net chain.Network) bool {
	if len(txs) == 0 || !IsWitnessEnabledAt(height, net) {
		return false
	}
	cb := txs[0]
	hasWitness := false
	for _, tx := range txs[1:] {
		if tx.HasWitness() {
			hasWitness = true
			break
		}
	}
	if !hasWitness || len(cb.Vin) == 0 {
		return false
	}
	reserved := make([]byte, 32)
	cb.Vin[0].Witness = [][]byte{reserved}
	if i := WitnessCommitmentIndex(cb); i >= 0 {
		cb.Vout = append(cb.Vout[:i], cb.Vout[i+1:]...)
	}
	c := WitnessCommitment(WitnessMerkleRoot(txs), reserved)
	cb.Vout = append(cb.Vout, wire.TxOut{Value: 0, PkScript: WitnessCommitmentScript(c)})
	return true
}

// DefaultWitnessCommitmentScript returns the commitment output script for a
// template's non-coinbase transactions (getblocktemplate
// default_witness_commitment), assuming the zero reserved value.
func DefaultWitnessCommitmentScript(txs []*wire.Tx) []byte {
	all := append([]*wire.Tx{{}}, txs...)
	return WitnessCommitmentScript(WitnessCommitment(WitnessMerkleRoot(all), make([]byte, 32)))
}
