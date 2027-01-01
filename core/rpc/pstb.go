// SPDX-License-Identifier: MIT

package rpc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// DIP-PSTB wallet RPCs, handover form. The old keys sign T0 first: the
// legacy inputs and one output to the migration address. The record
// commits to the signed T0. The sweep adds the commitment input and the
// migration key signs. Nothing is picked at release:
//
//	createpstbrecord inputs signer migration_address [label]
//	getpstbanchor {txid,vout,record[,migration_root]}
//	createpstbrefund anchor fee_koinu [signer]
//	createpstbsweep inputs signer anchor [options]
//	listpstbrecords
//	getpstbinfo

func pstbRecordStore(paths *DataPaths) (*pstbrecords.Store, error) {
	if paths == nil || paths.ChainDataDir == "" {
		return nil, fmt.Errorf("pstb records: no chain data directory")
	}
	return pstbrecords.Open(paths.ChainDataDir)
}

type pstbInputRef struct {
	Txid string `json:"txid"`
	Vout uint32 `json:"vout"`
}

// pstbLegacyCoin is one P2PKH coin with its original public key.
type pstbLegacyCoin struct {
	prev  [32]byte
	vout  uint32
	entry store.UtxoEntry

	pubkey []byte
}

func pstbResolveCoins(paths *DataPaths, rawInputs json.RawMessage, public []string) ([]pstbLegacyCoin, int, string) {
	var refs []pstbInputRef
	if err := json.Unmarshal(rawInputs, &refs); err != nil || len(refs) == 0 {
		return nil, -8, "inputs must be a non-empty array of {txid,vout}"
	}
	keys := make(map[[20]byte][]byte)
	for _, x := range public {
		k, err := hex.DecodeString(x)
		if err != nil {
			return nil, -8, "bad public key hex"
		}
		if _, err = secp256k1.ParsePubKey(k); err != nil {
			return nil, -8, "invalid public key"
		}
		keys[pubkeyHash160(k)] = k
	}
	if paths == nil || paths.Utxo == nil {
		return nil, -18, "the UTXO set is not available"
	}
	coins := make([]pstbLegacyCoin, len(refs))
	seen := map[string]bool{}
	for i, r := range refs {
		id := strings.ToLower(strings.TrimSpace(r.Txid))
		k := fmt.Sprintf("%s:%d", id, r.Vout)
		if seen[k] {
			return nil, -8, "duplicate input " + k
		}
		seen[k] = true
		prev, err := decodeRPCPrevHashHex(id)
		if err != nil {
			return nil, -8, err.Error()
		}
		e, ok := paths.Utxo.Lookup(id, r.Vout)
		if !ok {
			return nil, -5, "input " + k + " is not an unspent confirmed coin"
		}
		if !consensus.IsExactP2PKH(e.PkScript) {
			return nil, -8, "input " + k + " is not an exact P2PKH output"
		}
		pub, ok := keys[p2pkhPubKeyHash160(e.PkScript)]
		if !ok {
			return nil, -5, "missing public key for input " + k
		}
		coins[i] = pstbLegacyCoin{prev: prev, vout: r.Vout, entry: e, pubkey: pub}
	}
	return coins, 0, ""
}

func pstbMigrationKey(paths *DataPaths, net chain.Network, addr string) (pq [pstb.PQKeySize]byte, root [32]byte, signer *p2mr.SHRINCSSigner, code int, msg string) {
	spk, err := chain.P2MRScriptFromAddress(net, strings.TrimSpace(addr))
	if err != nil {
		return pq, root, nil, -5, "migration_address: " + err.Error()
	}
	r, ok := p2mr.ParseScriptPubKey(spk)
	if !ok {
		return pq, root, nil, -5, "migration_address is not a P2MR address"
	}
	s, err := p2mrStore(paths)
	if err != nil {
		return pq, root, nil, -4, err.Error()
	}
	e, ok := s.Lookup(r)
	if !ok {
		return pq, root, nil, -4, "migration_address is not in the P2MR wallet"
	}
	if e.Policy != "B" {
		return pq, root, nil, -8, "migration_address must be a policy B (single SHRINCS key) address"
	}
	signers, err := s.Signers(e)
	if err != nil || len(signers) != 1 {
		return pq, root, nil, -4, "cannot load the migration key"
	}
	sg, ok := signers[0].(*p2mr.SHRINCSSigner)
	if !ok || len(sg.PublicKey()) != pstb.PQKeySize {
		return pq, root, nil, -4, "migration key is not a SHRINCS key"
	}
	copy(pq[:], sg.PublicKey())
	root, err = pstb.MigrationRoot(pq)
	if err != nil || root != r {
		return pq, root, nil, -4, "migration key does not match its address"
	}
	return pq, root, sg, 0, ""
}

func execCreatePSTBRecord(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 3 {
		return nil, -8, "createpstbrecord: inputs, signer and migration_address are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.PSTBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createpstbrecord: PSTB is not scheduled on this network"
	}
	var req recordSigner
	if len(params) > 4 || decodeSignerOptions(params[1], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := pstbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createpstbrecord: " + msg
	}
	var addr string
	if err := json.Unmarshal(params[2], &addr); err != nil {
		return nil, -8, "createpstbrecord: migration_address must be a string"
	}
	label := ""
	if len(params) > 3 {
		_ = json.Unmarshal(params[3], &label)
	}
	var pq [pstb.PQKeySize]byte
	var root [32]byte
	// A migration key may serve many records, also for templates with the
	// same output value (DIP-PSTB, "Reusing a migration key"). Each sweep
	// still needs its own release signature over the complete sweep.
	keyInfo := map[string]any{}
	if req.MigrationKey != "" {
		if req.Stateful != nil {
			return nil, -8, "stateful applies only to a migration key in this wallet"
		}
		pk, e := hex.DecodeString(req.MigrationKey)
		if e != nil || len(pk) != len(pq) {
			return nil, -8, "bad migration public key"
		}
		copy(pq[:], pk)
		root, err = pstb.MigrationRoot(pq)
		spk, e := chain.P2MRScriptFromAddress(net, addr)
		if err != nil || e != nil || !bytes.Equal(spk, p2mr.ScriptPubKey(root)) {
			return nil, -8, "migration key does not match address"
		}
	} else {
		var signer *p2mr.SHRINCSSigner
		pq, root, signer, code, msg = pstbMigrationKey(paths, net, addr)
		if code != 0 {
			return nil, code, msg
		}
		stateful := signer.State != nil
		if req.Stateful != nil && *req.Stateful != stateful {
			mode := "stateless"
			if stateful {
				mode = "stateful"
			}
			return nil, -8, "migration_address is a " + mode + " SHRINCS key: the stateful option does not match"
		}
		keyInfo["migration_stateful"] = stateful
		if stateful {
			// Reading the position never moves it.
			keyInfo["stateful_remaining"] = signer.State.Remaining()
		}
	}
	if !consensus.PSTBCommitActive(paths.Utxo.TipHeight(), net) {
		return nil, -8, "PSTB funding requires a confirmed preparation block"
	}
	genesis := consensus.GenesisWire(net)
	// Lock each old signature to H_S even if an external signer takes
	// both RPC rounds across the mandatory activation boundary.
	tx := &wire.Tx{Version: 2, LockTime: uint32(consensus.PSTBActivationHeight(net) - 1)}
	for _, cn := range coins {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: cn.prev, PrevIdx: cn.vout, Sequence: pstb.LegacySequence})
	}
	delay := consensus.PSTBDelay(net)
	// The legacy inputs hold every koinu the old keys hand over. By default
	// the one output pays all of it, and the commitment value is the fee.
	var legacy int64
	for _, cn := range coins {
		if cn.entry.Value < 0 || cn.entry.Value > consensus.MaxMoney-legacy {
			return nil, -8, "input value out of range"
		}
		legacy += cn.entry.Value
	}
	// The default output takes every legacy koinu. A larger output is
	// allowed: the commitment then pays the difference.
	out := req.Output
	if out == 0 {
		out = legacy
	}
	if out <= 0 || out > consensus.MaxMoney {
		return nil, -8, "output_koinu out of range"
	}
	// T0: the legacy inputs and the one output to the migration address.
	// Each old key signs it with ALL|ANYONECANPAY. This hands the coin to
	// the migration key and proves possession before the commitment.
	tx.Vout = []wire.TxOut{{Value: out, PkScript: p2mr.ScriptPubKey(root)}}
	if consensus.IsOutputDustEffective(tx.Vout[0], consensus.DefaultStandardPolicy(), consensus.MinRelayTxFeePerKB()) {
		return nil, -8, "output_koinu would be dust"
	}
	plan, err := recoveryPlan(tx)
	if err != nil {
		return nil, -8, err.Error()
	}
	hashes, prev, err := legacySigningPlan(tx, coins, req.Signatures)
	if err != nil {
		return nil, -8, err.Error()
	}
	if req.Signatures == nil {
		res := map[string]any{"complete": false, "sighash": pstb.LegacyHash, "locktime": tx.LockTime,
			"migration_root": hex.EncodeToString(root[:]), "pq_key": hex.EncodeToString(pq[:]),
			"output_koinu": out, "legacy_koinu": legacy, "unsigned_tx": hex.EncodeToString(tx.SerializeForHash()),
			"ecdsa_digests": hashes, "prevouts": prev, "recovery": plan}
		maps.Copy(res, keyInfo)
		return res, 0, ""
	}
	// The record holds the exact signed bytes through X, the txid of T0.
	x := pstb.SignedID(tx)
	c := pstb.Record(genesis, x)
	if err := addRecoverySize(plan, tx, pstb.FundingBody(c, pq)); err != nil {
		return nil, -8, err.Error()
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec := pstbrecords.Record{
		C: hex.EncodeToString(c[:]), Base: hex.EncodeToString(tx.SerializeForHash()),
		MigrationRoot: hex.EncodeToString(root[:]), PQKey: hex.EncodeToString(pq[:]), Label: label,
	}
	// Save the signed T0 before the record is handed to a publisher.
	if err := st.Put(rec); err != nil {
		return nil, -4, "createpstbrecord: cannot save the signed template: " + err.Error()
	}
	script := pstb.FundingScript(c, pq)
	res := map[string]interface{}{
		"complete": true, "recovery": plan, "locktime": tx.LockTime,
		"record": rec.C, "refund_delay": pstb.RefundDelay(delay), "refund_min_funding_koinu": minimumRefundFunding(paths, delay),
		"template_txid": txidToRPC(x), "output_koinu": out, "legacy_koinu": legacy,
		"funding_address": chain.WitnessAddressFromScript(net, script),
		"scriptPubKey":    hex.EncodeToString(script),
		"pq_key":          rec.PQKey,
		"migration_root":  rec.MigrationRoot,
	}
	maps.Copy(res, keyInfo)
	return res, 0, ""
}
func legacySpent(coins []pstbLegacyCoin) []pstb.SpentOutput {
	spent := make([]pstb.SpentOutput, len(coins))
	for i, cn := range coins {
		spent[i] = pstb.SpentOutput{Value: cn.entry.Value, Height: cn.entry.Height, PkScript: cn.entry.PkScript}
	}
	return spent
}

type fundingRef struct {
	// PQKey is P, the migration key in the body. It may be left out when
	// the record is saved in this wallet.
	PQKey  string  `json:"pq_key,omitempty"`
	Txid   string  `json:"txid"`
	Vout   *uint32 `json:"vout"`
	Record string  `json:"record"`
}

// resolveFunding finds the commitment output. The body is C || P, and
// R = PolicyB(P) is derived.
func resolveFunding(paths *DataPaths, net chain.Network, raw json.RawMessage) (ref fundingRef, c [32]byte, pq [pstb.PQKeySize]byte, root [32]byte, entry store.UtxoEntry, err error) {
	if paths == nil || paths.Utxo == nil || decodeSignerOptions(raw, &ref) != nil || ref.Vout == nil {
		return ref, c, pq, root, entry, fmt.Errorf("expected {txid,vout,record} and a UTXO view")
	}
	x, e := hex.DecodeString(ref.Record)
	if e != nil || len(x) != 32 {
		return ref, c, pq, root, entry, fmt.Errorf("invalid record digest")
	}
	copy(c[:], x)
	ref.Txid = strings.ToLower(ref.Txid)
	if _, err = decodeRPCPrevHashHex(ref.Txid); err != nil {
		return
	}
	if ref.PQKey == "" {
		if st, e := pstbRecordStore(paths); e == nil {
			if rec, ok := st.Get(hex.EncodeToString(c[:])); ok {
				ref.PQKey = rec.PQKey
			}
		}
	}
	x, e = hex.DecodeString(ref.PQKey)
	if e != nil || len(x) != len(pq) {
		return ref, c, pq, root, entry, fmt.Errorf("pq_key is required: the record is not in this wallet")
	}
	copy(pq[:], x)
	ref.PQKey = strings.ToLower(ref.PQKey)
	if root, err = pstb.MigrationRoot(pq); err != nil {
		return
	}
	entry, ok := paths.Utxo.Lookup(ref.Txid, *ref.Vout)
	if !ok || entry.Value <= 0 || !consensus.PSTBCommitActive(entry.Height, net) || !bytes.Equal(entry.PkScript, pstb.FundingScript(c, pq)) {
		err = fmt.Errorf("missing, spent or mismatched PSTB funding output")
	}
	return
}

func execGetPSTBAnchor(chainName string, paths *DataPaths, params []json.RawMessage) (interface{}, int, string) {
	net, err := networkFromRPCChainName(chainName)
	if err != nil || len(params) != 1 {
		return nil, -8, "expected {txid,vout,record}"
	}
	ref, c, _, _, entry, err := resolveFunding(paths, net, params[0])
	if err != nil {
		return nil, -8, err.Error()
	}
	res := map[string]any{"refund_at": refundHeight(net, entry), "anchor": ref, "height": entry.Height, "funding_koinu": entry.Value, "csv_height": entry.Height + consensus.PSTBDelay(net), "matures_at": consensus.PSTBFundingMaturity(net, entry.Height, entry.Coinbase)}
	// Back up the funding outpoint with the record (DIP-PSTB, "Before funding").
	inWallet, err := pstbNoteFunding(paths, c, ref, entry, pstbrecords.Funding{})
	res["record_in_wallet"] = inWallet
	if err != nil {
		res["warning"] = "could not save the funding outpoint: " + err.Error()
	}
	return res, 0, ""
}

// pstbNoteFunding saves the funding outpoint (and extra fields) with its
// record. A record that is not in this wallet is not an error.
func pstbNoteFunding(paths *DataPaths, c [32]byte, ref fundingRef, entry store.UtxoEntry, extra pstbrecords.Funding) (bool, error) {
	st, err := pstbRecordStore(paths)
	if err != nil {
		return false, err
	}
	extra.Txid, extra.Vout = ref.Txid, *ref.Vout
	extra.Amount, extra.Height, extra.Coinbase = entry.Value, entry.Height, entry.Coinbase
	err = st.NoteFunding(hex.EncodeToString(c[:]), extra)
	if errors.Is(err, pstbrecords.ErrUnknownRecord) {
		return false, nil
	}
	return true, err
}

// One lock per funding outpoint. Two sweep requests for the same funding
// must not each spend a stateful position: the second one reuses the
// saved release signature.
var pstbFundingLocks sync.Map

func lockPSTBFunding(txid string, vout uint32) func() {
	m, _ := pstbFundingLocks.LoadOrStore(fmt.Sprintf("%s:%d", txid, vout), new(sync.Mutex))
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func execCreatePSTBSweep(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	// createpstbsweep inputs signer anchor ( options ). There are no
	// outputs to pick: the signed T0 already holds the one output.
	if len(params) < 3 {
		return nil, -8, "createpstbsweep: inputs, signer and funding reference are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.PSTBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createpstbsweep: PSTB is not scheduled on this network"
	}
	var opts struct {
		Offline   bool `json:"offline"`
		Stateless bool `json:"stateless"`
	}
	if len(params) > 3 && string(params[3]) != "null" {
		if err := decodeSignerOptions(params[3], &opts); err != nil {
			return nil, -8, "createpstbsweep: bad options object"
		}
	}
	var req sweepSigner
	if len(params) > 4 || decodeSignerOptions(params[1], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := pstbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createpstbsweep: " + msg
	}
	ref, c, pq, root, entry, err := resolveFunding(paths, net, params[2])
	if err != nil {
		return nil, -8, err.Error()
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec, ok := st.Get(hex.EncodeToString(c[:]))
	if !ok {
		return nil, -4, "createpstbsweep: record is not in this wallet"
	}
	if rec.PQKey != hex.EncodeToString(pq[:]) {
		return nil, -8, "pq_key differs from the saved record"
	}
	base, err := hex.DecodeString(rec.Base)
	if err != nil {
		return nil, -4, "invalid saved base"
	}
	saved, err := wire.DeserializeTx(base)
	if err != nil || saved.HasWitness() || !bytes.Equal(saved.SerializeForHash(), base) {
		return nil, -4, "invalid saved base"
	}
	// The sweep is the saved T0 plus the commitment input. Nothing in T0
	// can change: the record holds its exact bytes.
	n := len(coins)
	if len(saved.Vin) != n || len(saved.Vout) != 1 || saved.Version != 2 || saved.LockTime != uint32(consensus.PSTBActivationHeight(net)-1) {
		return nil, -8, "signed transaction mismatch: cannot change the legacy inputs"
	}
	for i, cn := range coins {
		if saved.Vin[i].PrevHash != cn.prev || saved.Vin[i].PrevIdx != cn.vout || saved.Vin[i].Sequence != pstb.LegacySequence {
			return nil, -8, "signed transaction mismatch: cannot change the legacy inputs"
		}
	}
	if pstb.Record(consensus.GenesisWire(net), pstb.SignedID(saved)) != c {
		return nil, -4, "saved template does not match the record"
	}
	tx := saved
	delay := consensus.PSTBDelay(net)
	prev, err := decodeRPCPrevHashHex(ref.Txid)
	if err != nil {
		return nil, -8, err.Error()
	}
	_, prevouts, err := legacySigningPlan(tx, coins, nil)
	if err != nil {
		return nil, -8, err.Error()
	}
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: prev, PrevIdx: *ref.Vout, Sequence: uint32(delay)})
	flags := consensus.ScriptVerifyPSTB | consensus.ScriptVerifyP2MR | consensus.ScriptVerifyWitness
	if err := consensus.CheckTransactionFlags(tx, true, flags); err != nil {
		return nil, -8, err.Error()
	}
	recoveryCost, err := checkRecovery(tx)
	if err != nil {
		return nil, -8, err.Error()
	}
	height := paths.Utxo.TipHeight() + 1
	first := consensus.PSTBFundingMaturity(net, entry.Height, entry.Coinbase)
	if height < first {
		if !opts.Offline {
			return nil, -8, fmt.Sprintf("record immature until height %d", first)
		}
		height = first
	}
	view := consensus.UtxoPrevOutView{Source: paths.Utxo}
	if err := consensus.CheckTxInputsAtHeight(tx, view, height, net); err != nil {
		return nil, -8, err.Error()
	}
	spent := append(legacySpent(coins), pstb.SpentOutput{Value: entry.Value, PkScript: entry.PkScript, Height: entry.Height})
	var fee int64
	for _, sp := range spent {
		fee += sp.Value
	}
	for _, o := range tx.Vout {
		fee -= o.Value
	}
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	tx.Vin[n].Witness = [][]byte{frame, pstb.FundingBody(c, pq), {pstb.Control}}
	genesis := consensus.GenesisWire(net)
	ctx := pstb.Context{Genesis: genesis, Height: height, CommitHeight: consensus.PSTBCommitHeight(net), ActivationHeight: consensus.PSTBActivationHeight(net), Delay: delay}
	digest, err := pstb.ReleaseDigest(ctx, tx, spent)
	if err != nil {
		return nil, -8, err.Error()
	}
	if req.Prepare {
		if req.Payment != "" {
			return nil, -8, "unexpected signature during preparation"
		}
		return map[string]any{"complete": false, "prevouts": prevouts, "genesis_wire": hex.EncodeToString(genesis[:]), "funding": ref, "funding_koinu": entry.Value, "funding_script": hex.EncodeToString(entry.PkScript), "complete_base": hex.EncodeToString(tx.SerializeForHash()), "payment_digest": hex.EncodeToString(digest[:]), "stateless_cost": recoveryCost, "matures_at": first}, 0, ""
	}
	var sig []byte
	reused := false
	if req.Payment != "" {
		sig, err = hex.DecodeString(req.Payment)
	} else {
		// Every check that can fail before the signature has passed. Hold
		// the funding lock until the signature is saved.
		defer lockPSTBFunding(ref.Txid, *ref.Vout)()
		// The release digest covers the complete sweep, including this
		// funding outpoint and its value, but not the height. A saved
		// signature for the same digest is still valid: send it again
		// rather than use a new stateful position.
		if saved, ok := st.Get(rec.C); ok {
			for _, f := range saved.Fundings {
				if !f.Same(ref.Txid, *ref.Vout) || f.ReleaseSignature == "" {
					continue
				}
				old, e := hex.DecodeString(f.ReleaseSignature)
				if e == nil && len(old) > 0 && (!opts.Stateless || old[0] == shrincs.StatelessIndicator) && shrincs.Verify(pq[:], old, digest) {
					sig, reused = old, true
				}
			}
		}
		if !reused {
			addr := chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(root))
			_, _, signer, code, msg := pstbMigrationKey(paths, net, addr)
			if code != 0 {
				return nil, code, msg
			}
			if opts.Stateless {
				signer.State = nil
			} else if signer.State != nil && signer.State.Remaining() == 0 {
				// Refuse before signing. Never fall back silently.
				return nil, -8, `createpstbsweep: the stateful migration key has no signing positions left, use {"stateless":true}`
			}
			sig, err = signer.Sign(digest)
		}
	}
	if err != nil || len(sig) == 0 {
		return nil, -4, fmt.Sprintf("SHRINCS signing failed: %v", err)
	}
	mode := "stateful"
	if sig[0] == shrincs.StatelessIndicator {
		mode = "stateless"
	} else if opts.Stateless {
		return nil, -8, "stateless signature requested"
	}
	if !shrincs.Verify(pq[:], sig, digest) {
		return nil, -4, "createpstbsweep: SHRINCS signature does not verify"
	}
	tx.Vin[n].Witness[0] = sig
	// Save the signature and the sweep txid before any later check, so a
	// retry sends the same bytes and never uses another position.
	txid := txidToRPC(tx.TxHash())
	note := pstbrecords.Funding{SweepTxid: txid}
	if req.Payment == "" {
		note.ReleaseSignature = hex.EncodeToString(sig)
	}
	var warning string
	if _, err := pstbNoteFunding(paths, c, ref, entry, note); err != nil {
		warning = "could not save the release signature: " + err.Error()
	}
	env := consensus.PSTBEnv{Height: height}
	if err := consensus.VerifyScriptFlagsEnv(tx, view, flags, net, &env); err != nil {
		return nil, -8, "sweep verification: " + err.Error()
	}
	q, rest, err := pstb.SweepCost(tx, sig)
	if err != nil {
		return nil, -8, "createpstbsweep: " + err.Error()
	}
	rawTx, err := tx.Serialize()
	if err != nil {
		return nil, -4, err.Error()
	}
	res := map[string]interface{}{
		"complete": true, "stateless_cost": recoveryCost, "matures_at": first, "hex": hex.EncodeToString(rawTx), "fee_koinu": fee,
		"txid":             txid,
		"record":           rec.C,
		"funding":          fmt.Sprintf("%s:%d", ref.Txid, *ref.Vout),
		"refund_at":        refundHeight(net, entry),
		"signature":        mode,
		"reused_signature": reused,
		"cost":             q + rest,
		"signature_size":   len(sig),
		"vsize":            consensus.TxPolicySize(tx),
	}
	if warning != "" {
		res["warning"] = warning
	}
	return res, 0, ""
}

func execGetPSTBInfo(chainName string, j HeaderJournal) (interface{}, int, string) {
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	var tip int64 = -1
	if j != nil {
		if t, err := j.TipHeight(); err == nil {
			tip = t
		}
	}
	res := map[string]interface{}{
		"commit_active_next_block": consensus.PSTBCommitActive(tip+1, net),
		"active_next_block":        consensus.PSTBActive(tip+1, net),
		"refund_delay":             pstb.RefundDelay(consensus.PSTBDelay(net)),
		"leaf_version":             "d6",
		"delay":                    consensus.PSTBDelay(net),
		"node_pstb":                chain.PSTBRelayEnabled(net),
		"service_bit":              25,
		"costs": map[string]interface{}{
			"shrincs_stateful":  p2mr.CostSHRINCSStateful,
			"shrincs_stateless": p2mr.CostSHRINCSStateless,
		},
	}
	h := consensus.PSTBActivationHeight(net)
	if h == consensus.NoActivationHeight {
		res["status"] = "unscheduled"
		res["height"] = nil
		res["commit_height"] = nil
	} else {
		res["height"] = h
		res["commit_height"] = consensus.PSTBCommitHeight(net)
		if tip+1 >= h {
			res["status"] = "active"
		} else if consensus.PSTBCommitActive(tip+1, net) {
			res["status"] = "preparing"
		} else {
			res["status"] = "scheduled"
		}
	}
	return res, 0, ""
}

// consensusFlagsForNext returns the PSTB flag when the block at height
// enforces DIP-PSTB (for payout checks in mining RPCs).
func consensusFlagsForNext(height int64, net chain.Network) consensus.ScriptVerifyFlags {
	if consensus.PSTBActive(height, net) {
		return consensus.ScriptVerifyPSTB
	}
	return 0
}
