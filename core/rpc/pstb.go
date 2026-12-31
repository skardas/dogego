// SPDX-License-Identifier: MIT

package rpc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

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

// DIP-PSTB v3 wallet RPCs. The record approves only the migration key.
// The sweep picks the recipient and the fee at release:
//
//	createpstbrecord inputs signer migration_address [label]
//	getpstbanchor {txid,vout,record[,refund_address]}
//	createpstbrefund anchor fee_koinu [signer]
//	createpstbsweep inputs outputs signer anchor [options]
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
	if req.MigrationKey != "" {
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
		pq, root, _, code, msg = pstbMigrationKey(paths, net, addr)
		if code != 0 {
			return nil, code, msg
		}
	}
	if !consensus.PSTBCommitActive(paths.Utxo.TipHeight(), net) {
		return nil, -8, "PSTB funding requires a confirmed preparation block"
	}
	if req.Funding <= 0 || req.Funding > consensus.MaxMoney {
		return nil, -8, "positive funding_koinu required"
	}
	keys := make([][]byte, len(coins))
	for i, c := range coins {
		keys[i] = c.pubkey
	}
	birth := coins[0].entry.Height
	if birth <= 0 || birth > int64(^uint32(0)) {
		return nil, -8, "unknown first coin height"
	}
	genesis := consensus.GenesisWire(net)
	a := pstb.Outpoint(coins[0].prev, coins[0].vout)
	sorted, list := pstb.KeyList(keys)
	if len(req.Outputs) > 0 && string(req.Outputs) != "null" {
		return nil, -8, "PSTB v3 picks the payment at release: pass the outputs to createpstbsweep"
	}
	if req.LockTime != 0 || req.Replaceable != nil {
		return nil, -8, "PSTB fixes locktime and input sequences"
	}
	// Lock each old signature to H_S even if an external signer takes
	// both RPC rounds across the mandatory activation boundary.
	tx := &wire.Tx{Version: 2, LockTime: uint32(consensus.PSTBActivationHeight(net) - 1)}
	for _, cn := range coins {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: cn.prev, PrevIdx: cn.vout, Sequence: pstb.LegacySequence(tx.LockTime)})
	}
	delay := consensus.PSTBDelay(net)
	refund, err := pstbRefundRoot(net, req.RefundAddress)
	if err != nil {
		return nil, -8, err.Error()
	}
	var refundDelay int64
	if refund != nil {
		if _, _, err := refundSigner(paths, *refund, req.RefundKey); err != nil {
			return nil, -8, err.Error()
		}
		if minimum := minimumRefundFunding(paths, delay); req.Funding < minimum {
			return nil, -8, fmt.Sprintf("refundable funding requires at least %d koinu for a standard return at the current fee floor", minimum)
		}
		refundDelay = pstb.RefundDelay(delay)
	} else if req.RefundKey != "" {
		return nil, -8, "refund_pubkey requires refund_address"
	}
	m, err := pstb.AuthorizationMessage(genesis, root, req.Funding, delay, tx, legacySpent(coins), keys)
	if err != nil {
		return nil, -8, err.Error()
	}
	m = pstb.BindRefund(m, refund)
	// Legacy input i signs output i with SINGLE|ANYONECANPAY.
	for range tx.Vin {
		tx.Vout = append(tx.Vout, wire.TxOut{PkScript: pstb.AuthorizationScript(m)})
	}
	if err := consensus.CheckTransactionFlags(tx, true, consensus.ScriptVerifyPSTB); err != nil {
		return nil, -8, err.Error()
	}
	value := req.Funding
	for _, cn := range coins {
		if cn.entry.Value < 0 || cn.entry.Value > consensus.MaxMoney-value {
			return nil, -8, "input value out of range"
		}
		value += cn.entry.Value
	}
	plan, err := recoveryPlan(tx, req)
	if err != nil {
		return nil, -8, err.Error()
	}
	hashes, prev, err := legacySigningPlan(tx, coins, req.Signatures)
	if err != nil {
		return nil, -8, err.Error()
	}
	if req.Signatures == nil {
		return map[string]any{"complete": false, "sweep_height": consensus.PSTBActivationHeight(net), "locktime": tx.LockTime, "refund_address": req.RefundAddress, "refund_delay": refundDelay, "message": hex.EncodeToString(m[:]), "genesis_wire": hex.EncodeToString(genesis[:]),
			"migration_root": hex.EncodeToString(root[:]), "pq_key": hex.EncodeToString(pq[:]), "first_outpoint": hex.EncodeToString(a), "birth": birth, "list_k": hex.EncodeToString(list),
			"available_koinu": value, "funding_koinu": req.Funding, "delay": delay, "unsigned_tx": hex.EncodeToString(tx.SerializeForHash()), "ecdsa_digests": hashes, "prevouts": prev, "recovery": plan}, 0, ""
	}
	x := pstb.SignedID(tx)
	c := pstb.Record(m, x)
	// The legacy scripts are now final. The eventual funding outpoint has
	// fixed size, so the wallet can check fallback weight before publication.
	if err := addRecoverySize(plan, tx, pstb.FundingBody(c, delay, refund)); err != nil {
		return nil, -8, err.Error()
	}
	keyHex := make([]string, len(sorted))
	for i, k := range sorted {
		keyHex[i] = hex.EncodeToString(k)
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec := pstbrecords.Record{Funding: req.Funding, RefundAddress: req.RefundAddress,
		C: hex.EncodeToString(c[:]), M: hex.EncodeToString(m[:]), Base: hex.EncodeToString(tx.SerializeForHash()),
		MigrationRoot: hex.EncodeToString(root[:]), PQKey: hex.EncodeToString(pq[:]),
		FirstTxid: txidToRPC(coins[0].prev), FirstVout: coins[0].vout, Birth: birth, Keys: keyHex, Label: label,
	}
	// Save the signed base before the record is handed to a publisher.
	if err := st.Put(rec); err != nil {
		return nil, -4, "createpstbrecord: cannot save the signed base: " + err.Error()
	}
	return map[string]interface{}{
		"complete": true, "recovery": plan, "sweep_height": consensus.PSTBActivationHeight(net), "locktime": tx.LockTime,
		"record": rec.C, "refund_address": req.RefundAddress, "refund_delay": refundDelay,
		"funding_koinu": req.Funding, "available_koinu": value, "funding_address": chain.WitnessAddressFromScript(net, pstb.FundingScript(c, delay, refund)),
		"scriptPubKey":   hex.EncodeToString(pstb.FundingScript(c, delay, refund)),
		"message":        rec.M,
		"template_txid":  txidToRPC(x),
		"migration_root": rec.MigrationRoot,
		"first_input":    map[string]interface{}{"txid": rec.FirstTxid, "vout": rec.FirstVout},
		"birth":          birth,
		"keys":           keyHex,
		"delay":          consensus.PSTBDelay(net),
	}, 0, ""
}
func legacySpent(coins []pstbLegacyCoin) []pstb.SpentOutput {
	spent := make([]pstb.SpentOutput, len(coins))
	for i, cn := range coins {
		spent[i] = pstb.SpentOutput{Value: cn.entry.Value, Height: cn.entry.Height, PkScript: cn.entry.PkScript}
	}
	return spent
}

type fundingRef struct {
	RefundAddress string  `json:"refund_address,omitempty"`
	Txid          string  `json:"txid"`
	Vout          *uint32 `json:"vout"`
	Record        string  `json:"record"`
}

func resolveFunding(paths *DataPaths, net chain.Network, raw json.RawMessage) (ref fundingRef, c [32]byte, entry store.UtxoEntry, err error) {
	if paths == nil || paths.Utxo == nil || decodeSignerOptions(raw, &ref) != nil || ref.Vout == nil {
		return ref, c, entry, fmt.Errorf("expected {txid,vout,record} and a UTXO view")
	}
	x, e := hex.DecodeString(ref.Record)
	if e != nil || len(x) != 32 {
		return ref, c, entry, fmt.Errorf("invalid record digest")
	}
	copy(c[:], x)
	ref.Txid = strings.ToLower(ref.Txid)
	if _, err = decodeRPCPrevHashHex(ref.Txid); err != nil {
		return
	}
	refund, e := pstbRefundRoot(net, ref.RefundAddress)
	if e != nil {
		return ref, c, entry, e
	}
	entry, ok := paths.Utxo.Lookup(ref.Txid, *ref.Vout)
	if !ok || entry.Value <= 0 || !consensus.PSTBCommitActive(entry.Height, net) || !bytes.Equal(entry.PkScript, pstb.FundingScript(c, consensus.PSTBDelay(net), refund)) {
		err = fmt.Errorf("missing, spent or mismatched PSTB funding output")
	}
	return
}

func execGetPSTBAnchor(chainName string, paths *DataPaths, params []json.RawMessage) (interface{}, int, string) {
	net, err := networkFromRPCChainName(chainName)
	if err != nil || len(params) != 1 {
		return nil, -8, "expected {txid,vout,record}"
	}
	ref, _, entry, err := resolveFunding(paths, net, params[0])
	if err != nil {
		return nil, -8, err.Error()
	}
	var at any
	if ref.RefundAddress != "" {
		at = refundHeight(net, entry)
	}
	return map[string]any{"refund_at": at, "anchor": ref, "height": entry.Height, "funding_koinu": entry.Value, "csv_height": entry.Height + consensus.PSTBDelay(net), "matures_at": consensus.PSTBFundingMaturity(net, entry.Height, entry.Coinbase)}, 0, ""
}

func execCreatePSTBSweep(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 4 {
		return nil, -8, "createpstbsweep: inputs, outputs, signer and funding reference are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.PSTBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createpstbsweep: PSTB is not scheduled on this network"
	}
	var opts struct {
		Offline     bool   `json:"offline"`
		Stateless   bool   `json:"stateless"`
		LockTime    uint32 `json:"locktime"`
		Replaceable *bool  `json:"replaceable"`
	}
	if len(params) > 4 && string(params[4]) != "null" {
		if err := decodeSignerOptions(params[4], &opts); err != nil {
			return nil, -8, "createpstbsweep: bad options object"
		}
	}
	var req sweepSigner
	if len(params) > 5 || decodeSignerOptions(params[2], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := pstbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createpstbsweep: " + msg
	}
	ref, c, entry, err := resolveFunding(paths, net, params[3])
	if err != nil {
		return nil, -8, err.Error()
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec, ok := st.Get(hex.EncodeToString(c[:]))
	if !ok {
		return nil, -4, "createpstbsweep: record is not in this wallet (missing signed base)"
	}
	refund, err := pstbRefundRoot(net, ref.RefundAddress)
	if err != nil || !strings.EqualFold(rec.RefundAddress, ref.RefundAddress) {
		return nil, -8, "refund address differs from signed plan"
	}
	if entry.Value != rec.Funding {
		return nil, -8, "funding amount mismatch"
	}
	if rec.FirstTxid != txidToRPC(coins[0].prev) || rec.FirstVout != coins[0].vout {
		return nil, -8, fmt.Sprintf("createpstbsweep: input 0 must be the record's first coin %s:%d", rec.FirstTxid, rec.FirstVout)
	}
	base, err := hex.DecodeString(rec.Base)
	if err != nil {
		return nil, -4, "invalid saved base"
	}
	saved, err := wire.DeserializeTx(base)
	if err != nil || saved.HasWitness() || !bytes.Equal(saved.SerializeForHash(), base) {
		return nil, -4, "invalid saved base"
	}
	var pq [pstb.PQKeySize]byte
	pqb, e := hex.DecodeString(rec.PQKey)
	if e != nil || len(pqb) != len(pq) {
		return nil, -4, "invalid saved migration key"
	}
	copy(pq[:], pqb)
	// Outputs via the createrawtransaction builder.
	outs, code, msg := parseCreateOutputsParam(params[1])
	if code != 0 {
		return nil, code, "createpstbsweep: " + msg
	}
	tx, code, msg := buildPSTBTx(chainName, paths, coins, outs, opts.LockTime, opts.Replaceable)
	if code != 0 {
		return nil, code, msg
	}
	if len(tx.Vin) != len(saved.Vin) {
		return nil, -8, "signed transaction mismatch: input count"
	}
	// Reconstruct the scheduled lock independently of the saved bytes.
	tx.LockTime = uint32(consensus.PSTBActivationHeight(net) - 1)
	for i := range tx.Vin {
		tx.Vin[i].Sequence = pstb.LegacySequence(tx.LockTime)
		tx.Vin[i].Script = saved.Vin[i].Script
	}
	n := len(coins)
	if len(saved.Vout) != n {
		return nil, -4, "invalid saved outputs"
	}
	// The signed authorization outputs come first. The new payments follow.
	tx.Vout = append(append([]wire.TxOut{}, saved.Vout...), tx.Vout...)
	t0 := *tx
	t0.Vout = t0.Vout[:n]
	if !bytes.Equal(t0.SerializeForHash(), base) {
		return nil, -8, "signed transaction mismatch: cannot change the legacy inputs"
	}
	delay := consensus.PSTBDelay(net)
	prev, err := decodeRPCPrevHashHex(ref.Txid)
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
	tx.Vin[n].Witness = [][]byte{pq[:], frame, pstb.FundingBody(c, delay, refund), {pstb.Control}}
	root, err := pstb.MigrationRoot(pq)
	if err != nil || rec.MigrationRoot != hex.EncodeToString(root[:]) {
		return nil, -4, "invalid migration key"
	}
	genesis := consensus.GenesisWire(net)
	ctx := pstb.Context{Genesis: genesis, Height: height, CommitHeight: consensus.PSTBCommitHeight(net), ActivationHeight: consensus.PSTBActivationHeight(net), Delay: delay}
	digest, err := pstb.ReleaseDigest(ctx, tx, spent)
	if err != nil {
		return nil, -8, err.Error()
	}
	// Recheck persisted signatures before consuming a signer position.
	unsigned := *tx
	unsigned.Vin = append([]wire.TxIn(nil), tx.Vin[:n]...)
	unsigned.Vout = append([]wire.TxOut(nil), tx.Vout[:n]...)
	ders := make([]string, n)
	for i, in := range unsigned.Vin {
		ders[i] = hex.EncodeToString(in.Script[1:in.Script[0]])
	}
	if _, _, err = legacySigningPlan(&unsigned, coins, ders); err != nil || !bytes.Equal(unsigned.SerializeForHash(), base) {
		return nil, -8, "invalid stored signatures"
	}
	if req.Prepare {
		if req.Payment != "" {
			return nil, -8, "unexpected signature during preparation"
		}
		_, prev, err := legacySigningPlan(tx, coins, nil)
		if err != nil {
			return nil, -8, err.Error()
		}
		return map[string]any{"complete": false, "signed_base": rec.Base, "prevouts": prev, "genesis_wire": hex.EncodeToString(genesis[:]), "funding": ref, "funding_koinu": entry.Value, "funding_script": hex.EncodeToString(entry.PkScript), "complete_base": hex.EncodeToString(tx.SerializeForHash()), "payment_digest": hex.EncodeToString(digest[:]), "stateless_cost": recoveryCost, "matures_at": first}, 0, ""
	}
	var sig []byte
	if req.Payment != "" {
		sig, err = hex.DecodeString(req.Payment)
	} else {
		addr := chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(root))
		_, _, signer, code, msg := pstbMigrationKey(paths, net, addr)
		if code != 0 {
			return nil, code, msg
		}
		if opts.Stateless {
			signer.State = nil
		}
		sig, err = signer.Sign(digest)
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
	tx.Vin[n].Witness[1] = sig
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
	return map[string]interface{}{
		"complete": true, "stateless_cost": recoveryCost, "matures_at": first, "hex": hex.EncodeToString(rawTx), "fee_koinu": fee,
		"txid":           txidToRPC(tx.TxHash()),
		"record":         rec.C,
		"signature":      mode,
		"cost":           q + rest,
		"signature_size": len(sig),
		"vsize":          consensus.TxPolicySize(tx),
	}, 0, ""
}

func execListPSTBRecords(paths *DataPaths) (interface{}, int, string) {
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	out := []interface{}{}
	for _, r := range st.All() {
		out = append(out, map[string]interface{}{
			"record": r.C, "refund_address": r.RefundAddress, "funding_koinu": r.Funding, "migration_root": r.MigrationRoot,
			"first_input": map[string]interface{}{"txid": r.FirstTxid, "vout": r.FirstVout},
			"birth":       r.Birth, "keys": r.Keys, "label": r.Label,
		})
	}
	return out, 0, ""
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
		"version": 3, "commit_active_next_block": consensus.PSTBCommitActive(tip+1, net),
		"refund_delay": pstb.RefundDelay(consensus.PSTBDelay(net)), "leaf_version": "d6", "active_next_block": consensus.PSTBActive(tip+1, net),
		"delay":       consensus.PSTBDelay(net),
		"node_pstb":   chain.PSTBRelayEnabled(net),
		"service_bit": 25,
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
