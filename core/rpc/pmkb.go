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
	"dogego/consensus/pmkb"
	"dogego/pqcrypto/musig2"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/pmkbrecords"
	"dogego/wire"
)

// DIP-PMKB wallet RPCs:
//
//	createpmkbrecord inputs signer migration_address [label]
//	getpmkbproof carrier_txid [selector]
//	createpmkbsweep inputs outputs signer proof [options]
//	listpmkbrecords
//	getpmkbinfo

func pmkbRecordStore(paths *DataPaths) (*pmkbrecords.Store, error) {
	if paths == nil || paths.ChainDataDir == "" {
		return nil, fmt.Errorf("pmkb records: no chain data directory")
	}
	return pmkbrecords.Open(paths.ChainDataDir)
}

type pmkbInputRef struct {
	Txid string `json:"txid"`
	Vout uint32 `json:"vout"`
}

// pmkbLegacyCoin is one P2PKH coin with its original public key.
type pmkbLegacyCoin struct {
	prev  [32]byte
	vout  uint32
	entry store.UtxoEntry

	pubkey []byte
}

func pmkbResolveCoins(paths *DataPaths, rawInputs json.RawMessage, public []string) ([]pmkbLegacyCoin, int, string) {
	var refs []pmkbInputRef
	if err := json.Unmarshal(rawInputs, &refs); err != nil || len(refs) == 0 {
		return nil, -8, "inputs must be a non-empty array of {txid,vout}"
	}
	keys := make(map[[20]byte][]byte)
	for _, x := range public {
		k, err := hex.DecodeString(x)
		if err != nil {
			return nil, -8, "bad public key hex"
		}
		if _, err = musig2.NormalizeLegacyKey(k); err != nil {
			return nil, -8, "invalid public key"
		}
		keys[pubkeyHash160(k)] = k
	}
	if paths == nil || paths.Utxo == nil {
		return nil, -18, "the UTXO set is not available"
	}
	coins := make([]pmkbLegacyCoin, len(refs))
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
		coins[i] = pmkbLegacyCoin{prev: prev, vout: r.Vout, entry: e, pubkey: pub}
	}
	return coins, 0, ""
}

func pmkbMigrationKey(paths *DataPaths, net chain.Network, addr string) (pq [pmkb.PQKeySize]byte, root [32]byte, signer *p2mr.SHRINCSSigner, code int, msg string) {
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
	if !ok || len(sg.PublicKey()) != pmkb.PQKeySize {
		return pq, root, nil, -4, "migration key is not a SHRINCS key"
	}
	copy(pq[:], sg.PublicKey())
	root, err = pmkb.MigrationRoot(pq)
	if err != nil || root != r {
		return pq, root, nil, -4, "migration key does not match its address"
	}
	return pq, root, sg, 0, ""
}

func execCreatePMKBRecord(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 3 {
		return nil, -8, "createpmkbrecord: inputs, signer and migration_address are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.PMKBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createpmkbrecord: PMKB is not scheduled on this network"
	}
	var req recordSigner
	if len(params) > 4 || decodeSignerOptions(params[1], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := pmkbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createpmkbrecord: " + msg
	}
	var addr string
	if err := json.Unmarshal(params[2], &addr); err != nil {
		return nil, -8, "createpmkbrecord: migration_address must be a string"
	}
	label := ""
	if len(params) > 3 {
		_ = json.Unmarshal(params[3], &label)
	}
	plan, err := recoveryPlan(chainName, coins, req)
	if err != nil {
		return nil, -8, err.Error()
	}
	var pq [pmkb.PQKeySize]byte
	var root [32]byte
	if req.MigrationKey != "" {
		pk, e := hex.DecodeString(req.MigrationKey)
		if e != nil || len(pk) != len(pq) {
			return nil, -8, "bad migration public key"
		}
		copy(pq[:], pk)
		root, err = pmkb.MigrationRoot(pq)
		spk, e := chain.P2MRScriptFromAddress(net, addr)
		if err != nil || e != nil || !bytes.Equal(spk, p2mr.ScriptPubKey(root)) {
			return nil, -8, "migration key does not match address"
		}
	} else {
		pq, root, _, code, msg = pmkbMigrationKey(paths, net, addr)
		if code != 0 {
			return nil, code, msg
		}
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
	a := pmkb.Outpoint(coins[0].prev, coins[0].vout)
	m := pmkb.AuthorizationMessage(genesis, root, a, uint32(birth), keys)
	sorted, list := pmkb.KeyList(keys)
	if req.Approval == "" {
		signers, e := pmkb.SignerKeys(keys)
		if e != nil {
			return nil, -8, e.Error()
		}
		var participants []string
		for _, k := range signers {
			participants = append(participants, hex.EncodeToString(k[:]))
		}
		return map[string]any{
			"complete": false, "message": hex.EncodeToString(m[:]), "genesis_wire": hex.EncodeToString(genesis[:]),
			"migration_root": hex.EncodeToString(root[:]), "pq_key": hex.EncodeToString(pq[:]),
			"anchor": hex.EncodeToString(a), "birth": birth, "list_k": hex.EncodeToString(list),
			"signers": participants, "recovery": plan,
		}, 0, ""
	}
	var s [pmkb.JointSigSize]byte
	raw, err := hex.DecodeString(req.Approval)
	if err != nil || len(raw) != len(s) {
		return nil, -8, "expected 64-byte joint signature"
	}
	copy(s[:], raw)
	if err := pmkb.VerifyJoint(keys, m, s); err != nil {
		return nil, -4, "createpmkbrecord: joint signature does not verify: " + err.Error()
	}
	c := pmkb.Record(m, s)

	keyHex := make([]string, len(sorted))
	for i, k := range sorted {
		keyHex[i] = hex.EncodeToString(k)
	}
	st, err := pmkbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec := pmkbrecords.Record{
		C: hex.EncodeToString(c[:]), M: hex.EncodeToString(m[:]), S: hex.EncodeToString(s[:]),
		MigrationRoot: hex.EncodeToString(root[:]), PQKey: hex.EncodeToString(pq[:]),
		FirstTxid: txidToRPC(coins[0].prev), FirstVout: coins[0].vout, Birth: birth, Keys: keyHex, Label: label,
	}
	// Back up S before the record is handed to a publisher.
	if err := st.Put(rec); err != nil {
		return nil, -4, "createpmkbrecord: cannot save the joint signature: " + err.Error()
	}
	data := append([]byte(pmkb.RecordTag), c[:]...)
	return map[string]interface{}{
		"complete": true, "recovery": plan,
		"record":          rec.C,
		"data":            hex.EncodeToString(data),
		"scriptPubKey":    hex.EncodeToString(pmkb.RecordScript(c)),
		"message":         rec.M,
		"joint_signature": rec.S,
		"migration_root":  rec.MigrationRoot,
		"first_input":     map[string]interface{}{"txid": rec.FirstTxid, "vout": rec.FirstVout},
		"birth":           birth,
		"keys":            keyHex,
		"delay":           consensus.PMKBDelay(net),
	}, 0, ""
}

func execGetPMKBProof(chainName string, paths *DataPaths, ix *store.TxIndex, raw *store.RawBlockStore, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 1 {
		return nil, -8, "getpmkbproof: carrier txid required"
	}
	if ix == nil || raw == nil || j == nil {
		return nil, -18, "getpmkbproof: transaction index and raw blocks are required"
	}
	var id string
	if err := json.Unmarshal(params[0], &id); err != nil {
		return nil, -8, "getpmkbproof: txid must be a string"
	}
	id = strings.ToLower(strings.TrimSpace(id))
	blockLE, _, err := ix.Lookup(id)
	if err != nil {
		return nil, -5, "getpmkbproof: transaction is not in a block"
	}
	payload, err := raw.Get(blockLE)
	if err != nil || len(payload) < 80 {
		return nil, -5, "getpmkbproof: block payload missing"
	}
	height, err := j.HeightByDisplayHash(txidToRPC(blockLE))
	if err != nil {
		return nil, -5, "getpmkbproof: block is not on the active chain"
	}
	txs, err := wire.ParseBlockTxs(payload)
	if err != nil {
		return nil, -8, "getpmkbproof: " + err.Error()
	}
	ids := make([][32]byte, len(txs))
	pos := -1
	for i, tx := range txs {
		ids[i] = tx.TxHash()
		if txidToRPC(ids[i]) == id {
			pos = i
		}
	}
	if pos < 0 {
		return nil, -5, "getpmkbproof: transaction not found in its block"
	}
	carrier := txs[pos]
	vout, c, err := selectRecord(carrier, params)
	if err != nil {
		return nil, -8, err.Error()
	}
	proof := pmkb.Proof{Height: uint32(height), Position: uint32(pos), Vout: uint32(vout), Carrier: carrier.SerializeForHash(), Branch: pmkb.BranchFor(ids, pos)}
	if pmkb.AnchorRoot(proof) != wire.BlockMerkleRoot(txs) {
		return nil, -1, "getpmkbproof: internal error: branch does not match the block"
	}
	return map[string]interface{}{
		"record":         hex.EncodeToString(c[:]),
		"height":         height,
		"position":       pos,
		"vout":           vout,
		"depth":          len(proof.Branch),
		"proof":          hex.EncodeToString(pmkb.EncodeProof(proof)),
		"stateless_fits": len(pmkb.EncodeProof(proof)) <= maxStatelessProof,
		"proof_size":     len(pmkb.EncodeProof(proof)),
		"matures_at":     pmkbFirstQualifying(networkFromChainName(chainName), height),
	}, 0, ""
}

func pmkbFirstQualifying(net chain.Network, h int64) int64 {
	first := h + consensus.PMKBDelay(net)
	if hd := consensus.PMKBActivationHeight(net); hd != consensus.NoActivationHeight && hd > first {
		first = hd
	}
	return first
}

// parsePMKBProof decodes a proof produced by getpmkbproof.
func parsePMKBProof(b []byte) (pmkb.Proof, error) {
	var p pmkb.Proof
	if len(b) < 13 {
		return p, fmt.Errorf("proof too short")
	}
	le := func(o int) uint32 { return uint32(b[o]) | uint32(b[o+1])<<8 | uint32(b[o+2])<<16 | uint32(b[o+3])<<24 }
	p.Height, p.Position, p.Vout = le(0), le(4), le(8)
	off := 12
	r := bytes.NewReader(b[off:])
	n, err := wire.ReadCompactSize(r)
	if err != nil {
		return p, err
	}
	off += len(b[off:]) - r.Len()
	if uint64(len(b)-off) < n {
		return p, fmt.Errorf("truncated carrier")
	}
	p.Carrier = b[off : off+int(n)]
	off += int(n)
	if off >= len(b) {
		return p, fmt.Errorf("missing branch depth")
	}
	depth := int(b[off])
	off++
	if depth > pmkb.MaxDepth || len(b)-off != 32*depth {
		return p, fmt.Errorf("bad branch")
	}
	for i := 0; i < depth; i++ {
		var s [32]byte
		copy(s[:], b[off:off+32])
		p.Branch = append(p.Branch, s)
		off += 32
	}
	return p, nil
}

func execCreatePMKBSweep(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 4 {
		return nil, -8, "createpmkbsweep: inputs, outputs, signer and proof are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.PMKBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createpmkbsweep: PMKB is not scheduled on this network"
	}
	var opts struct {
		Offline     bool   `json:"offline"`
		Stateless   bool   `json:"stateless"`
		LockTime    uint32 `json:"locktime"`
		Replaceable *bool  `json:"replaceable"`
	}
	if len(params) > 4 && string(params[4]) != "null" {
		if err := decodeSignerOptions(params[4], &opts); err != nil {
			return nil, -8, "createpmkbsweep: bad options object"
		}
	}
	var req sweepSigner
	if len(params) > 5 || decodeSignerOptions(params[2], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := pmkbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createpmkbsweep: " + msg
	}
	var proofHex string
	if err := json.Unmarshal(params[3], &proofHex); err != nil {
		return nil, -8, "createpmkbsweep: proof must be a hex string"
	}
	pb, err := hex.DecodeString(strings.TrimSpace(proofHex))
	if err != nil {
		return nil, -8, "createpmkbsweep: proof is not hex"
	}
	if len(pb) > maxStatelessProof {
		return nil, -8, "proof too large for stateless recovery"
	}
	proof, err := parsePMKBProof(pb)
	if err != nil {
		return nil, -8, "createpmkbsweep: " + err.Error()
	}
	carrier, err := wire.DeserializeTx(proof.Carrier)
	if err != nil || uint64(proof.Vout) >= uint64(len(carrier.Vout)) {
		return nil, -8, "createpmkbsweep: bad carrier in proof"
	}
	c, ok := pmkb.ParseRecordScript(carrier.Vout[proof.Vout].PkScript)
	if !ok {
		return nil, -8, "createpmkbsweep: proof output is not a PMKB record"
	}
	// Check the proof against the local chain before a stateful SHRINCS
	// position is spent on a sweep that cannot verify.
	if j == nil {
		return nil, -4, "createpmkbsweep: header chain unavailable"
	}
	h80, err := j.ReadHeaderAt(int64(proof.Height))
	if err != nil || len(h80) != 80 {
		return nil, -8, fmt.Sprintf("createpmkbsweep: proof height %d is not on the local chain", proof.Height)
	}
	var mr [32]byte
	copy(mr[:], h80[36:68])
	if pmkb.AnchorRoot(proof) != mr {
		return nil, -8, fmt.Sprintf("createpmkbsweep: proof does not match the block at height %d", proof.Height)
	}
	st, err := pmkbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec, ok := st.Get(hex.EncodeToString(c[:]))
	if !ok {
		return nil, -4, "createpmkbsweep: record is not in this wallet (createpmkbrecord saves S)"
	}
	if rec.FirstTxid != txidToRPC(coins[0].prev) || rec.FirstVout != coins[0].vout {
		return nil, -8, fmt.Sprintf("createpmkbsweep: input 0 must be the record's first coin %s:%d", rec.FirstTxid, rec.FirstVout)
	}
	var s [pmkb.JointSigSize]byte
	sb, e := hex.DecodeString(rec.S)
	if e != nil || len(sb) != len(s) {
		return nil, -4, "invalid saved approval"
	}
	copy(s[:], sb)
	var pq [pmkb.PQKeySize]byte
	pqb, e := hex.DecodeString(rec.PQKey)
	if e != nil || len(pqb) != len(pq) {
		return nil, -4, "invalid saved migration key"
	}
	copy(pq[:], pqb)
	// Outputs via the createrawtransaction builder.
	outs, code, msg := parseCreateOutputsParam(params[1])
	if code != 0 {
		return nil, code, "createpmkbsweep: " + msg
	}
	tx, code, msg := buildPMKBTx(chainName, coins, outs, opts.LockTime, opts.Replaceable)
	if code != 0 {
		return nil, code, msg
	}
	flags := consensus.ScriptVerifyPMKB | consensus.ScriptVerifyP2MR | consensus.ScriptVerifyWitness
	if err := consensus.CheckTransactionFlags(tx, true, flags); err != nil {
		return nil, -8, err.Error()
	}
	recoveryCost, err := checkRecovery(tx, len(pb))
	if err != nil {
		return nil, -8, err.Error()
	}
	height := paths.Utxo.TipHeight() + 1
	first := pmkbFirstQualifying(net, int64(proof.Height))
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
	if tx.LockTime != 0 {
		mtp, err := tipMedianTimePast(j)
		if err != nil || !consensus.IsFinalTx(tx, height, mtp) {
			return nil, -8, "non-final sweep"
		}
	}
	spent := make([]pmkb.SpentOutput, len(coins))
	for i, cn := range coins {
		spent[i] = pmkb.SpentOutput{Value: cn.entry.Value, PkScript: cn.entry.PkScript}
	}
	prefix := pmkb.BuildPrefix(pq, proof, s)
	// Check canonical framing before requesting a signature or advancing any counter.
	frame := make([]byte, len(prefix)+shrincs.StatelessSignatureSize)
	copy(frame, prefix)
	frame[len(prefix)] = shrincs.StatelessIndicator
	framed, err := pmkb.ParseWitness(frame)
	if err != nil || !bytes.Equal(framed.Prefix, prefix) || !bytes.Equal(pb, pmkb.EncodeProof(proof)) {
		return nil, -8, "invalid or non-canonical witness proof"
	}
	genesis := consensus.GenesisWire(net)
	birth := coins[0].entry.Height
	if birth <= 0 || birth != rec.Birth || birth >= int64(proof.Height) {
		return nil, -8, "invalid anchor birth"
	}
	keys := make([][]byte, len(coins))
	for i, cn := range coins {
		keys[i] = cn.pubkey
	}
	root, err := pmkb.MigrationRoot(pq)
	if err != nil || rec.MigrationRoot != hex.EncodeToString(root[:]) {
		return nil, -4, "invalid migration root"
	}
	m := pmkb.AuthorizationMessage(genesis, root, pmkb.Outpoint(coins[0].prev, coins[0].vout), uint32(birth), keys)
	if rec.M != hex.EncodeToString(m[:]) || pmkb.Record(m, s) != c || rec.C != hex.EncodeToString(c[:]) || pmkb.VerifyJoint(keys, m, s) != nil {
		return nil, -8, "invalid record, approval or key set"
	}
	digest := pmkb.PaymentDigest(genesis, tx, spent, prefix)
	hashes, prev, err := legacySigningPlan(tx, coins, req.Signatures)
	if err != nil {
		return nil, -8, err.Error()
	}
	if req.Signatures == nil {
		if req.Payment != "" {
			return nil, -8, "missing ECDSA signatures"
		}
		return map[string]any{
			"complete": false, "unsigned_tx": hex.EncodeToString(tx.SerializeForHash()), "prevouts": prev,
			"genesis_wire": hex.EncodeToString(genesis[:]), "prefix": hex.EncodeToString(prefix),
			"payment_digest": hex.EncodeToString(digest[:]), "ecdsa_digests": hashes,
			"stateless_cost": recoveryCost, "matures_at": first,
		}, 0, ""
	}
	var sig []byte
	if req.Payment != "" {
		sig, err = hex.DecodeString(req.Payment)
	} else {
		addr := chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(root))
		_, _, signer, code, msg := pmkbMigrationKey(paths, net, addr)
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
		return nil, -4, "createpmkbsweep: SHRINCS signature does not verify"
	}
	tx.Vin[0].Witness = [][]byte{append(append([]byte(nil), prefix...), sig...)}
	if len(tx.Vin[0].Witness[0]) > pmkb.MaxItemSize {
		return nil, -8, fmt.Sprintf("createpmkbsweep: PMKB item is %d bytes (max %d)", len(tx.Vin[0].Witness[0]), pmkb.MaxItemSize)
	}
	env := consensus.PMKBEnv{Height: height, Journal: j}
	if err := consensus.VerifyScriptFlagsEnv(tx, view, flags, net, &env); err != nil {
		return nil, -8, "sweep verification: " + err.Error()
	}
	q, rest, err := pmkb.SweepCost(tx, sig)
	if err != nil {
		return nil, -8, "createpmkbsweep: " + err.Error()
	}
	rawTx, err := tx.Serialize()
	if err != nil {
		return nil, -4, err.Error()
	}
	return map[string]interface{}{
		"complete": true, "stateless_cost": recoveryCost, "matures_at": first, "hex": hex.EncodeToString(rawTx),
		"txid":      txidToRPC(tx.TxHash()),
		"record":    rec.C,
		"signature": mode,
		"cost":      q + rest,
		"item_size": len(tx.Vin[0].Witness[0]),
		"vsize":     consensus.TxPolicySize(tx),
	}, 0, ""
}

func execListPMKBRecords(paths *DataPaths) (interface{}, int, string) {
	st, err := pmkbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	out := []interface{}{}
	for _, r := range st.All() {
		out = append(out, map[string]interface{}{
			"record": r.C, "joint_signature": r.S, "migration_root": r.MigrationRoot,
			"first_input": map[string]interface{}{"txid": r.FirstTxid, "vout": r.FirstVout},
			"birth":       r.Birth, "keys": r.Keys, "label": r.Label,
		})
	}
	return out, 0, ""
}

func execGetPMKBInfo(chainName string, j HeaderJournal) (interface{}, int, string) {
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
		"active_next_block": consensus.PMKBActive(tip+1, net),
		"delay":             consensus.PMKBDelay(net),
		"node_pmkb":         chain.PMKBRelayEnabled(net),
		"service_bit":       24,
		"costs": map[string]interface{}{
			"joint_fixed":       pmkb.CostJointFixed,
			"joint_per_input":   pmkb.CostJointPerInput,
			"shrincs_stateful":  p2mr.CostSHRINCSStateful,
			"shrincs_stateless": p2mr.CostSHRINCSStateless,
		},
	}
	h := consensus.PMKBActivationHeight(net)
	if h == consensus.NoActivationHeight {
		res["status"] = "unscheduled"
		res["height"] = nil
	} else {
		res["height"] = h
		if tip+1 >= h {
			res["status"] = "active"
		} else {
			res["status"] = "scheduled"
		}
	}
	return res, 0, ""
}

// consensusFlagsForNext returns the PMKB flag when the block at height
// enforces DIP-PMKB (for payout checks in mining RPCs).
func consensusFlagsForNext(height int64, net chain.Network) consensus.ScriptVerifyFlags {
	if consensus.PMKBActive(height, net) {
		return consensus.ScriptVerifyPMKB
	}
	return 0
}
