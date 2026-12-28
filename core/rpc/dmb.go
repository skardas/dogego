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
	"dogego/consensus/dmb"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/musig2"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/dmbrecords"
	"dogego/wire"
)

// DIP-DMB wallet RPCs:
//
//	createdmbrecord inputs signer migration_address [label]
//	getdmbproof carrier_txid [selector]
//	createdmbsweep inputs outputs signer proof [options]
//	listdmbrecords
//	getdmbinfo

func dmbRecordStore(paths *DataPaths) (*dmbrecords.Store, error) {
	if paths == nil || paths.ChainDataDir == "" {
		return nil, fmt.Errorf("dmb records: no chain data directory")
	}
	return dmbrecords.Open(paths.ChainDataDir)
}

type dmbInputRef struct {
	Txid string `json:"txid"`
	Vout uint32 `json:"vout"`
}

// dmbLegacyCoin is one P2PKH coin with its original public key.
type dmbLegacyCoin struct {
	prev  [32]byte
	vout  uint32
	entry store.UtxoEntry

	pubkey []byte
}

func dmbResolveCoins(paths *DataPaths, rawInputs json.RawMessage, public []string) ([]dmbLegacyCoin, int, string) {
	var refs []dmbInputRef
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
	coins := make([]dmbLegacyCoin, len(refs))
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
		coins[i] = dmbLegacyCoin{prev: prev, vout: r.Vout, entry: e, pubkey: pub}
	}
	return coins, 0, ""
}

func dmbMigrationKey(paths *DataPaths, net chain.Network, addr string) (pq [dmb.PQKeySize]byte, root [32]byte, signer *p2mr.SHRINCSSigner, code int, msg string) {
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
	if !ok || len(sg.PublicKey()) != dmb.PQKeySize {
		return pq, root, nil, -4, "migration key is not a SHRINCS key"
	}
	copy(pq[:], sg.PublicKey())
	root, err = dmb.MigrationRoot(pq)
	if err != nil || root != r {
		return pq, root, nil, -4, "migration key does not match its address"
	}
	return pq, root, sg, 0, ""
}

func execCreateDMBRecord(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 3 {
		return nil, -8, "createdmbrecord: inputs, signer and migration_address are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.DMBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createdmbrecord: DMB is not scheduled on this network"
	}
	var req recordSigner
	if len(params) > 4 || decodeSignerOptions(params[1], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := dmbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createdmbrecord: " + msg
	}
	var addr string
	if err := json.Unmarshal(params[2], &addr); err != nil {
		return nil, -8, "createdmbrecord: migration_address must be a string"
	}
	label := ""
	if len(params) > 3 {
		_ = json.Unmarshal(params[3], &label)
	}
	plan, err := recoveryPlan(chainName, coins, req)
	if err != nil {
		return nil, -8, err.Error()
	}
	var pq [dmb.PQKeySize]byte
	var root [32]byte
	if req.MigrationKey != "" {
		pk, e := hex.DecodeString(req.MigrationKey)
		if e != nil || len(pk) != len(pq) {
			return nil, -8, "bad migration public key"
		}
		copy(pq[:], pk)
		root, err = dmb.MigrationRoot(pq)
		spk, e := chain.P2MRScriptFromAddress(net, addr)
		if err != nil || e != nil || !bytes.Equal(spk, p2mr.ScriptPubKey(root)) {
			return nil, -8, "migration key does not match address"
		}
	} else {
		pq, root, _, code, msg = dmbMigrationKey(paths, net, addr)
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
	a := dmb.Outpoint(coins[0].prev, coins[0].vout)
	m := dmb.AuthorizationMessage(genesis, root, a, uint32(birth), keys)
	sorted, list := dmb.KeyList(keys)
	if req.Approval == "" {
		signers, e := dmb.SignerKeys(keys)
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
	var s [dmb.JointSigSize]byte
	raw, err := hex.DecodeString(req.Approval)
	if err != nil || len(raw) != len(s) {
		return nil, -8, "expected 64-byte joint signature"
	}
	copy(s[:], raw)
	if err := dmb.VerifyJoint(keys, m, s); err != nil {
		return nil, -4, "createdmbrecord: joint signature does not verify: " + err.Error()
	}
	c := dmb.Record(m, s)

	keyHex := make([]string, len(sorted))
	for i, k := range sorted {
		keyHex[i] = hex.EncodeToString(k)
	}
	st, err := dmbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec := dmbrecords.Record{
		C: hex.EncodeToString(c[:]), M: hex.EncodeToString(m[:]), S: hex.EncodeToString(s[:]),
		MigrationRoot: hex.EncodeToString(root[:]), PQKey: hex.EncodeToString(pq[:]),
		FirstTxid: txidToRPC(coins[0].prev), FirstVout: coins[0].vout, Birth: birth, Keys: keyHex, Label: label,
	}
	// Back up S before the record is handed to a publisher.
	if err := st.Put(rec); err != nil {
		return nil, -4, "createdmbrecord: cannot save the joint signature: " + err.Error()
	}
	data := append([]byte(dmb.RecordTag), c[:]...)
	return map[string]interface{}{
		"complete": true, "recovery": plan,
		"record":          rec.C,
		"data":            hex.EncodeToString(data),
		"scriptPubKey":    hex.EncodeToString(dmb.RecordScript(c)),
		"message":         rec.M,
		"joint_signature": rec.S,
		"migration_root":  rec.MigrationRoot,
		"first_input":     map[string]interface{}{"txid": rec.FirstTxid, "vout": rec.FirstVout},
		"birth":           birth,
		"keys":            keyHex,
		"delay":           consensus.DMBDelay(net),
	}, 0, ""
}

func execGetDMBProof(chainName string, paths *DataPaths, ix *store.TxIndex, raw *store.RawBlockStore, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 1 {
		return nil, -8, "getdmbproof: carrier txid required"
	}
	if ix == nil || raw == nil || j == nil {
		return nil, -18, "getdmbproof: transaction index and raw blocks are required"
	}
	var id string
	if err := json.Unmarshal(params[0], &id); err != nil {
		return nil, -8, "getdmbproof: txid must be a string"
	}
	id = strings.ToLower(strings.TrimSpace(id))
	blockLE, _, err := ix.Lookup(id)
	if err != nil {
		return nil, -5, "getdmbproof: transaction is not in a block"
	}
	payload, err := raw.Get(blockLE)
	if err != nil || len(payload) < 80 {
		return nil, -5, "getdmbproof: block payload missing"
	}
	height, err := j.HeightByDisplayHash(txidToRPC(blockLE))
	if err != nil {
		return nil, -5, "getdmbproof: block is not on the active chain"
	}
	txs, err := wire.ParseBlockTxs(payload)
	if err != nil {
		return nil, -8, "getdmbproof: " + err.Error()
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
		return nil, -5, "getdmbproof: transaction not found in its block"
	}
	carrier := txs[pos]
	vout, c, err := selectRecord(carrier, params)
	if err != nil {
		return nil, -8, err.Error()
	}
	proof := dmb.Proof{Height: uint32(height), Position: uint32(pos), Vout: uint32(vout), Carrier: carrier.SerializeForHash(), Branch: dmb.BranchFor(ids, pos)}
	if dmb.AnchorRoot(proof) != wire.BlockMerkleRoot(txs) {
		return nil, -1, "getdmbproof: internal error: branch does not match the block"
	}
	return map[string]interface{}{
		"record":         hex.EncodeToString(c[:]),
		"height":         height,
		"position":       pos,
		"vout":           vout,
		"depth":          len(proof.Branch),
		"proof":          hex.EncodeToString(dmb.EncodeProof(proof)),
		"stateless_fits": len(dmb.EncodeProof(proof)) <= maxStatelessProof,
		"proof_size":     len(dmb.EncodeProof(proof)),
		"matures_at":     dmbFirstQualifying(networkFromChainName(chainName), height),
	}, 0, ""
}

func dmbFirstQualifying(net chain.Network, h int64) int64 {
	first := h + consensus.DMBDelay(net)
	if hd := consensus.DMBActivationHeight(net); hd != consensus.NoActivationHeight && hd > first {
		first = hd
	}
	return first
}

// parseDMBProof decodes a proof produced by getdmbproof.
func parseDMBProof(b []byte) (dmb.Proof, error) {
	var p dmb.Proof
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
	if depth > dmb.MaxDepth || len(b)-off != 32*depth {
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

func execCreateDMBSweep(chainName string, paths *DataPaths, j HeaderJournal, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 4 {
		return nil, -8, "createdmbsweep: inputs, outputs, signer and proof are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.DMBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createdmbsweep: DMB is not scheduled on this network"
	}
	var opts struct {
		Offline     bool   `json:"offline"`
		Stateless   bool   `json:"stateless"`
		LockTime    uint32 `json:"locktime"`
		Replaceable *bool  `json:"replaceable"`
	}
	if len(params) > 4 && string(params[4]) != "null" {
		if err := decodeSignerOptions(params[4], &opts); err != nil {
			return nil, -8, "createdmbsweep: bad options object"
		}
	}
	var req sweepSigner
	if len(params) > 5 || decodeSignerOptions(params[2], &req) != nil {
		return nil, -8, "public signer object required, never send private keys"
	}
	coins, code, msg := dmbResolveCoins(paths, params[0], req.PublicKeys)
	if code != 0 {
		return nil, code, "createdmbsweep: " + msg
	}
	var proofHex string
	if err := json.Unmarshal(params[3], &proofHex); err != nil {
		return nil, -8, "createdmbsweep: proof must be a hex string"
	}
	pb, err := hex.DecodeString(strings.TrimSpace(proofHex))
	if err != nil {
		return nil, -8, "createdmbsweep: proof is not hex"
	}
	if len(pb) > maxStatelessProof {
		return nil, -8, "proof too large for stateless recovery"
	}
	proof, err := parseDMBProof(pb)
	if err != nil {
		return nil, -8, "createdmbsweep: " + err.Error()
	}
	carrier, err := wire.DeserializeTx(proof.Carrier)
	if err != nil || uint64(proof.Vout) >= uint64(len(carrier.Vout)) {
		return nil, -8, "createdmbsweep: bad carrier in proof"
	}
	c, ok := dmb.ParseRecordScript(carrier.Vout[proof.Vout].PkScript)
	if !ok {
		return nil, -8, "createdmbsweep: proof output is not a DMBU record"
	}
	// Check the proof against the local chain before a stateful SHRINCS
	// position is spent on a sweep that cannot verify.
	if j == nil {
		return nil, -4, "createdmbsweep: header chain unavailable"
	}
	h80, err := j.ReadHeaderAt(int64(proof.Height))
	if err != nil || len(h80) != 80 {
		return nil, -8, fmt.Sprintf("createdmbsweep: proof height %d is not on the local chain", proof.Height)
	}
	var mr [32]byte
	copy(mr[:], h80[36:68])
	if dmb.AnchorRoot(proof) != mr {
		return nil, -8, fmt.Sprintf("createdmbsweep: proof does not match the block at height %d", proof.Height)
	}
	st, err := dmbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	rec, ok := st.Get(hex.EncodeToString(c[:]))
	if !ok {
		return nil, -4, "createdmbsweep: record is not in this wallet (createdmbrecord saves S)"
	}
	if rec.FirstTxid != txidToRPC(coins[0].prev) || rec.FirstVout != coins[0].vout {
		return nil, -8, fmt.Sprintf("createdmbsweep: input 0 must be the record's first coin %s:%d", rec.FirstTxid, rec.FirstVout)
	}
	var s [dmb.JointSigSize]byte
	sb, e := hex.DecodeString(rec.S)
	if e != nil || len(sb) != len(s) {
		return nil, -4, "invalid saved approval"
	}
	copy(s[:], sb)
	var pq [dmb.PQKeySize]byte
	pqb, e := hex.DecodeString(rec.PQKey)
	if e != nil || len(pqb) != len(pq) {
		return nil, -4, "invalid saved migration key"
	}
	copy(pq[:], pqb)
	// Outputs via the createrawtransaction builder.
	outs, code, msg := parseCreateOutputsParam(params[1])
	if code != 0 {
		return nil, code, "createdmbsweep: " + msg
	}
	tx, code, msg := buildDMBTx(chainName, coins, outs, opts.LockTime, opts.Replaceable)
	if code != 0 {
		return nil, code, msg
	}
	flags := consensus.ScriptVerifyDMB | consensus.ScriptVerifyP2MR | consensus.ScriptVerifyWitness
	if err := consensus.CheckTransactionFlags(tx, true, flags); err != nil {
		return nil, -8, err.Error()
	}
	recoveryCost, err := checkRecovery(tx, len(pb))
	if err != nil {
		return nil, -8, err.Error()
	}
	height := paths.Utxo.TipHeight() + 1
	first := dmbFirstQualifying(net, int64(proof.Height))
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
	spent := make([]dmb.SpentOutput, len(coins))
	for i, cn := range coins {
		spent[i] = dmb.SpentOutput{Value: cn.entry.Value, PkScript: cn.entry.PkScript}
	}
	prefix := dmb.BuildPrefix(pq, proof, s)
	// Check canonical framing before requesting a signature or advancing any counter.
	frame := make([]byte, len(prefix)+shrincs.StatelessSignatureSize)
	copy(frame, prefix)
	frame[len(prefix)] = shrincs.StatelessIndicator
	framed, err := dmb.ParseWitness(frame)
	if err != nil || !bytes.Equal(framed.Prefix, prefix) || !bytes.Equal(pb, dmb.EncodeProof(proof)) {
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
	root, err := dmb.MigrationRoot(pq)
	if err != nil || rec.MigrationRoot != hex.EncodeToString(root[:]) {
		return nil, -4, "invalid migration root"
	}
	m := dmb.AuthorizationMessage(genesis, root, dmb.Outpoint(coins[0].prev, coins[0].vout), uint32(birth), keys)
	if rec.M != hex.EncodeToString(m[:]) || dmb.Record(m, s) != c || rec.C != hex.EncodeToString(c[:]) || dmb.VerifyJoint(keys, m, s) != nil {
		return nil, -8, "invalid record, approval or key set"
	}
	digest := dmb.PaymentDigest(genesis, tx, spent, prefix)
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
		_, _, signer, code, msg := dmbMigrationKey(paths, net, addr)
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
		return nil, -4, "createdmbsweep: SHRINCS signature does not verify"
	}
	tx.Vin[0].Witness = [][]byte{append(append([]byte(nil), prefix...), sig...)}
	if len(tx.Vin[0].Witness[0]) > dmb.MaxItemSize {
		return nil, -8, fmt.Sprintf("createdmbsweep: DMS2 item is %d bytes (max %d)", len(tx.Vin[0].Witness[0]), dmb.MaxItemSize)
	}
	env := consensus.DMBEnv{Height: height, Journal: j}
	if err := consensus.VerifyScriptFlagsEnv(tx, view, flags, net, &env); err != nil {
		return nil, -8, "sweep verification: " + err.Error()
	}
	q, rest, err := dmb.SweepCost(tx, sig)
	if err != nil {
		return nil, -8, "createdmbsweep: " + err.Error()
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

func execListDMBRecords(paths *DataPaths) (interface{}, int, string) {
	st, err := dmbRecordStore(paths)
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

func execGetDMBInfo(chainName string, j HeaderJournal) (interface{}, int, string) {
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
		"active_next_block": consensus.DMBActive(tip+1, net),
		"delay":             consensus.DMBDelay(net),
		"node_dmb":          chain.DMBRelayEnabled(net),
		"service_bit":       24,
		"costs": map[string]interface{}{
			"joint_fixed":       dmb.CostJointFixed,
			"joint_per_input":   dmb.CostJointPerInput,
			"shrincs_stateful":  p2mr.CostSHRINCSStateful,
			"shrincs_stateless": p2mr.CostSHRINCSStateless,
		},
	}
	h := consensus.DMBActivationHeight(net)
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

// consensusFlagsForNext returns the DMB flag when the block at height
// enforces DIP-DMB (for payout checks in mining RPCs).
func consensusFlagsForNext(height int64, net chain.Network) consensus.ScriptVerifyFlags {
	if consensus.DMBActive(height, net) {
		return consensus.ScriptVerifyDMB
	}
	return 0
}
