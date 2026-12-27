// SPDX-License-Identifier: MIT

package rpc

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/dmb"
	"dogego/consensus/p2mr"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/dmbrecords"
	"dogego/wire"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// DIP-DMB wallet RPCs:
//
//	createdmbrecord inputs privkeys migration_address [label]
//	getdmbproof carrier_txid ["blockhash"]
//	createdmbsweep inputs outputs privkeys proof [options]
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

// dmbLegacyCoin is one P2PKH coin with the key that controls it.
type dmbLegacyCoin struct {
	prev   [32]byte
	vout   uint32
	entry  store.UtxoEntry
	priv   *secp256k1.PrivateKey
	pubkey []byte
}

func dmbResolveCoins(paths *DataPaths, net chain.Network, rawInputs json.RawMessage, rawKeys json.RawMessage) ([]dmbLegacyCoin, int, string) {
	var refs []dmbInputRef
	if err := json.Unmarshal(rawInputs, &refs); err != nil || len(refs) == 0 {
		return nil, -8, "inputs must be a non-empty array of {txid,vout}"
	}
	var wifs []string
	if err := json.Unmarshal(rawKeys, &wifs); err != nil || len(wifs) == 0 {
		return nil, -8, "privkeys must be a non-empty array of WIF strings"
	}
	p, err := chain.ParamsFor(net)
	if err != nil {
		return nil, -8, err.Error()
	}
	keys, err := decodeWIFPrivKeys(wifs, p.PrivKeyWIFVersion)
	if err != nil {
		return nil, -5, err.Error()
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
		priv, compressed, ok := findPrivForP2PKH(keys, p2pkhPubKeyHash160(e.PkScript))
		if !ok {
			return nil, -5, "no private key for input " + k
		}
		pub := priv.PubKey().SerializeUncompressed()
		if compressed {
			pub = priv.PubKey().SerializeCompressed()
		}
		coins[i] = dmbLegacyCoin{prev: prev, vout: r.Vout, entry: e, priv: priv, pubkey: pub}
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
		return nil, -8, "createdmbrecord: inputs, privkeys and migration_address are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.DMBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createdmbrecord: DMB is not scheduled on this network"
	}
	coins, code, msg := dmbResolveCoins(paths, net, params[0], params[1])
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
	pq, root, _, code, msg := dmbMigrationKey(paths, net, addr)
	if code != 0 {
		return nil, code, "createdmbrecord: " + msg
	}
	keys := make([][]byte, len(coins))
	secretSet := map[[33]byte][32]byte{}
	for i, c := range coins {
		keys[i] = c.pubkey
		var sk [32]byte
		copy(sk[:], c.priv.Serialize())
		secretSet[[33]byte(c.priv.PubKey().SerializeCompressed())] = sk
	}
	secrets := make([][32]byte, 0, len(secretSet))
	for _, sk := range secretSet {
		secrets = append(secrets, sk)
	}
	birth := coins[0].entry.Height
	genesis := consensus.GenesisWire(net)
	m := dmb.AuthorizationMessage(genesis, root, dmb.Outpoint(coins[0].prev, coins[0].vout), uint32(birth), keys)
	s, err := dmb.JointSign(secrets, m, rand.Reader)
	if err != nil {
		return nil, -4, "createdmbrecord: MuSig2 signing failed: " + err.Error()
	}
	if err := dmb.VerifyJoint(keys, m, s); err != nil {
		return nil, -4, "createdmbrecord: joint signature does not verify: " + err.Error()
	}
	c := dmb.Record(m, s)
	sorted, _ := dmb.KeyList(keys)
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
	vout := -1
	var c [32]byte
	for i, o := range carrier.Vout {
		if rc, ok := dmb.ParseRecordScript(o.PkScript); ok {
			vout, c = i, rc
			break
		}
	}
	if vout < 0 {
		return nil, -8, "getdmbproof: transaction has no DMBU record output"
	}
	proof := dmb.Proof{Height: uint32(height), Position: uint32(pos), Vout: uint32(vout), Carrier: carrier.SerializeForHash(), Branch: dmb.BranchFor(ids, pos)}
	if dmb.AnchorRoot(proof) != wire.BlockMerkleRoot(txs) {
		return nil, -1, "getdmbproof: internal error: branch does not match the block"
	}
	return map[string]interface{}{
		"record":     hex.EncodeToString(c[:]),
		"height":     height,
		"position":   pos,
		"vout":       vout,
		"depth":      len(proof.Branch),
		"proof":      hex.EncodeToString(dmb.EncodeProof(proof)),
		"proof_size": len(dmb.EncodeProof(proof)),
		"matures_at": dmbFirstQualifying(networkFromChainName(chainName), height),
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
		return nil, -8, "createdmbsweep: inputs, outputs, privkeys and proof are required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.DMBActivationHeight(net) == consensus.NoActivationHeight {
		return nil, -8, "createdmbsweep: DMB is not scheduled on this network"
	}
	var opts struct {
		Stateless   bool   `json:"stateless"`
		LockTime    uint32 `json:"locktime"`
		Replaceable *bool  `json:"replaceable"`
	}
	if len(params) > 4 && string(params[4]) != "null" {
		if err := json.Unmarshal(params[4], &opts); err != nil {
			return nil, -8, "createdmbsweep: bad options object"
		}
	}
	coins, code, msg := dmbResolveCoins(paths, net, params[0], params[2])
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
	proof, err := parseDMBProof(pb)
	if err != nil {
		return nil, -8, "createdmbsweep: " + err.Error()
	}
	carrier, err := wire.DeserializeTx(proof.Carrier)
	if err != nil || int(proof.Vout) >= len(carrier.Vout) {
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
	sb, _ := hex.DecodeString(rec.S)
	copy(s[:], sb)
	pqb, _ := hex.DecodeString(rec.PQKey)
	var pq [dmb.PQKeySize]byte
	copy(pq[:], pqb)
	addr := chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(mustHex32(rec.MigrationRoot)))
	_, _, signer, code, msg := dmbMigrationKey(paths, net, addr)
	if code != 0 {
		return nil, code, "createdmbsweep: " + msg
	}
	if signer.PublicKey() == nil || hex.EncodeToString(signer.PublicKey()) != rec.PQKey {
		return nil, -4, "createdmbsweep: migration key mismatch"
	}
	// Outputs via the createrawtransaction builder.
	outs, code, msg := parseCreateOutputsParam(params[1])
	if code != 0 {
		return nil, code, "createdmbsweep: " + msg
	}
	rawInputs := make([]json.RawMessage, len(coins))
	for i, cn := range coins {
		b, _ := json.Marshal(map[string]interface{}{"txid": txidToRPC(cn.prev), "vout": cn.vout})
		rawInputs[i] = b
	}
	repl := opts.Replaceable
	if repl == nil {
		t := true
		repl = &t
	}
	tx, code, msg := buildUnsignedTxFromRPC(chainName, rawInputs, outs, opts.LockTime, 2, repl)
	if code != 0 {
		return nil, code, "createdmbsweep: " + msg
	}
	if err := consensus.CheckDMBOutputs(tx, consensus.ScriptVerifyDMB); err != nil {
		return nil, -8, "createdmbsweep: new P2PKH outputs are forbidden under DMB"
	}
	spent := make([]dmb.SpentOutput, len(coins))
	for i, cn := range coins {
		spent[i] = dmb.SpentOutput{Value: cn.entry.Value, PkScript: cn.entry.PkScript}
	}
	prefix := dmb.BuildPrefix(pq, proof, s)
	digest := dmb.PaymentDigest(consensus.GenesisWire(net), tx, spent, prefix)
	var sig []byte
	mode := "stateful"
	if opts.Stateless || signer.State == nil {
		hedge := make([]byte, 16)
		if _, err = rand.Read(hedge); err == nil {
			sig, err = signer.Key.SignStateless(digest, hedge)
		}
		mode = "stateless"
	} else {
		// The stateful position is closed durably before signing.
		sig, err = signer.Sign(digest)
	}
	if err != nil {
		return nil, -4, "createdmbsweep: SHRINCS signing failed: " + err.Error()
	}
	if !shrincs.Verify(pq[:], sig, digest) {
		return nil, -4, "createdmbsweep: SHRINCS signature does not verify"
	}
	tx.Vin[0].Witness = [][]byte{append(append([]byte(nil), prefix...), sig...)}
	if len(tx.Vin[0].Witness[0]) > dmb.MaxItemSize {
		return nil, -8, fmt.Sprintf("createdmbsweep: DMS2 item is %d bytes (max %d)", len(tx.Vin[0].Witness[0]), dmb.MaxItemSize)
	}
	for i, cn := range coins {
		d, err := wire.CalcSignatureHashLegacy(cn.entry.PkScript, 1, tx, i)
		if err != nil {
			return nil, -4, "createdmbsweep: " + err.Error()
		}
		es := append(ecdsa.Sign(cn.priv, d[:]).Serialize(), 0x01)
		p1, _ := pushScriptData(es)
		p2, _ := pushScriptData(cn.pubkey)
		tx.Vin[i].Script = append(p1, p2...)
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
		"hex":       hex.EncodeToString(rawTx),
		"txid":      txidToRPC(tx.TxHash()),
		"record":    rec.C,
		"signature": mode,
		"cost":      q + rest,
		"item_size": len(tx.Vin[0].Witness[0]),
		"vsize":     consensus.TxPolicySize(tx),
	}, 0, ""
}

func mustHex32(s string) [32]byte {
	var o [32]byte
	b, _ := hex.DecodeString(s)
	copy(o[:], b)
	return o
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
