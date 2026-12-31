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
	"dogego/wallet/p2mrkeys"
	"dogego/wire"
)

// DIP-P2MR wallet RPCs:
//
//	getnewp2mraddress ( "policy" stateful "label" )
//	listp2mraddresses
//	signp2mrtransaction "hex" ( [{"txid","vout","scriptPubKey","amount"},...] )
//	getp2mrinfo
//	setp2mrseed ( "mnemonic" "passphrase" {"account":n,"gap":n,"rescan":bool} )  (p2mr_seed.go)

func p2mrStore(paths *DataPaths) (*p2mrkeys.Store, error) {
	if paths == nil || paths.ChainDataDir == "" {
		return nil, fmt.Errorf("P2MR wallet requires a chain data directory")
	}
	return p2mrkeys.Open(paths.ChainDataDir)
}

// p2mrWalletHasRoot reports whether the P2MR keystore signs for spk.
func p2mrWalletHasRoot(paths *DataPaths, spk []byte) bool {
	root, ok := p2mr.ParseScriptPubKey(spk)
	if !ok || paths == nil || paths.ChainDataDir == "" {
		return false
	}
	s, err := p2mrStore(paths)
	if err != nil {
		return false
	}
	_, ok = s.Lookup(root)
	return ok
}

func p2mrEntryJSON(net chain.Network, s *p2mrkeys.Store, e *p2mrkeys.Entry) (map[string]interface{}, error) {
	rootB, err := hex.DecodeString(e.Root)
	if err != nil || len(rootB) != 32 {
		return nil, fmt.Errorf("bad stored root")
	}
	var root [32]byte
	copy(root[:], rootB)
	spk := p2mr.ScriptPubKey(root)
	pks, err := s.PublicKeys(e)
	if err != nil {
		return nil, err
	}
	keys := make([]interface{}, len(pks))
	for i, pk := range pks {
		k := map[string]interface{}{
			"suite":  fmt.Sprintf("0x%02x", e.Keys[i].Suite),
			"pubkey": hex.EncodeToString(pk),
		}
		if e.Keys[i].Suite == p2mr.SuiteSHRINCS && e.Stateful {
			k["next_position"] = e.Keys[i].Next
		}
		keys[i] = k
	}
	out := map[string]interface{}{
		"address":      chain.WitnessAddressFromScript(net, spk),
		"policy":       e.Policy,
		"root":         e.Root,
		"leaf_body":    e.Body,
		"scriptPubKey": hex.EncodeToString(spk),
		"keys":         keys,
		"stateful":     e.Stateful,
	}
	if e.Label != "" {
		out["label"] = e.Label
	}
	if e.SeedPath != "" {
		out["purpose"] = e.Purpose
		out["seed_path"] = e.SeedPath
	}
	return out, nil
}

func p2mrWalletActive(net chain.Network, paths *DataPaths) bool {
	// Require a validated activation block, even when the next block could enforce P2MR.
	return paths != nil && paths.Utxo != nil && consensus.P2MRActivationHeight(net) != consensus.NoActivationHeight &&
		consensus.P2MRActive(paths.Utxo.TipHeight(), net)
}

// A raw transaction or PSBT may have been constructed outside this wallet.
func prematureP2MRPayment(net chain.Network, paths *DataPaths, tx *wire.Tx) bool {
	return !p2mrWalletActive(net, paths) && consensus.HasP2MROutput(tx)
}

func execGetNewP2MRAddress(chainName string, paths *DataPaths, params []json.RawMessage) (interface{}, int, string) {
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if consensus.P2MRActivationHeight(net) == consensus.NoActivationHeight {
		// An address for an unactivated program would receive coins that
		// anyone can spend.
		return nil, -8, "getnewp2mraddress: P2MR is not scheduled on this network"
	}
	if !p2mrWalletActive(net, paths) {
		return nil, -8, "getnewp2mraddress: P2MR is not active yet"
	}
	policy := "D"
	stateful := false
	label := ""
	if len(params) > 0 && string(params[0]) != "null" {
		if err := json.Unmarshal(params[0], &policy); err != nil {
			return nil, -8, "getnewp2mraddress: policy must be a string (A, B, C or D)"
		}
		policy = strings.ToUpper(strings.TrimSpace(policy))
	}
	if len(params) > 1 && string(params[1]) != "null" {
		if err := json.Unmarshal(params[1], &stateful); err != nil {
			return nil, -8, "getnewp2mraddress: stateful must be a boolean"
		}
	}
	if len(params) > 2 && string(params[2]) != "null" {
		if err := json.Unmarshal(params[2], &label); err != nil {
			return nil, -8, "getnewp2mraddress: label must be a string"
		}
	}
	if stateful && policy != "B" && policy != "D" {
		return nil, -8, "getnewp2mraddress: stateful signing needs a SHRINCS policy (B or D)"
	}
	s, err := p2mrStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	e, err := s.New(policy, stateful, label)
	if err != nil {
		return nil, -8, "getnewp2mraddress: " + err.Error()
	}
	res, err := p2mrEntryJSON(net, s, e)
	if err != nil {
		return nil, -4, err.Error()
	}
	return res, 0, ""
}

func execListP2MRAddresses(chainName string, paths *DataPaths) (interface{}, int, string) {
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	s, err := p2mrStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	out := []interface{}{}
	for _, e := range s.Entries() {
		e := e
		row, err := p2mrEntryJSON(net, s, &e)
		if err != nil {
			return nil, -4, err.Error()
		}
		out = append(out, row)
	}
	return out, 0, ""
}

type p2mrPrevOut struct {
	Txid         string          `json:"txid"`
	Vout         uint32          `json:"vout"`
	ScriptPubKey string          `json:"scriptPubKey"`
	Amount       json.RawMessage `json:"amount"`
}

func execSignP2MRTransaction(chainName string, paths *DataPaths, params []json.RawMessage) (interface{}, int, string) {
	if len(params) < 1 {
		return nil, -8, "signp2mrtransaction: hex string required"
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	if !p2mrWalletActive(net, paths) {
		return nil, -8, "signp2mrtransaction: P2MR is not active yet"
	}
	var opts struct {
		Stateless bool `json:"stateless"`
	}
	if len(params) > 3 || (len(params) == 3 && decodeSignerOptions(params[2], &opts) != nil) {
		return nil, -8, "invalid signing options"
	}
	var hexStr string
	if err := json.Unmarshal(params[0], &hexStr); err != nil {
		return nil, -8, "signp2mrtransaction: bad hex string"
	}
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, -22, "signp2mrtransaction: invalid transaction hex"
	}
	tx, err := wire.DeserializeTx(raw)
	if err != nil {
		return nil, -22, "signp2mrtransaction: TX decode failed: " + err.Error()
	}
	given := map[string]p2mr.SpentOutput{}
	if len(params) > 1 && string(params[1]) != "null" {
		var prev []p2mrPrevOut
		if err := json.Unmarshal(params[1], &prev); err != nil {
			return nil, -8, "signp2mrtransaction: prevtxs must be an array of {txid,vout,scriptPubKey,amount}"
		}
		for _, p := range prev {
			spk, err := hex.DecodeString(p.ScriptPubKey)
			if err != nil {
				return nil, -8, "signp2mrtransaction: bad scriptPubKey hex"
			}
			v, err := outputAmountKoinu(p.Amount)
			if err != nil {
				return nil, -8, "signp2mrtransaction: " + err.Error()
			}
			if v < 0 || v > consensus.MaxMoney {
				return nil, -8, "amount outside MoneyRange"
			}
			k := fmt.Sprintf("%s:%d", strings.ToLower(p.Txid), p.Vout)
			if _, ok := given[k]; ok {
				return nil, -8, "duplicate previous output"
			}
			given[k] = p2mr.SpentOutput{Value: v, PkScript: spk}
		}
	}
	// The spend digest commits to every spent amount and script, so every
	// input's previous output must be known.
	spent := make([]p2mr.SpentOutput, len(tx.Vin))
	for i, in := range tx.Vin {
		id := txidToRPC(in.PrevHash)
		if so, ok := given[fmt.Sprintf("%s:%d", id, in.PrevIdx)]; ok {
			if paths != nil && paths.Utxo != nil {
				if e, found := paths.Utxo.Lookup(id, in.PrevIdx); found && (e.Value != so.Value || !bytes.Equal(e.PkScript, so.PkScript)) {
					return nil, -8, "previous output contradicts UTXO set"
				}
			}
			spent[i] = so
			continue
		}
		if paths != nil && paths.Utxo != nil {
			if e, ok := paths.Utxo.Lookup(id, in.PrevIdx); ok {
				spent[i] = p2mr.SpentOutput{Value: e.Value, PkScript: append([]byte(nil), e.PkScript...)}
				continue
			}
		}
		return nil, -8, fmt.Sprintf("signp2mrtransaction: previous output %s:%d unknown (pass it in prevtxs)", id, in.PrevIdx)
	}
	s, err := p2mrStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	cache, err := p2mr.NewSigHashCache(tx, spent)
	if err != nil {
		return nil, -8, "signp2mrtransaction: " + err.Error()
	}
	genesis := consensus.GenesisWire(net)
	complete := true
	var errs []interface{}
	signed := 0
	for i := range tx.Vin {
		root, ok := p2mr.ParseScriptPubKey(spent[i].PkScript)
		if !ok {
			continue
		}
		e, ok := s.Lookup(root)
		if !ok {
			complete = false
			errs = append(errs, map[string]interface{}{"vin": i, "error": "no P2MR key for this output"})
			continue
		}
		loadSigners := s.Signers
		if opts.Stateless {
			loadSigners = s.StatelessSigners
		}
		signers, err := loadSigners(e)
		if err != nil {
			return nil, -4, err.Error()
		}
		w, err := p2mr.SignInput(tx, i, cache, genesis, signers)
		if err != nil {
			complete = false
			errs = append(errs, map[string]interface{}{"vin": i, "error": err.Error()})
			continue
		}
		tx.Vin[i].Witness = w
		tx.Vin[i].Script = nil
		if _, err := p2mr.VerifyInput(p2mr.InputContext{Tx: tx, Index: i, Cache: cache, Genesis: genesis}, root); err != nil {
			return nil, -4, fmt.Sprintf("P2MR signature self-check failed for input %d: %v", i, err)
		}
		signed++
	}
	ser, err := tx.Serialize()
	if err != nil {
		return nil, -4, err.Error()
	}
	res := map[string]interface{}{
		"hex":      hex.EncodeToString(ser),
		"complete": complete,
		"signed":   signed,
	}
	if len(errs) > 0 {
		res["errors"] = errs
	}
	return res, 0, ""
}

func execGetP2MRInfo(chainName string, j HeaderJournal) (interface{}, int, string) {
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	h := consensus.P2MRActivationHeight(net)
	var tip int64 = -1
	if j != nil {
		if t, err := j.TipHeight(); err == nil {
			tip = t
		}
	}
	res := map[string]interface{}{
		"active_next_block": consensus.P2MRActive(tip+1, net),
		"leaf_version":      fmt.Sprintf("0x%02x", p2mr.LeafVersion),
		"limits": map[string]interface{}{
			"input": p2mr.MaxInputCost,
			"tx":    p2mr.MaxTxCost,
			"block": p2mr.MaxBlockCost,
		},
		"costs": map[string]interface{}{
			"p521":              p2mr.CostP521,
			"falcon":            p2mr.CostFalcon,
			"shrincs_stateful":  p2mr.CostSHRINCSStateful,
			"shrincs_stateless": p2mr.CostSHRINCSStateless,
		},
	}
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
func decodeSignerOptions(b []byte, v any) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' || !json.Valid(b) {
		return fmt.Errorf("expected a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
