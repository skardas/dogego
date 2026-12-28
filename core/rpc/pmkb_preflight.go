// SPDX-License-Identifier: MIT
package rpc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pmkb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Only public data crosses the signing RPC boundary.
type recordSigner struct {
	PublicKeys   []string        `json:"pubkeys"`
	Approval     string          `json:"joint_signature"`
	MigrationKey string          `json:"pq_key"`
	Outputs      json.RawMessage `json:"planned_outputs"`
	CarrierBytes *int            `json:"carrier_bytes"`
	BranchDepth  *int            `json:"branch_depth"`
}
type sweepSigner struct {
	PublicKeys []string `json:"pubkeys"`
	Signatures []string `json:"ecdsa_signatures"`
	Payment    string   `json:"shrincs_signature"`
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

const maxStatelessProof = pmkb.MaxItemSize - len(pmkb.WitnessPrefix) - pmkb.PQKeySize - pmkb.JointSigSize - shrincs.StatelessSignatureSize

func checkRecovery(tx *wire.Tx, size int) (int64, error) {
	if size < 0 || size > maxStatelessProof {
		return 0, fmt.Errorf("stateless proof exceeds %d bytes", maxStatelessProof)
	}
	q, r, err := pmkb.SweepCost(tx, []byte{shrincs.StatelessIndicator})
	if err != nil {
		return 0, err
	}
	if q > p2mr.MaxInputCost || r > p2mr.MaxTxCost-q {
		return 0, fmt.Errorf("stateless verification-budget exceeded (%d units)", q+r)
	}
	return q + r, nil
}

// Before publication, account for an explicit output plan or one P2MR payment.
func recoveryPlan(name string, coins []pmkbLegacyCoin, req recordSigner) (map[string]any, error) {
	depth := pmkb.MaxDepth
	if req.BranchDepth != nil {
		depth = *req.BranchDepth
	}
	if depth < 0 || depth > pmkb.MaxDepth {
		return nil, fmt.Errorf("invalid branch depth")
	}
	// Height, position, vout, CompactSize length at the upper bound, depth, siblings.
	maxCarrier := maxStatelessProof - 12 - 3 - 1 - depth*32
	if n := req.CarrierBytes; n != nil && (*n < pmkb.MinCarrierSize || *n > maxCarrier) {
		return nil, fmt.Errorf("stateless recovery requires %d..%d carrier bytes at depth %d", pmkb.MinCarrierSize, maxCarrier, depth)
	}
	tx := &wire.Tx{Vin: make([]wire.TxIn, len(coins)), Vout: []wire.TxOut{{PkScript: p2mr.ScriptPubKey([32]byte{})}}}
	if len(req.Outputs) > 0 {
		outs, code, msg := parseCreateOutputsParam(req.Outputs)
		if code != 0 {
			return nil, fmt.Errorf("planned outputs: %s", msg)
		}
		tx, code, msg = buildPMKBTx(name, coins, outs, 0, nil)
		if code != 0 {
			return nil, fmt.Errorf("planned outputs: %s", msg)
		}
		if err := consensus.CheckTransactionFlags(tx, true, consensus.ScriptVerifyPMKB); err != nil {
			return nil, err
		}
		var funds int64
		for _, c := range coins {
			if c.entry.Value < 0 || c.entry.Value > consensus.MaxMoney-funds {
				return nil, fmt.Errorf("invalid input value")
			}
			funds += c.entry.Value
		}
		for _, o := range tx.Vout {
			if o.Value > funds {
				return nil, fmt.Errorf("planned outputs exceed inputs")
			}
			funds -= o.Value
		}
	}
	cost, err := checkRecovery(tx, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"stateless_cost": cost, "max_proof_bytes": maxStatelessProof, "max_carrier_bytes": maxCarrier, "branch_depth": depth, "assumed_single_p2mr": len(req.Outputs) == 0}, nil
}
func buildPMKBTx(name string, coins []pmkbLegacyCoin, outs map[string]json.RawMessage, lock uint32, replace *bool) (*wire.Tx, int, string) {
	ins := make([]json.RawMessage, len(coins))
	for i, c := range coins {
		ins[i], _ = json.Marshal(pmkbInputRef{Txid: txidToRPC(c.prev), Vout: c.vout})
	}
	if replace == nil {
		yes := true
		replace = &yes
	}
	tx, code, msg := buildUnsignedTxFromRPC(name, ins, outs, lock, 2, replace)
	if code != 0 {
		return nil, code, msg
	}
	// RPC outputs are a map. The two signing rounds must agree on their order.
	sort.Slice(tx.Vout, func(i, j int) bool {
		a, b := tx.Vout[i], tx.Vout[j]
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return bytes.Compare(a.PkScript, b.PkScript) < 0
	})
	return tx, 0, ""
}
func selectRecord(tx *wire.Tx, params []json.RawMessage) (int, [32]byte, error) {
	var opt struct {
		Vout   *uint32 `json:"vout"`
		Record string  `json:"record"`
	}
	if len(params) > 2 || (len(params) == 2 && decodeSignerOptions(params[1], &opt) != nil) {
		return -1, [32]byte{}, fmt.Errorf("expected vout or record selector")
	}
	target, err := hex.DecodeString(opt.Record)
	if err != nil || (opt.Record != "" && len(target) != 32) {
		return -1, [32]byte{}, fmt.Errorf("bad record selector")
	}
	vout := -1
	var c [32]byte
	for i, o := range tx.Vout {
		rc, ok := pmkb.ParseRecordScript(o.PkScript)
		if !ok || (opt.Vout != nil && *opt.Vout != uint32(i)) || (len(target) > 0 && !bytes.Equal(target, rc[:])) {
			continue
		}
		if vout >= 0 {
			return -1, c, fmt.Errorf("multiple PMKB outputs, select vout or record")
		}
		vout, c = i, rc
	}
	if vout < 0 {
		return -1, c, fmt.Errorf("no matching PMKB record")
	}
	return vout, c, nil
}

// Return the spent scripts and amounts so a signer can verify the intent.
func legacySigningPlan(tx *wire.Tx, coins []pmkbLegacyCoin, signatures []string) ([]string, []map[string]any, error) {
	if signatures != nil && len(signatures) != len(coins) {
		return nil, nil, fmt.Errorf("one DER signature per input required")
	}
	hashes := make([]string, len(coins))
	prev := make([]map[string]any, len(coins))
	for i, c := range coins {
		h, err := wire.CalcSignatureHashLegacy(c.entry.PkScript, 1, tx, i)
		if err != nil {
			return nil, nil, err
		}
		hashes[i] = hex.EncodeToString(h[:])
		prev[i] = map[string]any{"pubkey": hex.EncodeToString(c.pubkey), "amount_koinu": c.entry.Value, "scriptPubKey": hex.EncodeToString(c.entry.PkScript)}
		if signatures == nil {
			continue
		}
		der, err := hex.DecodeString(signatures[i])
		if err != nil {
			return nil, nil, fmt.Errorf("invalid DER hex at %d", i)
		}
		pub, err := secp256k1.ParsePubKey(c.pubkey)
		if err != nil {
			return nil, nil, err
		}
		sig, err := ecdsa.ParseDERSignature(der)
		if err != nil || !bytes.Equal(sig.Serialize(), der) || !sig.Verify(h[:], pub) {
			return nil, nil, fmt.Errorf("invalid or non-low-S ECDSA signature at %d", i)
		}
		a, err := pushScriptData(append(der, 1))
		if err != nil {
			return nil, nil, err
		}
		b, err := pushScriptData(c.pubkey)
		if err != nil {
			return nil, nil, err
		}
		tx.Vin[i].Script = append(a, b...)
	}
	return hashes, prev, nil
}
