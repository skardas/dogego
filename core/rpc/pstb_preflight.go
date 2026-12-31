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
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Only public data crosses the signing RPC boundary.
type recordSigner struct {
	RefundAddress string          `json:"refund_address"`
	RefundKey     string          `json:"refund_pubkey"`
	PublicKeys    []string        `json:"pubkeys"`
	Signatures    []string        `json:"ecdsa_signatures"`
	LockTime      uint32          `json:"locktime"`
	Replaceable   *bool           `json:"replaceable"`
	MigrationKey  string          `json:"pq_key"`
	Outputs       json.RawMessage `json:"planned_outputs"`
	Funding       int64           `json:"funding_koinu"`
}
type sweepSigner struct {
	PublicKeys []string `json:"pubkeys"`
	Signatures []string `json:"ecdsa_signatures"`
	Prepare    bool     `json:"prepare"`
	Payment    string   `json:"shrincs_signature"`
}

func checkRecovery(tx *wire.Tx) (int64, error) {
	q, r, err := pstb.SweepCost(tx, []byte{shrincs.StatelessIndicator})
	if err != nil {
		return 0, err
	}
	if q > p2mr.MaxInputCost || r > p2mr.MaxTxCost-q {
		return 0, fmt.Errorf("stateless verification-budget exceeded (%d units)", q+r)
	}
	return q + r, nil
}

// Check the exact signed output layout against the worst-case signing mode.
func recoveryPlan(tx *wire.Tx, req recordSigner) (map[string]any, error) {
	final := *tx
	final.Vin = append(append([]wire.TxIn{}, tx.Vin...), wire.TxIn{})
	cost, err := checkRecovery(&final)
	if err != nil {
		return nil, err
	}
	return map[string]any{"stateless_cost": cost, "funding_koinu": req.Funding, "sighash": pstb.LegacyHash}, nil
}

// These are policy estimates only. A package or a miner may use other floors.
// The payment is picked at release, so the estimate uses one P2MR output.
func addRecoverySize(plan map[string]any, signed *wire.Tx, body []byte) error {
	final := *signed
	final.Vout = append(append([]wire.TxOut{}, signed.Vout...), wire.TxOut{PkScript: p2mr.ScriptPubKey([32]byte{})})
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	final.Vin = append(append([]wire.TxIn{}, signed.Vin...), wire.TxIn{
		Witness: [][]byte{make([]byte, pstb.PQKeySize), frame, body, {pstb.Control}},
	})
	weight, err := wire.TransactionWeight(&final)
	if err != nil {
		return err
	}
	vsize := (weight + 3) / 4
	floor := consensus.FeeForSize(consensus.BlockMinTxFeePerKB(), vsize)
	plan["stateless_weight"] = weight
	plan["stateless_vsize"] = vsize
	plan["stateless_standard_weight"] = weight < consensus.MaxStandardTxWeight
	plan["stateless_template_fee_koinu"] = floor
	return nil
}

func buildPSTBTx(name string, paths *DataPaths, coins []pstbLegacyCoin, outs map[string]json.RawMessage, lock uint32, replace *bool) (*wire.Tx, int, string) {
	if lock != 0 || replace != nil {
		return nil, -8, "PSTB fixes locktime and input sequences"
	}
	ins := make([]json.RawMessage, len(coins))
	for i, c := range coins {
		ins[i], _ = json.Marshal(pstbInputRef{Txid: txidToRPC(c.prev), Vout: c.vout})
	}
	tx, code, msg := buildUnsignedTxFromRPC(name, ins, outs, 0, 2, nil, paths)
	if code != 0 {
		return nil, code, msg
	}
	for i := range tx.Vin {
		tx.Vin[i].Sequence = ^uint32(0)
	}
	for _, o := range tx.Vout {
		if len(o.PkScript) > 0 && o.PkScript[0] == 0x6a {
			return nil, -8, "unexpected data output"
		}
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
func legacySigningPlan(tx *wire.Tx, coins []pstbLegacyCoin, signatures []string) ([]string, []map[string]any, error) {
	if signatures != nil && len(signatures) != len(coins) {
		return nil, nil, fmt.Errorf("one DER signature per input required")
	}
	hashes := make([]string, len(coins))
	prev := make([]map[string]any, len(coins))
	for i, c := range coins {
		h, err := wire.CalcSignatureHashLegacy(c.entry.PkScript, pstb.LegacyHash, tx, i)
		if err != nil {
			return nil, nil, err
		}
		hashes[i] = hex.EncodeToString(h[:])
		prev[i] = map[string]any{"birth": c.entry.Height, "pubkey": hex.EncodeToString(c.pubkey), "amount_koinu": c.entry.Value, "scriptPubKey": hex.EncodeToString(c.entry.PkScript)}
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
		a, err := pushScriptData(append(der, pstb.LegacyHash))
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
