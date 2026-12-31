// SPDX-License-Identifier: MIT
package rpc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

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
	PublicKeys   []string        `json:"pubkeys"`
	Signatures   []string        `json:"ecdsa_signatures"`
	LockTime     uint32          `json:"locktime"`
	Replaceable  *bool           `json:"replaceable"`
	MigrationKey string          `json:"pq_key"`
	Outputs      json.RawMessage `json:"planned_outputs"`
	Funding      int64           `json:"funding_koinu"`
	Output       int64           `json:"output_koinu"`
}
type sweepSigner struct {
	PublicKeys []string `json:"pubkeys"`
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
// The signed T0 already holds the one output, so the size is exact.
func addRecoverySize(plan map[string]any, signed *wire.Tx, body []byte) error {
	final := *signed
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
