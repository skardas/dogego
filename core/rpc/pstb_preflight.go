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
	PublicKeys   []string        `json:"pubkeys"`
	Signatures   []string        `json:"ecdsa_signatures"`
	LockTime     uint32          `json:"locktime"`
	Replaceable  *bool           `json:"replaceable"`
	MigrationKey string          `json:"pq_key"`
	Outputs      json.RawMessage `json:"planned_outputs"`
	CarrierBytes *int            `json:"carrier_bytes"`
	BranchDepth  *int            `json:"branch_depth"`
}
type sweepSigner struct {
	PublicKeys []string `json:"pubkeys"`
	Prepare    bool     `json:"prepare"`
	Payment    string   `json:"shrincs_signature"`
}

const maxStatelessProof = pstb.MaxItemSize - len(pstb.WitnessPrefix) - pstb.PQKeySize - shrincs.StatelessSignatureSize

func checkRecovery(tx *wire.Tx, size int) (int64, error) {
	if size < 0 || size > maxStatelessProof {
		return 0, fmt.Errorf("stateless proof exceeds %d bytes", maxStatelessProof)
	}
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
	depth := pstb.MaxDepth
	if req.BranchDepth != nil {
		depth = *req.BranchDepth
	}
	if depth < 0 || depth > pstb.MaxDepth {
		return nil, fmt.Errorf("invalid branch depth")
	}
	// Height, position, vout, CompactSize length at the upper bound, depth, siblings.
	maxCarrier := maxStatelessProof - 12 - 3 - 1 - depth*32
	if n := req.CarrierBytes; n != nil && (*n < pstb.MinCarrierSize || *n > maxCarrier) {
		return nil, fmt.Errorf("stateless recovery requires %d..%d carrier bytes at depth %d", pstb.MinCarrierSize, maxCarrier, depth)
	}
	cost, err := checkRecovery(tx, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"stateless_cost": cost, "max_proof_bytes": maxStatelessProof, "max_carrier_bytes": maxCarrier, "branch_depth": depth}, nil
}
func buildPSTBTx(name string, coins []pstbLegacyCoin, outs map[string]json.RawMessage, lock uint32, replace *bool) (*wire.Tx, int, string) {
	// Do not create a signed base spendable before the configured deployment.
	net, err := networkFromRPCChainName(name)
	if err != nil {
		return nil, -8, err.Error()
	}
	first := consensus.PSTBActivationHeight(net)
	if first < 1 || first > int64(wire.LocktimeThreshold) {
		return nil, -8, "PSTB needs a fixed activation height"
	}
	if lock == 0 {
		lock = uint32(first - 1)
	}
	if lock < uint32(first-1) || lock >= wire.LocktimeThreshold {
		return nil, -8, "PSTB locktime must be a height at or above activation minus one"
	}
	ins := make([]json.RawMessage, len(coins))
	for i, c := range coins {
		ins[i], _ = json.Marshal(pstbInputRef{Txid: txidToRPC(c.prev), Vout: c.vout})
	}
	if replace == nil {
		yes := true
		replace = &yes
	}
	tx, code, msg := buildUnsignedTxFromRPC(name, ins, outs, lock, 2, replace)
	if code != 0 {
		return nil, code, msg
	}
	// The generic builder chooses 0xfffffffe for a height lock. PSTB
	// also needs opt-in replacement when a different pre-signed base
	// with its own mature record is available. Both sequences honor nLockTime.
	if *replace {
		for i := range tx.Vin {
			tx.Vin[i].Sequence = wire.MaxBIP125RBFSequence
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
		rc, ok := pstb.ParseRecordScript(o.PkScript)
		if !ok || (opt.Vout != nil && *opt.Vout != uint32(i)) || (len(target) > 0 && !bytes.Equal(target, rc[:])) {
			continue
		}
		if vout >= 0 {
			return -1, c, fmt.Errorf("multiple PSTB outputs, select vout or record")
		}
		vout, c = i, rc
	}
	if vout < 0 {
		return -1, c, fmt.Errorf("no matching PSTB record")
	}
	return vout, c, nil
}

// Return the spent scripts and amounts so a signer can verify the intent.
func legacySigningPlan(tx *wire.Tx, coins []pstbLegacyCoin, signatures []string) ([]string, []map[string]any, error) {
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
