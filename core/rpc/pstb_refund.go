// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/store"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
)

// Resolve the migration key (policy B) from an external signer or from
// this wallet. The same key signs the sweep and the refund.
func refundSigner(paths *DataPaths, f [32]byte, external string) (pk [48]byte, signer p2mr.KeySigner, err error) {
	if external != "" {
		b, e := hex.DecodeString(external)
		if e != nil || len(b) != len(pk) {
			return pk, nil, fmt.Errorf("invalid migration public key")
		}
		copy(pk[:], b)
	} else {
		keys, e := p2mrStore(paths)
		if e != nil {
			return pk, nil, e
		}
		entry, ok := keys.Lookup(f)
		if !ok || entry.Policy != "B" {
			return pk, nil, fmt.Errorf("provide the external migration key (pq_key): it is not in this wallet")
		}
		signers, e := keys.StatelessSigners(entry)
		if e != nil || len(signers) != 1 || len(signers[0].PublicKey()) != len(pk) {
			return pk, nil, fmt.Errorf("cannot load refund signer")
		}
		signer = signers[0]
		copy(pk[:], signer.PublicKey())
	}
	r, e := pstb.MigrationRoot(pk)
	if e != nil || r != f {
		return pk, nil, fmt.Errorf("the key does not match the migration root of this commitment")
	}
	return pk, signer, nil
}

func refundHeight(net chain.Network, e store.UtxoEntry) int64 {
	// Refunds depend on H_C, never on the mandatory sweep height.
	return max(consensus.PSTBCoinMaturity(net, e.Height, e.Coinbase), e.Height+pstb.RefundDelay(consensus.PSTBDelay(net)))
}

func refundTx(prev [32]byte, index uint32, amount, delay int64, c, f [32]byte, pk [48]byte) *wire.Tx {
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	return &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: prev, PrevIdx: index, Sequence: uint32(pstb.RefundDelay(delay)),
		Witness: [][]byte{frame, pstb.FundingBody(c, pk), {pstb.Control}}}},
		Vout: []wire.TxOut{{Value: amount, PkScript: p2mr.ScriptPubKey(f)}}}
}

// Reserve enough for a standard stateless recovery at today's local fee
// relay and mining floors. Rates may change during the delay.
func minimumRefundFunding(paths *DataPaths, delay int64) int64 {
	tx := refundTx([32]byte{1}, 0, 1, delay, [32]byte{}, [32]byte{}, [48]byte{})
	dust := consensus.EffectiveDustLimit(tx.Vout[0], consensus.DefaultStandardPolicy(), consensus.MinRelayTxFeePerKB())
	return max(dust, consensus.SoftDustLimitKoinu()) + max(int64(1), consensus.FeeForSize(max(localMinRelayFeeFromPaths(paths), consensus.BlockMinTxFeePerKB()), consensus.TxPolicySize(tx)))
}

// createpstbrefund anchor fee_koinu [signer]. The migration key signs. The
// refund pays only to that key's own root. The RPC never broadcasts.
func execCreatePSTBRefund(chainName string, paths *DataPaths, params []json.RawMessage) (any, int, string) {
	net, err := networkFromRPCChainName(chainName)
	var fee int64
	if err != nil || len(params) < 2 || len(params) > 3 || json.Unmarshal(params[1], &fee) != nil || fee <= 0 {
		return nil, -8, "expected anchor, positive fee_koinu and optional signer"
	}
	var req struct {
		Public    string `json:"pq_key"`
		Prepare   bool   `json:"prepare"`
		Signature string `json:"shrincs_signature"`
	}
	if len(params) == 3 && decodeSignerOptions(params[2], &req) != nil {
		return nil, -8, "invalid refund signer"
	}
	if (req.Public != "" && !req.Prepare && req.Signature == "") || (req.Prepare && req.Signature != "") || (req.Signature != "" && req.Public == "") {
		return nil, -8, "external refund signing requires pq_key with either prepare or shrincs_signature"
	}
	ref, c, _, f, entry, err := resolveFunding(paths, net, params[0])
	if err != nil {
		return nil, -8, err.Error()
	}
	height := paths.Utxo.TipHeight() + 1
	first := refundHeight(net, entry)
	if height < first {
		return nil, -8, fmt.Sprintf("refund immature until height %d", first)
	}
	if fee >= entry.Value {
		return nil, -8, "fee consumes the commitment"
	}
	pk, signer, err := refundSigner(paths, f, req.Public)
	if err != nil {
		return nil, -8, err.Error()
	}
	prev, err := decodeRPCPrevHashHex(ref.Txid)
	if err != nil {
		return nil, -8, err.Error()
	}
	delay := consensus.PSTBDelay(net)
	tx := refundTx(prev, *ref.Vout, entry.Value-fee, delay, c, f, pk)
	statelessSize := consensus.TxPolicySize(tx)
	// An external signer can supply a shorter stateful signature. At
	// preparation reject only fees below the smallest possible frame.
	// Finalization always checks the actual external frame. The local
	// signer always produces a stateless signature.
	if req.Signature != "" {
		tx.Vin[0].Witness[0], err = hex.DecodeString(req.Signature)
		if err != nil {
			return nil, -8, "invalid refund signature"
		}
	} else if req.Public != "" && req.Prepare {
		const shortest = shrincs.StatelessIndicator - 1
		frame := make([]byte, shrincs.SignatureSize(shortest))
		frame[0] = shortest
		tx.Vin[0].Witness[0] = frame
	}
	if consensus.IsOutputDustEffective(tx.Vout[0], consensus.DefaultStandardPolicy(), consensus.MinRelayTxFeePerKB()) {
		return nil, -8, "refund would be dust"
	}
	view := consensus.UtxoPrevOutView{Source: paths.Utxo}
	flags := consensus.ScriptFlagsForChain(height, net, nil)
	if err := consensus.CheckTransactionFlags(tx, true, flags); err != nil {
		return nil, -8, err.Error()
	}
	if err := consensus.CheckTxInputsAtHeight(tx, view, height, net); err != nil {
		return nil, -8, err.Error()
	}
	relayRate := localMinRelayFeeFromPaths(paths)
	if err := consensus.CheckMinRelayFee(tx, view, relayRate); err != nil {
		return nil, -8, err.Error()
	}
	if err := consensus.CheckSoftDustFee(tx, view); err != nil {
		return nil, -8, err.Error()
	}
	ctx := pstb.Context{Genesis: consensus.GenesisWire(net), Height: height, CommitHeight: consensus.PSTBCommitHeight(net), ActivationHeight: consensus.PSTBActivationHeight(net), Delay: delay}
	coin := pstb.SpentOutput{Value: entry.Value, Height: entry.Height, PkScript: entry.PkScript}
	digest, err := pstb.RefundDigest(ctx, tx, coin)
	if err != nil {
		return nil, -8, err.Error()
	}
	result := map[string]any{"complete": false, "anchor": ref, "funding_koinu": entry.Value, "fee_koinu": fee, "refund_koinu": entry.Value - fee, "refund_address": chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey(f)), "refund_at": first,
		"genesis_wire": hex.EncodeToString(ctx.Genesis[:]), "funding_script": hex.EncodeToString(entry.PkScript), "body": hex.EncodeToString(tx.Vin[0].Witness[1]), "unsigned_tx": hex.EncodeToString(tx.SerializeForHash()), "refund_digest": hex.EncodeToString(digest[:])}
	if req.Prepare {
		result["stateless_template_fee_koinu"] = consensus.FeeForSize(consensus.BlockMinTxFeePerKB(), statelessSize)
		relay := consensus.FeeForSize(relayRate, statelessSize)
		if dustFee := consensus.DogecoinDustFee(tx.Vout, consensus.SoftDustLimitKoinu()); dustFee > 0 {
			relay = max(relay, consensus.FeeForSize(consensus.MinRelayTxFeePerKB(), statelessSize)+dustFee)
		}
		result["stateless_relay_fee_koinu"] = relay
		return result, 0, ""
	}
	if req.Signature == "" {
		tx.Vin[0].Witness[0], err = signer.Sign(digest)
		if err != nil {
			return nil, -8, "refund signing failure"
		}
	}
	if err := consensus.VerifyScriptFlagsEnv(tx, view, flags, net, &consensus.PSTBEnv{Height: height}); err != nil {
		return nil, -8, err.Error()
	}
	raw, err := tx.Serialize()
	if err != nil {
		return nil, -8, err.Error()
	}
	result["hex"] = hex.EncodeToString(raw)
	result["txid"] = txidToRPC(tx.TxHash())
	// Remember which refund spends this funding. Other fundings of the
	// same record keep their own refund and sweep rights.
	if _, err := pstbNoteFunding(paths, c, ref, entry, pstbrecords.Funding{RefundTxid: txidToRPC(tx.TxHash())}); err != nil {
		result["warning"] = "could not save the refund: " + err.Error()
	}
	result["complete"] = true
	result["vsize"] = consensus.TxPolicySize(tx)
	floor := consensus.FeeForSize(consensus.BlockMinTxFeePerKB(), consensus.TxPolicySize(tx))
	result["template_fee_koinu"] = floor
	result["below_template_fee"] = fee < floor
	return result, 0, ""
}
