//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"testing"

	"dogego/chain"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Two independent commitments reach the same refund height. Exercise
// opposite winners without relying on mempool conflict preference.
func TestPSTBRefundRace(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	fx := newPSTBFixture(t, n)
	inputs := [][]map[string]any{fx.sweepInputs[:1], fx.sweepInputs[1:2]}
	keys := [][]string{{fx.a.WIF}, {fx.b.WIF}}
	amounts := []float64{59.9, 39.9}
	var pubs []*wire.Tx
	var refs []map[string]any
	for i, group := range inputs {
		rec := signFundedPlan(t, n, group, keys[i], fx.migAddr, map[string]any{fx.destAddr: amounts[i]}, nil, coin/10)
		// The funding value is not committed. Pay more than planned to the
		// first record (0.15) and less to the second (0.075).
		pub := publishFundedPlan(t, n, int64(2+i), rec["scriptPubKey"].(string), []int64{coin/10 + coin/20, coin/10 - coin/40}[i])
		pubs = append(pubs, pub)
		refs = append(refs, map[string]any{"txid": TxIDHex(pub), "vout": 0, "record": rec["record"]})
	}
	mineOK(t, n, pubs, BlockOptions{})
	toHeight(t, n, 429, fx.destAddr)
	if err := n.RPC.Call(nil, "createpstbrefund", refs[0], coin/50); err == nil {
		t.Fatal("refund at 430")
	}
	n.Generate(1, fx.destAddr)
	var refunds, sweeps []string
	for i, ref := range refs {
		var meta, r map[string]any
		n.Call(&meta, "getpstbanchor", ref)
		if meta["refund_at"] != float64(431) {
			t.Fatal(meta)
		}
		n.Call(&r, "createpstbrefund", ref, coin/50)
		refunds = append(refunds, r["hex"].(string))
		sw := mustSweep(t, n, inputs[i], map[string]any{fx.destAddr: amounts[i]}, keys[i], ref, nil)
		sweeps = append(sweeps, sw["hex"].(string))
	}
	ids := []string{}
	for _, raw := range []string{refunds[0], sweeps[1]} {
		id, err := n.SendRawTransaction(raw)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	n.Generate(1, fx.destAddr)
	for i, id := range ids {
		if !inBlock(t, n, 431, id) || getTxOut(t, n, TxIDHex(pubs[i]), 0, false) != nil {
			t.Fatalf("commitment %d not consumed, tx %s, block %v, in mempool %v", i, id, blockAt(t, n, 431).Tx, inMempool(t, n, id))
		}
	}
	if o := getTxOut(t, n, ids[0], 0, false); o == nil || o.Value != 0.13 {
		t.Fatal("refund amount", o)
	}
	// The migration key signs the refund, and the refund pays only to that
	// key's own address. The wallet signs it with a stateless signature,
	// so it uses no one-time signing position.
	rt := decodeTx(t, refunds[0])
	mig, err := chain.P2MRScriptFromAddress(chain.Regtest, fx.migAddr)
	if err != nil || len(rt.Vout) != 1 || !bytes.Equal(rt.Vout[0].PkScript, mig) || len(rt.Vin[0].Witness) != 3 || len(rt.Vin[0].Witness[1]) != 80 ||
		rt.Vin[0].Witness[0][0] != shrincs.StatelessIndicator {
		t.Fatal("refund does not pay the migration address", err)
	}
	if getTxOut(t, n, TxIDHex(fx.fund), 0, false) == nil || getTxOut(t, n, TxIDHex(fx.fund), 1, false) != nil {
		t.Fatal("legacy input isolation")
	}
	sendExpectErr(t, n, sweeps[0], "", "sweep after refund")
	sendExpectErr(t, n, refunds[1], "", "refund after sweep")
}
