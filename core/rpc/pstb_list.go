// SPDX-License-Identifier: MIT

package rpc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
)

// listpstbrecords ( scan )
//
// One record (template) can have many fundings. Each funding is one
// commitment output with its own maturity and refund height. With scan
// (default true) the wallet looks for new fundings of its records in the
// UTXO set and saves their outpoints.
func execListPSTBRecords(chainName string, paths *DataPaths, pool *mempool.Pool, ix *store.TxIndex, params []json.RawMessage) (interface{}, int, string) {
	scan := true
	if len(params) > 1 || (len(params) == 1 && string(bytes.TrimSpace(params[0])) != "null" && json.Unmarshal(params[0], &scan) != nil) {
		return nil, -8, "listpstbrecords: expected an optional boolean scan"
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	net, err := networkFromRPCChainName(chainName)
	if err != nil {
		return nil, -8, err.Error()
	}
	records := st.All()
	var warning string
	if scan && paths.Utxo != nil && len(records) > 0 {
		if err := scanPSTBFundings(paths.Utxo, st, records); err != nil {
			warning = "could not save a funding outpoint: " + err.Error()
		}
		records = st.All()
	}
	out := []interface{}{}
	for _, r := range records {
		row := map[string]interface{}{
			"record": r.C, "migration_root": r.MigrationRoot, "pq_key": r.PQKey, "label": r.Label,
		}
		if mig, e := hex.DecodeString(r.MigrationRoot); e == nil && len(mig) == 32 {
			row["migration_address"] = chain.WitnessAddressFromScript(net, p2mr.ScriptPubKey([32]byte(mig)))
		}
		legacyOK := describePSTBTemplate(paths, r, row)
		fundings := []interface{}{}
		for _, f := range r.Fundings {
			fundings = append(fundings, describePSTBFunding(net, paths, pool, ix, f, legacyOK))
		}
		row["fundings"] = fundings
		if warning != "" {
			row["warning"] = warning
		}
		out = append(out, row)
	}
	return out, 0, ""
}

// scanPSTBFundings saves every unspent commitment output of the records.
func scanPSTBFundings(u *store.UtxoCache, st *pstbrecords.Store, records []pstbrecords.Record) error {
	scripts := make(map[string]string, len(records))
	for _, r := range records {
		c, e1 := hex.DecodeString(r.C)
		pq, e2 := hex.DecodeString(r.PQKey)
		if e1 != nil || e2 != nil || len(c) != 32 || len(pq) != pstb.PQKeySize {
			continue
		}
		scripts[string(pstb.FundingScript([32]byte(c), [pstb.PQKeySize]byte(pq)))] = r.C
	}
	type found struct {
		c string
		f pstbrecords.Funding
	}
	var hits []found
	u.ForEachRow(func(row store.UtxoDumpRow) bool {
		if len(row.PkScript) != 34 {
			return true
		}
		if c, ok := scripts[string(row.PkScript)]; ok {
			hits = append(hits, found{c, pstbrecords.Funding{Txid: row.TxID, Vout: row.Vout, Amount: row.Value, Height: row.Height, Coinbase: row.Coinbase}})
		}
		return true
	})
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].f.Height != hits[j].f.Height {
			return hits[i].f.Height < hits[j].f.Height
		}
		if hits[i].f.Txid != hits[j].f.Txid {
			return hits[i].f.Txid < hits[j].f.Txid
		}
		return hits[i].f.Vout < hits[j].f.Vout
	})
	var first error
	for _, h := range hits {
		if err := st.NoteFunding(h.c, h.f); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// describePSTBTemplate adds the legacy coin state of the signed T0. It
// reports whether every legacy coin is still unspent.
func describePSTBTemplate(paths *DataPaths, r pstbrecords.Record, row map[string]interface{}) bool {
	raw, err := hex.DecodeString(r.Base)
	if err != nil {
		row["status"] = "invalid"
		return false
	}
	t0, err := wire.DeserializeTx(raw)
	if err != nil || len(t0.Vout) != 1 {
		row["status"] = "invalid"
		return false
	}
	row["template_txid"] = txidToRPC(pstb.SignedID(t0))
	row["output_koinu"] = t0.Vout[0].Value
	unspent := 0
	for _, in := range t0.Vin {
		if paths.Utxo != nil {
			if _, ok := paths.Utxo.LookupOutpoint(in.PrevHash, in.PrevIdx); ok {
				unspent++
			}
		}
	}
	row["legacy_inputs"] = len(t0.Vin)
	row["legacy_unspent"] = unspent
	switch {
	case unspent == len(t0.Vin):
		row["status"] = "legacy_unspent"
	case unspent == 0:
		// Another sweep (possibly of another record) took the coins.
		// Unused fundings of this record can still be refunded.
		row["status"] = "legacy_spent"
	default:
		row["status"] = "legacy_partly_spent"
	}
	return unspent == len(t0.Vin)
}

// describePSTBFunding computes the live state of one funding. Nothing is
// cached: reorgs and restarts are read from the current UTXO set.
func describePSTBFunding(net chain.Network, paths *DataPaths, pool *mempool.Pool, ix *store.TxIndex, f pstbrecords.Funding, legacyOK bool) map[string]interface{} {
	row := map[string]interface{}{"txid": f.Txid, "vout": f.Vout, "amount": f.Amount, "confirmation_height": f.Height}
	if f.SweepTxid != "" {
		row["sweep_txid"] = f.SweepTxid
	}
	if f.RefundTxid != "" {
		row["refund_txid"] = f.RefundTxid
	}
	row["has_release_signature"] = f.ReleaseSignature != ""
	var entry store.UtxoEntry
	live := false
	if paths.Utxo != nil {
		entry, live = paths.Utxo.Lookup(f.Txid, f.Vout)
	}
	if live {
		f.Amount, f.Height, f.Coinbase = entry.Value, entry.Height, entry.Coinbase
		row["amount"], row["confirmation_height"] = entry.Value, entry.Height
	}
	maturity := consensus.PSTBFundingMaturity(net, f.Height, f.Coinbase)
	refundAt := refundHeight(net, store.UtxoEntry{Height: f.Height, Coinbase: f.Coinbase})
	row["maturity_height"], row["refund_height"] = maturity, refundAt
	confirmed := func(id string) bool { return id != "" && txConfirmed(ix, id) }
	pending := func(id string) bool { return id != "" && pool != nil && pool.ContainsTxID(id) }
	if !live {
		row["can_sweep"], row["can_refund"] = false, false
		switch {
		case confirmed(f.SweepTxid):
			row["status"] = "swept"
		case confirmed(f.RefundTxid):
			row["status"] = "refunded"
		default:
			// Spent by a transaction this wallet did not make, or gone in
			// a reorg. A reorg that restores the output restores the state.
			row["status"] = "spent"
		}
		return row
	}
	next := int64(0)
	if paths.Utxo != nil {
		next = paths.Utxo.TipHeight() + 1
	}
	usable := consensus.PSTBCommitActive(f.Height, net)
	canSweep := usable && legacyOK && next >= maturity
	canRefund := usable && next >= refundAt
	row["can_sweep"], row["can_refund"] = canSweep, canRefund
	switch {
	case !usable:
		row["status"] = "unusable: funded before the preparation height"
	case pending(f.SweepTxid):
		row["status"] = "sweep_pending"
	case pending(f.RefundTxid):
		row["status"] = "refund_pending"
	case canSweep:
		row["status"] = "ready"
	case canRefund:
		row["status"] = "refundable"
	case legacyOK:
		row["status"] = fmt.Sprintf("waiting: sweep from height %d", maturity)
	default:
		row["status"] = fmt.Sprintf("waiting: refund from height %d", refundAt)
	}
	return row
}
