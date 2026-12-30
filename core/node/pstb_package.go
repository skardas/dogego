// SPDX-License-Identifier: MIT

package node

import (
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wire"
)

// acceptPSTBPair uses ordinary inv/getdata relay. A paying child is announced
// even when its parent falls below feefilter. The orphan request brings back
// the signed sweep, which must pass all checks except the individual fee floor.
func acceptPSTBPair(raw []byte, parent *wire.Tx, pool *mempool.Pool, orphans *mempool.OrphanPool, utxo consensus.UtxoOutpointSource, index *store.TxIndex, blocks *store.RawBlockStore, adm consensus.MempoolAdmission) []byte {
	if orphans == nil || adm.Journal == nil || pstb.CheckFrame(parent) != nil {
		return nil
	}
	tip, err := adm.Journal.TipHeight()
	if err != nil || !consensus.PSTBActive(tip+1, adm.Net) {
		return nil
	}
	hash := parent.TxHash()
	candidates := orphans.ChildrenOfLimit(mempool.TxIDDisplayHex(hash), 4)
	if len(candidates) == 0 {
		return nil
	}
	// A PSTB sweep spends confirmed coins. No replacements or other
	// unconfirmed ancestors are eligible for this two-transaction path.
	adm.RBFPool = nil
	adm.SkipMinRelayFee = true
	if consensus.CheckSoftDustFee(parent, adm.View) != nil {
		return nil
	}
	checked := false
	var staged consensus.MempoolAdmission
	for _, b := range candidates {
		child, err := wire.DeserializeTx(b)
		if err != nil || len(child.Vin) != 1 || child.Vin[0].PrevHash != hash || !child.HasWitness() {
			continue
		}
		v := child.Vin[0].PrevIdx
		if uint64(v) >= uint64(len(parent.Vout)) {
			continue
		}
		if _, ok := p2mr.ParseScriptPubKey(parent.Vout[v].PkScript); !ok {
			continue
		}
		if consensus.CheckMinRelayFeePackageTxs([]*wire.Tx{parent, child}, adm.View, adm.MinRelayFeePerKB) != nil {
			continue
		}
		if !checked {
			if consensus.CheckMempoolTxAdmission(parent, adm) != nil {
				return nil
			}
			// Resolve the child's input and enforce ancestor limits without
			// exposing a below-floor parent in the live pool.
			tmp := mempool.New(2)
			if tmp.Add(raw) != nil {
				return nil
			}
			staged = adm
			staged.View = consensus.NewMempoolAdmissionWithUtxo(tmp, tmp, utxo, index, blocks, adm.Journal, adm.Net).View
			staged.Pool = tmp
			staged.SkipMinRelayFee = false
			checked = true
		}
		if consensus.CheckMempoolTxAdmission(child, staged) != nil {
			continue
		}
		if now, err := adm.Journal.TipHeight(); err != nil || now != tip {
			return nil
		}
		if pool.AddValidatedPair(raw, b) != nil {
			return nil
		}
		orphans.Remove(mempool.TxIDDisplayHex(child.TxHash()))
		return b
	}
	return nil
}
