// SPDX-License-Identifier: MIT

package mempool

import (
	"crypto/sha256"
	"fmt"

	"dogego/wire"
)

// AddValidatedPair commits a previously validated one-parent, single-input
// child package. Do not evict or replace other entries for a peer package.
func (p *Pool) AddValidatedPair(parent, child []byte) error {
	raws := [2][]byte{append([]byte(nil), parent...), append([]byte(nil), child...)}
	var ids [2]string
	var txs [2]*wire.Tx
	for i, raw := range raws {
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			return err
		}
		txs[i] = tx
		h := sha256.Sum256(raw)
		ids[i] = fmt.Sprintf("%x", h[:16])
	}
	if len(txs[1].Vin) != 1 || txs[1].Vin[0].PrevHash != txs[0].TxHash() || uint64(txs[1].Vin[0].PrevIdx) >= uint64(len(txs[0].Vout)) {
		return fmt.Errorf("invalid CPFP dependency")
	}
	p.mu.Lock()
	if p.paused || (p.max > 0 && len(p.raw)+2 > p.max) || p.needsEvictionLocked(len(parent)+len(child)) {
		p.mu.Unlock()
		return fmt.Errorf("mempool unavailable for package")
	}
	for i, tx := range txs {
		if p.raw[ids[i]] != nil || p.byTxid[txidDisplayHex(tx.TxHash())] != "" {
			p.mu.Unlock()
			return fmt.Errorf("package member already present")
		}
		for _, in := range tx.Vin {
			if p.spenderLocked(in.PrevHash, in.PrevIdx) != "" {
				p.mu.Unlock()
				return ErrSpendConflict
			}
		}
	}
	first := p.insertLocked(ids[0], raws[0], txs[0])
	second := p.insertLocked(ids[1], raws[1], txs[1])
	p.mu.Unlock()
	first()
	second()
	return nil
}
