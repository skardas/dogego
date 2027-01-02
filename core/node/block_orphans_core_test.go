// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"testing"

	"dogego/consensus"
	"dogego/mempool"
	"dogego/wire"
)

// Core PeerLogicValidation::SyncTransaction (net_processing.cpp:833-859):
// for each tx of a connected block, every orphan that spends an outpoint
// the tx spends is erased (the orphan is in the block, or the block
// conflicts with it). Other orphans stay; Core does not retry them.
func TestAfterBlockErasesIncludedAndConflictedOrphans(t *testing.T) {
	f := newRelayFixture(t)
	a := f.addPeer("198.51.100.50:22556", false, false)
	orphan := func(tx *wire.Tx) string {
		t.Helper()
		if _, err := f.pm.processTxMessage(a.addr, a.link.mw, txRaw(t, tx), f.env()); !errors.Is(err, consensus.ErrOrphanTx) {
			t.Fatalf("not stored as an orphan: %v", err)
		}
		return mempool.TxIDDisplayHex(tx.TxHash())
	}
	// Parents that are not in the pool.
	p := f.sign(f.funding, 10, 100_00000000-testFee, nil, func(tx *wire.Tx) { tx.Vin[0].PrevHash[0] ^= 0xff })
	q := f.sign(f.funding, 11, 100_00000000-testFee, nil, func(tx *wire.Tx) { tx.Vin[0].PrevHash[0] ^= 0xfe })
	r := f.sign(f.funding, 12, 100_00000000-testFee, nil, func(tx *wire.Tx) { tx.Vin[0].PrevHash[0] ^= 0xfd })
	childOfP := orphan(f.sign(p, 0, 100_00000000-2*testFee, nil, nil))
	conflicted := orphan(f.sign(q, 0, 100_00000000-2*testFee, nil, nil))
	includedTx := f.sign(r, 0, 100_00000000-2*testFee, nil, nil)
	included := orphan(includedTx)
	// The block confirms p, spends q:0 in another tx and includes includedTx.
	conflict := f.sign(q, 0, 100_00000000-3*testFee, nil, nil)
	block := makeTestBlockWithTxs(t, make([]byte, 80), []*wire.Tx{testCoinbaseTx(t), p, q, conflict, r, includedTx})
	f.pm.afterBlockTxRelay(block, f.env())
	if f.orphans.Contains(conflicted) {
		t.Fatal("orphan in conflict with the block kept")
	}
	if f.orphans.Contains(included) {
		t.Fatal("orphan included in the block kept")
	}
	if !f.orphans.Contains(childOfP) {
		t.Fatal("orphan of a confirmed parent erased or retried")
	}
}

// Core DisconnectTip re-adds a disconnected block's txs in block order with
// AcceptToMemoryPool(..., pfMissingInputs = NULL, ...) (validation.cpp:
// 2292-2301): nothing goes to the orphan pool and no orphan is retried.
// DogeGo re-adds parents first (CollectDisconnectedTxRaws) through
// reorgAdmitTx, which run.go uses and which passes no orphan pool. So a
// parent and its child both come back, a tx with a missing input is
// dropped, and an orphan that waits for a re-added tx stays an orphan.
func TestReorgResurrectNoOrphans(t *testing.T) {
	f := newRelayFixture(t)
	p := f.sign(f.funding, 20, 100_00000000-testFee, nil, nil)
	c := f.sign(p, 0, 100_00000000-2*testFee, nil, nil)
	waiting := f.sign(c, 0, 100_00000000-3*testFee, nil, nil)
	lost := f.sign(f.funding, 21, 100_00000000-testFee, nil, func(tx *wire.Tx) { tx.Vin[0].PrevHash[0] ^= 0xff })
	wid, _ := f.orphans.Add(txRaw(t, waiting), []string{mempool.TxIDDisplayHex(c.TxHash())}, "198.51.100.60:22556")
	admit := func(raw []byte) error {
		return reorgAdmitTx(raw, f.pool, nil, nil, nil, nil, f.net, 0, false, consensus.StandardPolicy{}, consensus.MempoolRelayLimits{})
	}
	ResurrectDisconnectedMempoolTxs(f.pool, nil, [][]byte{txRaw(t, p), txRaw(t, c), txRaw(t, lost)}, admit)
	for _, tx := range []*wire.Tx{p, c} {
		if !f.pool.ContainsTxID(mempool.TxIDDisplayHex(tx.TxHash())) {
			t.Fatal("re-added parent or child missing from the pool")
		}
	}
	lid := mempool.TxIDDisplayHex(lost.TxHash())
	if f.pool.ContainsTxID(lid) || f.orphans.Contains(lid) {
		t.Fatal("disconnected tx with a missing input kept")
	}
	if !f.orphans.Contains(wid) || f.pool.ContainsTxID(wid) {
		t.Fatal("orphan waiting for a re-added tx was retried")
	}
}
