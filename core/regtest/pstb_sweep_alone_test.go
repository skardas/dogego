//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"errors"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// The sweep alone, as Dogecoin Core 0.14 treats it.
//
// Over P2P a relayed tx gets fLimitFree = true (net_processing.cpp:2012
// AcceptToMemoryPool(mempool, state, ptx, true, ...)): a sweep that pays 1
// koinu is refused for its fee on every node, whatever its priority ("rate
// limited free transaction" with the default -limitfreerelay=0,
// validation.cpp:810-826), and enters no mempool.
//
// Over RPC sendrawtransaction passes fLimitFree = false
// (rpc/rawtransaction.cpp:921, 934), so only the priority rule applies: a
// sweep of old coins worth 110 DOGE has a coin age priority far above
// AllowFree's COIN * 144 / 250 = 57,600,000 (txmempool.h:47-57,
// validation.cpp:803-805) and is accepted. The RPC rejection is therefore
// checked with a low-priority sweep: a 1 DOGE coin (key c) mined at height
// 129, the last block before PSTB is mandatory, swept at height 141 with a
// 1 koinu fee. Its priority is about 1e8 * 12 / size, far below
// 57,600,000, so Core refuses it with "insufficient priority", code -26
// (RPC_VERIFY_REJECTED).

// newPSTBFixtureWithLowCoin is newPSTBFixture plus the low-priority coin:
// one P2PKH output of 1 DOGE to key c, mined at height pstbH-1 (new P2PKH
// outputs are still valid before the mandatory phase).
func newPSTBFixtureWithLowCoin(t *testing.T, n *Node) (*pstbFixture, *wire.Tx) {
	t.Helper()
	fx := legacyFixture(t, n)
	prepareP2MR(t, n, fx.miner)
	fx.initAddresses(t, n)
	toHeight(t, n, pstbH-2, fx.miner.Address)
	lowFund := fundOutputs(t, n, 3, fx.miner, []Output{{Value: 1 * coin, PkScript: fx.c.PkScript()}})
	mineOK(t, n, []*wire.Tx{lowFund}, BlockOptions{})
	activateMigration(t, n, fx.miner, fx.destAddr)
	return fx, lowFund
}

// lowPrioritySweep is a second PSTB record, of the low-priority coin. Its
// record must be published in the same block as the main one (height 131)
// so that both anchors mature at the same height.
type lowPrioritySweep struct {
	inputs   []map[string]any
	wifs     []string
	payments map[string]any
	rec      map[string]any
	pub      *wire.Tx
}

// newLowPrioritySweep creates the record (before the publish block) and the
// publish transaction for sponsor slot 3.
func newLowPrioritySweep(t *testing.T, n *Node, fx *pstbFixture, lowFund *wire.Tx) *lowPrioritySweep {
	t.Helper()
	mig := newP2MRAddr(t, n, "B", true)
	lp := &lowPrioritySweep{
		inputs: []map[string]any{outRef(TxIDHex(lowFund), 0)},
		wifs:   []string{fx.c.WIF},
		// 1 DOGE plus the commitment value (0.01 DOGE) less 1 koinu.
		payments: map[string]any{mig: 1.00999999},
	}
	lp.rec = createRecord(t, n, lp.inputs, lp.wifs, mig, lp.payments)
	lp.pub = publishRecord(t, n, 3, fx.miner, lp.rec["scriptPubKey"].(string))
	return lp
}

// sweep signs the low-priority sweep once its anchor has matured.
func (lp *lowPrioritySweep) sweep(t *testing.T, n *Node) string {
	t.Helper()
	anchor := getAnchor(t, n, TxIDHex(lp.pub), lp.rec)["anchor"]
	raw := mustSweep(t, n, lp.inputs, lp.payments, lp.wifs, anchor, nil)["hex"].(string)
	tx := decodeTx(t, raw)
	if len(tx.Vin) != 2 || len(tx.Vout) != 1 || tx.Vout[0].Value != 1*coin+999999 {
		t.Fatalf("low-priority sweep: want one legacy input, the commitment and one output, got %d in %d out", len(tx.Vin), len(tx.Vout))
	}
	return raw
}

// expectRPCInsufficientPriority sends the low-priority sweep with
// sendrawtransaction on each node: Core refuses it with code -26 and
// "insufficient priority", and no mempool takes it.
func expectRPCInsufficientPriority(t *testing.T, raw, what string, nodes ...*Node) {
	t.Helper()
	id := TxIDHex(decodeTx(t, raw))
	for _, n := range nodes {
		_, err := n.SendRawTransaction(raw)
		var re *RPCError
		if err == nil || !errors.As(err, &re) || re.Code != -26 || !strings.Contains(re.Message, "insufficient priority") {
			t.Fatalf("%s: node%d sendrawtransaction of the low-priority sweep: %v, want code -26 insufficient priority", what, n.Index, err)
		}
		if inMempool(t, n, id) {
			t.Fatalf("%s: node%d stored the refused sweep", what, n.Index)
		}
		t.Logf("%s: node%d sendrawtransaction refused the low-priority sweep: %v", what, n.Index, err)
	}
}

// expectP2PSweepAloneRejected sends the sweep alone from a raw P2P peer to
// every node and checks that no node stores it (a bounded wait, so a relay
// between the nodes would show too). The raw peers disconnect afterwards,
// which drops any low-fee cache entry they caused.
func expectP2PSweepAloneRejected(t *testing.T, sweep *wire.Tx, what string, nodes ...*Node) {
	t.Helper()
	id := TxIDHex(sweep)
	var peers []*rawPeer
	for _, n := range nodes {
		rp := dialRawPeer(t, n)
		rp.sendTx(sweep)
		peers = append(peers, rp)
	}
	for _, n := range nodes {
		expectAbsent(t, 2*time.Second, n, id)
	}
	for i, rp := range peers {
		if s, ok := banscore(t, nodes[i], rp.addr()); ok && s != 0 {
			t.Fatalf("%s: node%d scored the peer %v for a fee reject", what, nodes[i].Index, s)
		}
		rp.close()
	}
	t.Logf("%s: the sweep alone sent over P2P to %d node(s) entered no mempool", what, len(nodes))
}
