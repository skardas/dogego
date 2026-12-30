// SPDX-License-Identifier: MIT
package consensus

import (
	"testing"

	"dogego/chain"
	"dogego/wire"
)

func TestP2MRRelativeLocks(t *testing.T) {
	const net = chain.Regtest
	old := P2MRActivationHeight(net)
	defer SetRegtestP2MRHeight(old)
	if err := SetRegtestP2MRHeight(120); err != nil {
		t.Fatal(err)
	}
	if ScriptFlagsForChain(119, net, nil)&ScriptVerifyNullDummy != 0 ||
		ScriptFlagsForChain(120, net, nil)&ScriptVerifyNullDummy == 0 {
		t.Fatal("NULLDUMMY activation")
	}
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{Sequence: 10}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	spent := []PrevOut{{Height: 111}}
	for _, h := range []int64{119, 120, 121} {
		want := h != 120
		if (checkDIPLocks(tx, spent, h, net, nil) == nil) != want ||
			templateTxAllowed(tx, spent, &TemplateTarget{Height: h, Net: net}) != want {
			t.Fatalf("block or template disagreement at %d", h)
		}
	}
	if checkDIPLocks(tx, []PrevOut{{}}, 121, net, nil) == nil {
		t.Fatal("unconfirmed parent credited with confirmations")
	}
	tx.Vin[0].Sequence = wire.SequenceLocktimeTypeFlag | 1
	if checkDIPLocks(tx, spent, 121, net, nil) == nil {
		t.Fatal("missing median time accepted")
	}
	j := &seqTestJournal{times: make(map[int64]uint32)}
	for i := int64(100); i <= 120; i++ {
		j.times[i] = 1000
		if i >= 115 {
			j.times[i] += 512
		}
	}
	if checkDIPLocks(tx, spent, 120, net, j) == nil || checkDIPLocks(tx, spent, 121, net, j) != nil {
		t.Fatal("relative time boundary")
	}
}
