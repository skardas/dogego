// SPDX-License-Identifier: MIT

package node

import (
	"testing"
	"time"

	"dogego/chain"
	"dogego/wire"
)

func TestChooseDMBCandidate(t *testing.T) {
	svc := map[string]uint64{
		"a": chain.ServiceNetwork | chain.ServiceWitness,
		"b": chain.ServiceNetwork | chain.ServiceDMB, // no witness
		"c": chain.ServiceNetwork | chain.ServiceWitness | chain.ServiceDMB,
	}
	look := func(a string) (uint64, bool) { s, ok := svc[a]; return s, ok }
	if got := chooseDMBCandidate("orig", []string{"a", "b", "c"}, look); got != "c" {
		t.Fatalf("got %s", got)
	}
	if got := chooseDMBCandidate("orig", []string{"a", "b", "x"}, look); got != "orig" {
		t.Fatalf("got %s", got)
	}
}

func sweepRaw(t *testing.T, tag byte) []byte {
	t.Helper()
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: [32]byte{tag}, Sequence: 0xffffffff, Witness: [][]byte{[]byte("DMS2....")}}},
		Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDMBWalletTracksOnlySweeps(t *testing.T) {
	w := &dmbWallet{pending: map[string]struct{}{}}
	w.NoteLocalTx(sweepRaw(t, 1))
	plain := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{2}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	raw, _ := plain.Serialize()
	w.NoteLocalTx(raw)
	if len(w.pending) != 1 {
		t.Fatalf("pending %d", len(w.pending))
	}
	// Disabled relay, non-DMB peers and peers without tx relay are skipped.
	now := time.Now()
	if w.PeerReady(chain.MainnetDogecoin, chain.ServiceWitness|chain.ServiceDMB, true, nil, nil, now) != nil {
		t.Fatal("sent without a pool")
	}
	SetWalletBroadcast(false)
	defer SetWalletBroadcast(true)
	if w.PeerReady(chain.Regtest, chain.ServiceWitness|chain.ServiceDMB, true, nil, func([]byte) error { return nil }, now) != nil {
		t.Fatal("sent with -walletbroadcast=0")
	}
}
