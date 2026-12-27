//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"testing"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/wire"
)

// TestP2MRWrappedPrograms checks P2SH-wrapped witness programs after
// activation. Wrapped P2MR and v0 always fail; the scriptSig of a wrapped
// program must be exactly the canonical push of the redeem script (Core
// WITNESS_MALLEATED_P2SH); and every wrapped-program spend is nonstandard.
// A scriptSig with an extra push used to fall through to legacy evaluation,
// where "OP_2 <32 bytes>" leaves true on the stack: anyone could spend it.
func TestP2MRWrappedPrograms(t *testing.T) {
	f := New(t)
	n := p2mrNode(f)
	n.Start()
	miner := DeterministicKey(1)
	n.Generate(p2mrH, miner.Address)
	pay := []Output{{Value: 9 * coin, PkScript: []byte{0x51}}}

	p2sh := func(redeem []byte) []byte {
		return append(append([]byte{0xa9, 0x14}, chain.Hash160(redeem)...), 0x87)
	}
	push := func(b []byte) []byte { return append([]byte{byte(len(b))}, b...) }
	p2mrRedeem := p2mr.ScriptPubKey([32]byte{5})
	v0Redeem := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{7}, 20)...)
	v1Redeem := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{7}, 32)...)

	fund := fundOutputs(t, n, 1, miner, []Output{
		{Value: 10 * coin, PkScript: p2sh(p2mrRedeem)}, // 0
		{Value: 10 * coin, PkScript: p2sh(p2mrRedeem)}, // 1
		{Value: 10 * coin, PkScript: p2sh(v0Redeem)},   // 2
		{Value: 10 * coin, PkScript: p2sh(v1Redeem)},   // 3
		{Value: 10 * coin, PkScript: p2sh(v1Redeem)},   // 4
	})
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})

	spend := func(vout uint32, scriptSig []byte) *wire.Tx {
		tx, err := UnsignedTx([]Prev{prevOf(fund, vout)}, pay)
		if err != nil {
			t.Fatal(err)
		}
		tx.Vin[0].Script = scriptSig
		return tx
	}
	for _, c := range []struct {
		what string
		tx   *wire.Tx
	}{
		{"wrapped P2MR", spend(0, push(p2mrRedeem))},
		{"wrapped P2MR with OP_0 prefix", spend(1, append([]byte{0x00}, push(p2mrRedeem)...))},
		{"wrapped P2MR with OP_1 prefix", spend(1, append([]byte{0x51}, push(p2mrRedeem)...))},
		{"wrapped v0 with OP_0 prefix", spend(2, append([]byte{0x00}, push(v0Redeem)...))},
		{"wrapped v1 with OP_0 prefix", spend(3, append([]byte{0x00}, push(v1Redeem)...))},
		{"wrapped v1 non-minimal push", spend(3, append([]byte{0x4c, byte(len(v1Redeem))}, v1Redeem...))},
	} {
		if _, err := n.SendRawTransaction(TxHex(c.tx)); err == nil {
			t.Fatalf("%s: relayed", c.what)
		}
		mineRejected(t, n, []*wire.Tx{c.tx}, BlockOptions{}, c.what)
	}
	// Canonical wrapped reserved version: consensus-valid, nonstandard.
	v1 := spend(4, push(v1Redeem))
	if _, err := n.SendRawTransaction(TxHex(v1)); err == nil {
		t.Fatal("wrapped v1 relayed")
	}
	mineOK(t, n, []*wire.Tx{v1}, BlockOptions{})
}
