// SPDX-License-Identifier: MIT

package consensus

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/pow"
	"dogego/primitives"
	"dogego/wire"
)

// scnWitnessTx is a cheap witness transaction: a v1 (reserved) spend.
func scnWitnessTx(tag byte, item int) *wire.Tx {
	return &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: [32]byte{0xc0, tag}, Sequence: 0xffffffff, Witness: [][]byte{make([]byte, item)}}},
		Vout:    []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
	}
}

// scnCommitted returns a coinbase committing to txs with reserved value r.
func scnCommitted(txs []*wire.Tx, r []byte) *wire.Tx {
	scnCoinbaseTag++
	cb := scnCoinbase(scnCoinbaseTag, 1, []byte{0x51})
	all := append([]*wire.Tx{cb}, txs...)
	cb.Vin[0].Witness = [][]byte{r}
	c := WitnessCommitment(WitnessMerkleRoot(all), r)
	cb.Vout = append(cb.Vout, wire.TxOut{PkScript: WitnessCommitmentScript(c)})
	return cb
}

func TestScnWitnessCommitmentEdges(t *testing.T) {
	const H = 10
	withP2MRHeight(t, H)
	wtx := scnWitnessTx(1, 10)
	legacy := legacyTx([32]byte{0x77})
	zero := make([]byte, 32)
	check := func(txs []*wire.Tx) error { return CheckBlockWitness(txs, H, witnessTestNet) }

	t.Run("commitment without witness txs", func(t *testing.T) {
		cb := scnCommitted([]*wire.Tx{legacy}, zero)
		if err := check([]*wire.Tx{cb, legacy}); err != nil {
			t.Fatal(err)
		}
		// A commitment requires the reserved value even when no tx has a
		// witness.
		cb.Vin[0].Witness = nil
		if err := check([]*wire.Tx{cb, legacy}); err == nil || !strings.Contains(err.Error(), "nonce-size") {
			t.Fatalf("commitment without reserved value: %v", err)
		}
		// Coinbase-only block with a commitment.
		cb2 := scnCommitted(nil, zero)
		if err := check([]*wire.Tx{cb2}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("non-zero reserved value", func(t *testing.T) {
		r := bytes.Repeat([]byte{0xab}, 32)
		cb := scnCommitted([]*wire.Tx{wtx}, r)
		if err := check([]*wire.Tx{cb, wtx}); err != nil {
			t.Fatal(err)
		}
	})
	for _, n := range []int{0, 1, 31, 33, 64} {
		n := n
		t.Run("reserved value size", func(t *testing.T) {
			cb := scnCommitted([]*wire.Tx{wtx}, make([]byte, n))
			if err := check([]*wire.Tx{cb, wtx}); err == nil || !strings.Contains(err.Error(), "nonce-size") {
				t.Fatalf("%d-byte reserved value: %v", n, err)
			}
		})
	}
	t.Run("two reserved items", func(t *testing.T) {
		cb := scnCommitted([]*wire.Tx{wtx}, zero)
		cb.Vin[0].Witness = [][]byte{zero, zero}
		if err := check([]*wire.Tx{cb, wtx}); err == nil || !strings.Contains(err.Error(), "nonce-size") {
			t.Fatalf("two items: %v", err)
		}
	})
	t.Run("two commitment outputs, last wins", func(t *testing.T) {
		good := scnCommitted([]*wire.Tx{wtx}, zero)
		bad := WitnessCommitmentScript([32]byte{1})
		// Wrong first, right last: valid.
		cb := scnCommitted([]*wire.Tx{wtx}, zero)
		cb.Vout = []wire.TxOut{cb.Vout[0], {PkScript: bad}, good.Vout[1]}
		if WitnessCommitmentIndex(cb) != 2 {
			t.Fatal("index")
		}
		if err := check([]*wire.Tx{cb, wtx}); err != nil {
			t.Fatalf("right last: %v", err)
		}
		// Right first, wrong last: invalid.
		cb.Vout = []wire.TxOut{cb.Vout[0], good.Vout[1], {PkScript: bad}}
		if err := check([]*wire.Tx{cb, wtx}); err == nil || !strings.Contains(err.Error(), "merkle-match") {
			t.Fatalf("wrong last: %v", err)
		}
	})
	t.Run("commitment script with trailing data", func(t *testing.T) {
		cb := scnCommitted([]*wire.Tx{wtx}, zero)
		cb.Vout[1].PkScript = append(append([]byte(nil), cb.Vout[1].PkScript...), 0x01, 0x02)
		if err := check([]*wire.Tx{cb, wtx}); err != nil {
			t.Fatalf("trailing bytes after commitment: %v", err)
		}
		// 37 bytes is not a commitment: witness without commitment.
		cb.Vout[1].PkScript = cb.Vout[1].PkScript[:37]
		if WitnessCommitmentIndex(cb) != -1 {
			t.Fatal("37-byte script taken as commitment")
		}
		if err := check([]*wire.Tx{cb, wtx}); err == nil {
			t.Fatal("witness without commitment accepted")
		}
	})
	t.Run("commitment covers wtxid not txid", func(t *testing.T) {
		cb := scnCommitted([]*wire.Tx{wtx}, zero)
		w2 := scnWitnessTx(1, 11) // same txid, different witness
		if w2.TxHash() != wtx.TxHash() {
			t.Fatal("fixture")
		}
		if err := check([]*wire.Tx{cb, w2}); err == nil || !strings.Contains(err.Error(), "merkle-match") {
			t.Fatalf("changed witness: %v", err)
		}
	})
	t.Run("pre-activation commitment-shaped output", func(t *testing.T) {
		cb := scnCommitted([]*wire.Tx{legacy}, zero)
		cb.Vin[0].Witness = nil
		if err := CheckBlockWitness([]*wire.Tx{cb, legacy}, H-1, witnessTestNet); err != nil {
			t.Fatalf("OP_RETURN before activation: %v", err)
		}
	})
	t.Run("witness merkle root shapes", func(t *testing.T) {
		if WitnessMerkleRoot(nil) != ([32]byte{}) {
			t.Fatal("empty")
		}
		if WitnessMerkleRoot([]*wire.Tx{legacy}) != ([32]byte{}) {
			t.Fatal("coinbase-only root must be zero")
		}
		a := WitnessMerkleRoot([]*wire.Tx{legacy, wtx, legacy})
		b := WitnessMerkleRoot([]*wire.Tx{legacy, wtx, legacy, legacy})
		if a != b {
			t.Fatal("odd level must duplicate the last hash")
		}
	})
}

// scnAuxBlock serializes an AuxPoW block at regtest difficulty with a solo
// parent; mutate edits the parent coinbase before the parent is mined.
func scnAuxBlock(t *testing.T, height int64, txs []*wire.Tx, mutate func(*wire.Tx)) ([]byte, [32]byte) {
	t.Helper()
	const bits = 0x207fffff
	hdr := primitives.BlockHeader{Version: 0x00620104, MerkleRoot: wire.BlockMerkleRoot(txs), Timestamp: 1_700_000_000, Bits: bits}
	h80 := hdr.EncodeWire80()
	aux, err := BuildSoloAuxPow(h80[:], hdr.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(aux.Coinbase)
		// TxHash is cached on the Tx: re-decode so it is recomputed.
		cbRaw, err := aux.Coinbase.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if aux.Coinbase, err = wire.DeserializeTx(cbRaw); err != nil {
			t.Fatal(err)
		}
		m := aux.Coinbase.TxHash()
		copy(aux.ParentHeader80[36:68], m[:])
	}
	limit := LookupConsensus(chain.Regtest, height).PowLimit()
	for n := uint32(0); ; n++ {
		if n > 10_000 {
			t.Fatal("could not mine regtest parent")
		}
		binary.LittleEndian.PutUint32(aux.ParentHeader80[76:80], n)
		if pow.CheckProofOfWorkLE(pow.ScryptHashLE(aux.ParentHeader80[:]), bits, limit) == nil {
			break
		}
	}
	aux.HashBlock = pow.BlockHashLE(aux.ParentHeader80[:])
	auxWire, err := wire.SerializeAuxPow(aux)
	if err != nil {
		t.Fatal(err)
	}
	raws := make([][]byte, len(txs))
	for i, tx := range txs {
		if raws[i], err = tx.Serialize(); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := wire.SerializeBlockFromTxRaws(h80, auxWire, raws)
	if err != nil {
		t.Fatal(err)
	}
	return raw, pow.BlockHashLE(h80[:])
}

// The witness commitment must be in the Dogecoin coinbase: one in the
// AuxPoW parent coinbase does not count.
func TestScnAuxPowCommitmentOnlyInParent(t *testing.T) {
	const H = 10
	withP2MRHeight(t, H)
	wtx := scnWitnessTx(2, 10)
	// Control: commitment in the Dogecoin coinbase, AuxPoW block.
	cb := scnCommitted([]*wire.Tx{wtx}, make([]byte, 32))
	raw, id := scnAuxBlock(t, H, []*wire.Tx{cb, wtx}, nil)
	if err := CheckBlockPayload(raw, id, H, chain.Regtest); err != nil {
		t.Fatalf("AuxPoW block with Dogecoin commitment: %v", err)
	}
	// Commitment moved to the parent coinbase (with its reserved value).
	scnCoinbaseTag++
	plain := scnCoinbase(scnCoinbaseTag, 1, []byte{0x51})
	txs := []*wire.Tx{plain, wtx}
	parentCommit := func(p *wire.Tx) {
		r := make([]byte, 32)
		p.Vin[0].Witness = [][]byte{r}
		c := WitnessCommitment(WitnessMerkleRoot(txs), r)
		p.Vout = append(p.Vout, wire.TxOut{PkScript: WitnessCommitmentScript(c)})
	}
	raw, id = scnAuxBlock(t, H, txs, parentCommit)
	if err := CheckBlockPayload(raw, id, H, chain.Regtest); err == nil || !strings.Contains(err.Error(), "unexpected-witness") {
		t.Fatalf("commitment only in parent coinbase: %v", err)
	}
	// Parent coinbase witness bytes weigh 1 WU each.
	w, err := BlockWeightRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	stripped, _ := wire.BlockStrippedSizeRaw(raw)
	if w != 3*stripped+len(raw) {
		t.Fatalf("weight %d, want 3*%d+%d", w, stripped, len(raw))
	}
	_, aux, err := wire.BlockHeaderAuxFromPayload(raw)
	if err != nil || aux == nil || !aux.Coinbase.HasWitness() {
		t.Fatalf("parent coinbase witness lost: %v", err)
	}
	if got, want := len(raw)-stripped, wtxWitnessLen(aux.Coinbase)+wtxWitnessLen(wtx); got != want {
		t.Fatalf("witness bytes %d, want %d (parent + tx)", got, want)
	}
}

func wtxWitnessLen(tx *wire.Tx) int {
	full, _ := tx.Serialize()
	return len(full) - len(tx.SerializeForHash())
}

// AuxPoW blocks at exactly the stripped-size and weight limits pass; one
// byte or one weight unit more fails. The AuxPoW and header count.
func TestScnAuxPowBlockSizeAndWeightLimits(t *testing.T) {
	if testing.Short() {
		t.Skip("builds several 1 MB blocks")
	}
	const H = 10
	withP2MRHeight(t, H)
	// build returns the block with a filler output of script length L and
	// (when wit > 0) a witness tx carrying wit bytes.
	build := func(L, wit int) ([]byte, [32]byte) {
		filler := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0xf1}, Sequence: 0xffffffff}}, Vout: []wire.TxOut{{Value: 0, PkScript: make([]byte, L)}}}
		filler.Vout[0].PkScript[0] = 0x6a
		txs := []*wire.Tx{filler}
		if wit > 0 {
			txs = append(txs, scnWitnessTx(3, wit))
		}
		cb := scnCommitted(txs, make([]byte, 32))
		if wit == 0 {
			scnCoinbaseTag++
			cb = scnCoinbase(scnCoinbaseTag, 1, []byte{0x51})
		}
		return scnAuxBlock(t, H, append([]*wire.Tx{cb}, txs...), nil)
	}
	// Stripped size: solve L so the block is exactly MaxBlockBaseSize.
	L := 990_000
	for i := 0; i < 4; i++ {
		raw, _ := build(L, 0)
		sz, err := wire.BlockStrippedSizeRaw(raw)
		if err != nil {
			t.Fatal(err)
		}
		if sz == MaxBlockBaseSize {
			break
		}
		L += MaxBlockBaseSize - sz
	}
	raw, id := build(L, 0)
	if sz, _ := wire.BlockStrippedSizeRaw(raw); sz != MaxBlockBaseSize || len(raw) != MaxBlockBaseSize {
		t.Fatalf("could not hit the size limit: %d", sz)
	}
	if w, _ := BlockWeightRaw(raw); w != MaxBlockWeight {
		t.Fatalf("legacy block at size limit weighs %d", w)
	}
	if err := CheckBlockPayload(raw, id, H, chain.Regtest); err != nil {
		t.Fatalf("AuxPoW block at %d stripped bytes: %v", MaxBlockBaseSize, err)
	}
	raw, id = build(L+1, 0)
	if err := CheckBlockPayload(raw, id, H, chain.Regtest); err == nil || !strings.Contains(err.Error(), "oversize") {
		t.Fatalf("AuxPoW block at %d stripped bytes: %v", MaxBlockBaseSize+1, err)
	}
	// Weight: a smaller stripped block plus witness bytes at 1 WU each.
	L2, wit := 600_000, 1
	for i := 0; i < 4; i++ {
		raw, _ := build(L2, wit)
		w, err := BlockWeightRaw(raw)
		if err != nil {
			t.Fatal(err)
		}
		if w == MaxBlockWeight {
			break
		}
		wit += MaxBlockWeight - w
	}
	raw, id = build(L2, wit)
	if w, _ := BlockWeightRaw(raw); w != MaxBlockWeight {
		t.Fatalf("could not hit the weight limit: %d", w)
	}
	if err := CheckBlockPayload(raw, id, H, chain.Regtest); err != nil {
		t.Fatalf("AuxPoW block at %d WU: %v", MaxBlockWeight, err)
	}
	raw, id = build(L2, wit+1)
	if err := CheckBlockPayload(raw, id, H, chain.Regtest); err == nil || !strings.Contains(err.Error(), "weight") {
		t.Fatalf("AuxPoW block at %d WU: %v", MaxBlockWeight+1, err)
	}
	pb, err := wire.ParseBlock(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckBlockWeight(pb); err == nil {
		t.Fatal("parsed block over weight accepted")
	}
	if pw, _ := BlockWeight(pb); pw != MaxBlockWeight+1 {
		t.Fatalf("parsed weight %d", pw)
	}
}
