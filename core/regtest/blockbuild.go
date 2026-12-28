// SPDX-License-Identifier: MIT

package regtest

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"time"

	"dogego/consensus"
	"dogego/pow"
	"dogego/primitives"
	"dogego/wire"
)

// BlockOptions control a hand-built block.
type BlockOptions struct {
	// NoWitnessCommitment leaves witness data uncommitted (invalid from
	// P2MR activation when any tx has a witness).
	NoWitnessCommitment bool
	// CoinbaseValue defaults to 1 DOGE (anything up to subsidy + fees is valid).
	CoinbaseValue int64
	// CoinbaseScript defaults to OP_TRUE.
	CoinbaseScript []byte
	// Mutate, when set, runs on the transaction list after the commitment
	// is added and before the merkle root is computed.
	Mutate func(txs []*wire.Tx)
}

type headerInfo struct {
	Hash   string `json:"hash"`
	Height int64  `json:"height"`
	Time   int64  `json:"time"`
	Bits   string `json:"bits"`
}

// BuildBlock builds a regtest block on n's tip containing txs (in order),
// with a BIP141 witness commitment when P2MR is active at height and any tx
// carries witness data. It returns the serialized block and its height.
func BuildBlock(n *Node, txs []*wire.Tx, opts BlockOptions) ([]byte, int64, error) {
	var tip string
	if err := n.RPC.Call(&tip, "getbestblockhash"); err != nil {
		return nil, 0, err
	}
	var hi headerInfo
	if err := n.RPC.Call(&hi, "getblockheader", tip, true); err != nil {
		return nil, 0, err
	}
	height := hi.Height + 1
	value := opts.CoinbaseValue
	if value == 0 {
		value = 100_000_000
	}
	spk := opts.CoinbaseScript
	if len(spk) == 0 {
		spk = []byte{0x51}
	}
	cb := consensus.BuildCoinbaseTx(height, value, spk)
	all := append([]*wire.Tx{cb}, txs...)
	if !opts.NoWitnessCommitment {
		addCommitment(all)
	}
	if opts.Mutate != nil {
		opts.Mutate(all)
	}
	prev, err := TxIDToLE(tip)
	if err != nil {
		return nil, 0, err
	}
	ts := hi.Time + 1
	if now := time.Now().Unix(); now > ts {
		ts = now
	}
	h := primitives.BlockHeader{
		Version:    0x00620004,
		PrevBlock:  prev,
		MerkleRoot: wire.BlockMerkleRoot(all),
		Timestamp:  uint32(ts),
		Bits:       0x207fffff,
	}
	var h80 [80]byte
	for nonce := uint32(0); ; nonce++ {
		h.Nonce = nonce
		h80 = h.EncodeWire80()
		if pow.CheckProofOfWorkLE(pow.ScryptHashLE(h80[:]), h.Bits, pow.RegtestPowLimitHex) == nil {
			break
		}
		if nonce == 1<<24 {
			return nil, 0, fmt.Errorf("no PoW solution")
		}
	}
	var buf bytes.Buffer
	buf.Write(h80[:])
	if err := wire.WriteCompactSize(&buf, uint64(len(all))); err != nil {
		return nil, 0, err
	}
	for _, tx := range all {
		b, err := tx.Serialize()
		if err != nil {
			return nil, 0, err
		}
		buf.Write(b)
	}
	return buf.Bytes(), height, nil
}

// SubmitBlock submits a raw block and returns the node's rejection reason
// ("" when accepted).
func SubmitBlock(n *Node, raw []byte) (string, error) {
	var res any
	if err := n.RPC.Call(&res, "submitblock", hex.EncodeToString(raw)); err != nil {
		return err.Error(), nil
	}
	if res == nil {
		return "", nil
	}
	return fmt.Sprint(res), nil
}

// MineTxs builds and submits a block with txs and reports whether the tip
// moved to it.
func MineTxs(n *Node, txs []*wire.Tx, opts BlockOptions) (accepted bool, reason string, err error) {
	before, err := blockCount(n)
	if err != nil {
		return false, "", err
	}
	raw, _, err := BuildBlock(n, txs, opts)
	if err != nil {
		return false, "", err
	}
	reason, err = SubmitBlock(n, raw)
	if err != nil {
		return false, reason, err
	}
	after, err := blockCount(n)
	if err != nil {
		return false, reason, err
	}
	return after == before+1, reason, nil
}

func blockCount(n *Node) (int64, error) {
	var h int64
	err := n.RPC.Call(&h, "getblockcount")
	return h, err
}

// BlockHashDisplay returns the display hash of a serialized block's header.
func BlockHashDisplay(raw []byte) string {
	h := pow.BlockHashLE(raw[:80])
	b := make([]byte, 32)
	for i := range b {
		b[i] = h[31-i]
	}
	return hex.EncodeToString(b)
}

// addCommitment adds the BIP141 commitment when any transaction carries
// witness data. The node under test decides whether that is valid at the
// block's height; this process does not know the node's -p2mrheight.
func addCommitment(txs []*wire.Tx) {
	has := false
	for _, tx := range txs[1:] {
		has = has || tx.HasWitness()
	}
	if !has {
		return
	}
	reserved := make([]byte, 32)
	txs[0].Vin[0].Witness = [][]byte{reserved}
	c := consensus.WitnessCommitment(consensus.WitnessMerkleRoot(txs), reserved)
	txs[0].Vout = append(txs[0].Vout, wire.TxOut{PkScript: consensus.WitnessCommitmentScript(c)})
}
