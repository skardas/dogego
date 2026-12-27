// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package regtest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"dogego/chain"
	"dogego/secp256k1"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

// SigHashAll is SIGHASH_ALL.
const SigHashAll = 0x01

// Key is a deterministic secp256k1 test key with its regtest encodings.
type Key struct {
	Priv    *secp256k1.PrivateKey
	PubKey  []byte // 33-byte compressed public key
	Hash160 [20]byte
	Address string // regtest P2PKH (version 111)
	WIF     string // regtest WIF (version 239, compressed)
}

func regtestParams() chain.Params {
	p, err := chain.ParamsFor(chain.Regtest)
	if err != nil {
		panic(err)
	}
	return p
}

// KeyFromSecret builds a Key from a 32-byte secret.
func KeyFromSecret(secret []byte) (*Key, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("secret must be 32 bytes")
	}
	priv, pub := secp256k1.PrivKeyFromBytes(secret)
	p := regtestParams()
	k := &Key{Priv: priv, PubKey: pub.SerializeCompressed()}
	copy(k.Hash160[:], chain.Hash160(k.PubKey))
	k.Address = chain.Base58CheckEncode(p.PubkeyHashAddrID, k.Hash160[:])
	wif, err := chain.EncodeWIF(secret, p.PrivKeyWIFVersion, true)
	if err != nil {
		return nil, err
	}
	k.WIF = wif
	return k, nil
}

// KeyFromWIF decodes a regtest WIF private key.
func KeyFromWIF(wif string) (*Key, error) {
	secret, _, err := chain.DecodeWIF(wif, regtestParams().PrivKeyWIFVersion)
	if err != nil {
		return nil, err
	}
	return KeyFromSecret(secret)
}

// DeterministicKey returns key number n derived as SHA256("dogego-regtest-key-<n>").
// The same n always yields the same key, address and WIF.
func DeterministicKey(n int) *Key {
	sum := sha256.Sum256([]byte(fmt.Sprintf("dogego-regtest-key-%d", n)))
	k, err := KeyFromSecret(sum[:])
	if err != nil {
		panic(err)
	}
	return k
}

// PkScript returns the P2PKH scriptPubKey paying to k.
func (k *Key) PkScript() []byte { return chain.P2PKHScriptFromPubKeyHash(k.Hash160) }

// P2PKHScript returns the P2PKH scriptPubKey for a regtest address.
func P2PKHScript(addr string) ([]byte, error) {
	v, h, err := chain.Base58CheckDecode(addr)
	if err != nil {
		return nil, err
	}
	if v != regtestParams().PubkeyHashAddrID {
		return nil, fmt.Errorf("%s is not a regtest P2PKH address", addr)
	}
	return chain.P2PKHScriptFromPubKeyHash(h), nil
}

// OutPoint identifies a transaction output by display-order txid and index.
type OutPoint struct {
	TxID string
	Vout uint32
}

// Input is a P2PKH output to spend, with the key that can sign for it.
type Input struct {
	OutPoint
	Value    int64 // koinu; informational (legacy sighash does not commit to it)
	PkScript []byte
	Key      *Key
	Sequence uint32 // 0 means 0xffffffff
}

// Output is a transaction output.
type Output struct {
	Value    int64
	PkScript []byte
}

// TxIDToLE converts a display-order txid to internal byte order.
func TxIDToLE(txid string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(txid)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("bad txid %q", txid)
	}
	for i := 0; i < 32; i++ {
		out[i] = b[31-i]
	}
	return out, nil
}

// TxIDHex returns the display-order txid of tx.
func TxIDHex(tx *wire.Tx) string {
	h := tx.TxHash()
	b := make([]byte, 32)
	for i := 0; i < 32; i++ {
		b[i] = h[31-i]
	}
	return hex.EncodeToString(b)
}

// BuildSignedP2PKH builds a version-1 transaction spending P2PKH inputs and
// signs every input with SIGHASH_ALL. It returns the transaction and its raw hex.
func BuildSignedP2PKH(ins []Input, outs []Output, lockTime uint32) (*wire.Tx, string, error) {
	tx := &wire.Tx{Version: 1, LockTime: lockTime}
	for _, in := range ins {
		prev, err := TxIDToLE(in.TxID)
		if err != nil {
			return nil, "", err
		}
		seq := in.Sequence
		if seq == 0 {
			seq = 0xffffffff
		}
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: prev, PrevIdx: in.Vout, Sequence: seq})
	}
	for _, o := range outs {
		tx.Vout = append(tx.Vout, wire.TxOut{Value: o.Value, PkScript: o.PkScript})
	}
	sigScripts := make([][]byte, len(ins))
	for i, in := range ins {
		if in.Key == nil {
			return nil, "", fmt.Errorf("input %d: no key", i)
		}
		script := in.PkScript
		if len(script) == 0 {
			script = in.Key.PkScript()
		}
		digest, err := wire.CalcSignatureHashLegacy(script, SigHashAll, tx, i)
		if err != nil {
			return nil, "", fmt.Errorf("input %d sighash: %w", i, err)
		}
		sig := ecdsa.Sign(in.Key.Priv, digest[:]).Serialize()
		sig = append(sig, SigHashAll)
		ss := make([]byte, 0, 2+len(sig)+len(in.Key.PubKey))
		ss = append(ss, byte(len(sig)))
		ss = append(ss, sig...)
		ss = append(ss, byte(len(in.Key.PubKey)))
		ss = append(ss, in.Key.PubKey...)
		sigScripts[i] = ss
	}
	// Assemble a fresh Tx so no cached hash predates the scriptSigs.
	signed := &wire.Tx{Version: tx.Version, LockTime: tx.LockTime, Vout: tx.Vout}
	for i, vin := range tx.Vin {
		vin.Script = sigScripts[i]
		signed.Vin = append(signed.Vin, vin)
	}
	raw, err := signed.Serialize()
	if err != nil {
		return nil, "", err
	}
	return signed, hex.EncodeToString(raw), nil
}
