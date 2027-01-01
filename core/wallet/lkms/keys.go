// SPDX-License-Identifier: MIT

// Package lkms is Legacy Key Migration Safety for DIP-PSTB wallets. It is
// wallet policy only: it never changes what nodes accept. It answers one
// question before a sweep shows a legacy public key: does the migration
// cover every coin this wallet knows for that key?
//
// This package holds the pure logic (key identity, coverage, exposure
// status, batching, readiness and fee checks). The RPC layer collects the
// wallet facts and calls it. Nothing here reads the chain.
package lkms

import (
	"encoding/hex"
	"errors"
	"strings"

	"dogego/chain"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Key is one legacy key. With a known public key it covers two P2PKH
// addresses: HASH160 of the compressed and of the uncompressed form.
// With only an address the other form cannot be derived, so coverage of
// such a key is always unknown.
type Key struct {
	// ID is the hex 33-byte compressed public key, or "addr:" + address.
	ID string
	// Pub is the compressed public key (nil for an address-only key).
	Pub []byte
	// Hashes holds HASH160(compressed), HASH160(uncompressed). An
	// address-only key has only the first entry.
	Hashes [][20]byte
	// Address is set for an address-only key.
	Address string
}

// ErrBadPubKey is returned for a public key that does not parse.
var ErrBadPubKey = errors.New("lkms: invalid public key")

// KeyFromPubKey accepts a 33- or 65-byte public key.
func KeyFromPubKey(pub []byte) (Key, error) {
	k, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return Key{}, ErrBadPubKey
	}
	c := k.SerializeCompressed()
	u := k.SerializeUncompressed()
	return Key{
		ID:     hex.EncodeToString(c),
		Pub:    c,
		Hashes: [][20]byte{[20]byte(chain.Hash160(c)), [20]byte(chain.Hash160(u))},
	}, nil
}

// KeyFromAddress is a watch-only key without a public key.
func KeyFromAddress(addr string, h160 [20]byte) Key {
	return Key{ID: "addr:" + addr, Hashes: [][20]byte{h160}, Address: addr}
}

// Unknown reports whether the key has no public key.
func (k Key) Unknown() bool { return k.Pub == nil }

// Addresses lists the P2PKH addresses of the key: compressed first, then
// uncompressed. An address-only key returns its one address.
func (k Key) Addresses(pkhVersion byte) []string {
	if k.Unknown() {
		return []string{k.Address}
	}
	out := make([]string, len(k.Hashes))
	for i, h := range k.Hashes {
		out[i] = chain.Base58CheckEncode(pkhVersion, h[:])
	}
	return out
}

// Scripts lists the exact P2PKH scripts of the key.
func (k Key) Scripts() [][]byte {
	out := make([][]byte, len(k.Hashes))
	for i, h := range k.Hashes {
		out[i] = P2PKHScript(h)
	}
	return out
}

// P2PKHScript is 76 a9 14 <h> 88 ac.
func P2PKHScript(h [20]byte) []byte {
	return append(append([]byte{0x76, 0xa9, 20}, h[:]...), 0x88, 0xac)
}

// P2PKHHash returns the key hash of an exact P2PKH script.
func P2PKHHash(script []byte) ([20]byte, bool) {
	if len(script) != 25 || script[0] != 0x76 || script[1] != 0xa9 || script[2] != 20 || script[23] != 0x88 || script[24] != 0xac {
		return [20]byte{}, false
	}
	return [20]byte(script[3:23]), true
}

// Outpoint is txid:vout with the display txid in lower case.
type Outpoint struct {
	Txid string `json:"txid"`
	Vout uint32 `json:"vout"`
}

func (o Outpoint) String() string { return o.Txid + ":" + itoa(uint64(o.Vout)) }

// ParseOutpoint reads "txid:vout".
func ParseOutpoint(s string) (Outpoint, bool) {
	i := strings.LastIndexByte(s, ':')
	if i != 64 {
		return Outpoint{}, false
	}
	if _, err := hex.DecodeString(s[:i]); err != nil {
		return Outpoint{}, false
	}
	var v uint64
	for _, c := range s[i+1:] {
		if c < '0' || c > '9' || v > 1<<32 {
			return Outpoint{}, false
		}
		v = v*10 + uint64(c-'0')
	}
	if i+1 == len(s) || v >= 1<<32 {
		return Outpoint{}, false
	}
	return Outpoint{Txid: strings.ToLower(s[:i]), Vout: uint32(v)}, true
}

// Less orders outpoints by txid, then vout.
func (o Outpoint) Less(p Outpoint) bool {
	if o.Txid != p.Txid {
		return o.Txid < p.Txid
	}
	return o.Vout < p.Vout
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
