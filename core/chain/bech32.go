// SPDX-License-Identifier: MIT

package chain

import (
	"errors"
	"fmt"
	"strings"
)

// Native witness addresses (BIP173 / BIP350). DIP-P2MR uses Bech32m for
// witness version 2 programs; version 0 would use Bech32 but is invalid on
// Dogecoin and is never encoded here.

// Bech32HRP returns the human-readable part for witness addresses on n.
func Bech32HRP(n Network) string {
	switch n {
	case MainnetDogecoin:
		return "doge"
	case RebootTestnet:
		return "tdge"
	default:
		return "dcrt"
	}
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

const (
	bech32Const  = 1
	bech32mConst = 0x2bc830a3
)

var bech32Rev = func() [128]int8 {
	var r [128]int8
	for i := range r {
		r[i] = -1
	}
	for i, c := range bech32Charset {
		r[c] = int8(i)
	}
	return r
}()

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Checksum(hrp string, data []byte, c uint32) []byte {
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(values) ^ c
	out := make([]byte, 6)
	for i := range out {
		out[i] = byte(mod>>uint(5*(5-i))) & 31
	}
	return out
}

func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	acc, bits := uint32(0), uint(0)
	maxv := uint32(1)<<to - 1
	var out []byte
	for _, v := range data {
		if uint32(v)>>from != 0 {
			return nil, errors.New("bech32: invalid data range")
		}
		acc = acc<<from | uint32(v)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(acc<<(to-bits)&maxv))
		}
	} else if bits >= from || acc<<(to-bits)&maxv != 0 {
		return nil, errors.New("bech32: invalid padding")
	}
	return out, nil
}

// EncodeSegWitAddress encodes a witness program (BIP173 for v0, BIP350
// Bech32m for v1..16).
func EncodeSegWitAddress(hrp string, version int, program []byte) (string, error) {
	if version < 0 || version > 16 {
		return "", errors.New("bech32: invalid witness version")
	}
	if len(program) < 2 || len(program) > 40 {
		return "", errors.New("bech32: invalid program length")
	}
	conv, err := convertBits(program, 8, 5, true)
	if err != nil {
		return "", err
	}
	data := append([]byte{byte(version)}, conv...)
	c := uint32(bech32mConst)
	if version == 0 {
		c = bech32Const
	}
	data = append(data, bech32Checksum(hrp, data, c)...)
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range data {
		sb.WriteByte(bech32Charset[d])
	}
	return sb.String(), nil
}

// DecodeSegWitAddress decodes and checks a witness address for hrp.
func DecodeSegWitAddress(hrp, addr string) (version int, program []byte, err error) {
	if len(addr) > 90 || len(addr) < 8 {
		return 0, nil, errors.New("bech32: invalid length")
	}
	lower, upper := strings.ToLower(addr), strings.ToUpper(addr)
	if addr != lower && addr != upper {
		return 0, nil, errors.New("bech32: mixed case")
	}
	addr = lower
	pos := strings.LastIndexByte(addr, '1')
	if pos < 1 || pos+7 > len(addr) {
		return 0, nil, errors.New("bech32: invalid separator position")
	}
	if addr[:pos] != hrp {
		return 0, nil, fmt.Errorf("bech32: wrong network prefix %q", addr[:pos])
	}
	data := make([]byte, 0, len(addr)-pos-1)
	for i := pos + 1; i < len(addr); i++ {
		c := addr[i]
		if c >= 128 || bech32Rev[c] < 0 {
			return 0, nil, errors.New("bech32: invalid character")
		}
		data = append(data, byte(bech32Rev[c]))
	}
	mod := bech32Polymod(append(bech32HRPExpand(hrp), data...))
	if len(data) < 7 {
		return 0, nil, errors.New("bech32: too short")
	}
	version = int(data[0])
	if version > 16 {
		return 0, nil, errors.New("bech32: invalid witness version")
	}
	want := uint32(bech32mConst)
	if version == 0 {
		want = bech32Const
	}
	if mod != want {
		return 0, nil, errors.New("bech32: invalid checksum")
	}
	program, err = convertBits(data[1:len(data)-6], 5, 8, false)
	if err != nil {
		return 0, nil, err
	}
	if len(program) < 2 || len(program) > 40 {
		return 0, nil, errors.New("bech32: invalid program length")
	}
	if version == 0 && len(program) != 20 && len(program) != 32 {
		return 0, nil, errors.New("bech32: invalid v0 program length")
	}
	return version, program, nil
}

// WitnessScriptPubKey builds OP_n <program>.
func WitnessScriptPubKey(version int, program []byte) []byte {
	op := byte(0)
	if version > 0 {
		op = byte(0x50 + version)
	}
	return append([]byte{op, byte(len(program))}, program...)
}

// WitnessAddressFromScript returns the Bech32m address of a native witness
// program script (versions 1..16), or "" for other scripts.
func WitnessAddressFromScript(n Network, script []byte) string {
	if len(script) < 4 || len(script) > 42 || int(script[1]) != len(script)-2 {
		return ""
	}
	var v int
	switch {
	case script[0] >= 0x51 && script[0] <= 0x60:
		v = int(script[0]) - 0x50
	default:
		return ""
	}
	a, err := EncodeSegWitAddress(Bech32HRP(n), v, script[2:])
	if err != nil {
		return ""
	}
	return a
}

// P2MRScriptFromAddress decodes a P2MR address (witness v2, 32 bytes) for n.
func P2MRScriptFromAddress(n Network, addr string) ([]byte, error) {
	v, prog, err := DecodeSegWitAddress(Bech32HRP(n), strings.TrimSpace(addr))
	if err != nil {
		return nil, err
	}
	if v != 2 || len(prog) != 32 {
		return nil, fmt.Errorf("address is witness v%d with %d-byte program, not P2MR", v, len(prog))
	}
	return WitnessScriptPubKey(v, prog), nil
}
