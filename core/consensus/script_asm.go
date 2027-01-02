// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"dogego/wire"
)

var scriptOpcodeByName map[string]byte

func init() {
	scriptOpcodeByName = make(map[string]byte)
	for op := 0; op <= 0xff; op++ {
		name := wire.OpcodeName(byte(op))
		if name == "" || strings.HasPrefix(name, "OP_UNKNOWN") {
			continue
		}
		scriptOpcodeByName[name] = byte(op)
		if strings.HasPrefix(name, "OP_") {
			scriptOpcodeByName[strings.TrimPrefix(name, "OP_")] = byte(op)
		}
		if op >= 0x51 && op <= 0x60 {
			scriptOpcodeByName[strconv.Itoa(int(op - 0x50))] = byte(op)
		}
	}
}

// ParseScriptASM compiles Core decodescript/asm text (script_tests.json format) to bytecode.
func ParseScriptASM(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []byte
	for _, w := range strings.Fields(s) {
		if w == "" {
			continue
		}
		if isScriptAsmDecimal(w) {
			n, err := strconv.ParseInt(w, 10, 64)
			if err != nil {
				return nil, err
			}
			out = appendScriptInt64(out, n)
			continue
		}
		if strings.HasPrefix(w, "0x") && len(w) > 2 {
			raw, err := hex.DecodeString(w[2:])
			if err != nil {
				return nil, fmt.Errorf("script asm hex: %w", err)
			}
			out = append(out, raw...)
			continue
		}
		if len(w) >= 2 && w[0] == '\'' && w[len(w)-1] == '\'' {
			out = appendScriptBytes(out, []byte(w[1:len(w)-1]))
			continue
		}
		op, ok := scriptOpcodeByName[w]
		if !ok {
			return nil, fmt.Errorf("script asm: unknown token %q", w)
		}
		out = append(out, op)
	}
	return out, nil
}

func isScriptAsmDecimal(w string) bool {
	if w == "" {
		return false
	}
	if w[0] == '-' {
		w = w[1:]
	}
	if w == "" {
		return false
	}
	for _, c := range w {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func appendScriptBytes(script []byte, data []byte) []byte {
	if len(data) == 0 {
		return append(script, 0x00)
	}
	if len(data) == 1 && data[0] >= 1 && data[0] <= 16 {
		return append(script, 0x50+data[0])
	}
	if len(data) <= 75 {
		script = append(script, byte(len(data)))
		return append(script, data...)
	}
	if len(data) <= 0xff {
		script = append(script, 0x4c, byte(len(data)))
		return append(script, data...)
	}
	if len(data) <= 0xffff {
		script = append(script, 0x4d, byte(len(data)), byte(len(data)>>8))
		return append(script, data...)
	}
	script = append(script, 0x4e,
		byte(len(data)), byte(len(data)>>8), byte(len(data)>>16), byte(len(data)>>24))
	return append(script, data...)
}

func appendScriptInt64(script []byte, n int64) []byte {
	if n == 0 {
		return append(script, 0x00)
	}
	if n == -1 {
		return append(script, 0x4f)
	}
	if n >= 1 && n <= 16 {
		return append(script, byte(0x50+n))
	}
	return appendScriptBytes(script, scriptNumPayload(n))
}

// scriptNumPayload is the raw little-endian script-number bytes (stack element), without push opcode.
func scriptNumPayload(n int64) []byte {
	return scriptNumRawBytes(n)
}

// ScriptToASM disassembles script bytecode like Core ScriptToAsmStr(script)
// (core_write.cpp:73-115), the asm of decodescript and of scriptPubKey.
func ScriptToASM(script []byte) string {
	return scriptToAsmStr(script, false)
}

// ScriptSigToASM is Core ScriptToAsmStr(scriptSig, true), the scriptSig asm
// of decoderawtransaction, getrawtransaction and getblock: a push that is a
// valid STRICTENC signature shows its sighash type as "[ALL]" and so on.
func ScriptSigToASM(script []byte) string {
	return scriptToAsmStr(script, true)
}

// coreSigHashNames is Core mapSigHashTypes (core_write.cpp:56-64).
var coreSigHashNames = map[byte]string{
	0x01: "ALL",
	0x81: "ALL|ANYONECANPAY",
	0x02: "NONE",
	0x82: "NONE|ANYONECANPAY",
	0x03: "SINGLE",
	0x83: "SINGLE|ANYONECANPAY",
}

func scriptToAsmStr(script []byte, sighashDecode bool) string {
	var b strings.Builder
	// Core CScript::IsUnspendable (script.h): OP_RETURN first, or over
	// MAX_SCRIPT_SIZE.
	unspendable := (len(script) > 0 && script[0] == 0x6a) || len(script) > maxScriptSize
	for pc := 0; pc < len(script); {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		op, data, next, ok := coreGetOp(script, pc)
		if !ok {
			b.WriteString("[error]")
			return b.String()
		}
		pc = next
		if op > 0x4e {
			b.WriteString(coreOpName(op))
			continue
		}
		if len(data) <= 4 {
			b.WriteString(strconv.FormatInt(coreScriptNumInt(data), 10))
			continue
		}
		suffix := ""
		if sighashDecode && !unspendable && checkSignatureEncoding(data, ScriptVerifyStrictEnc) == nil {
			if name, ok := coreSigHashNames[data[len(data)-1]]; ok {
				suffix = "[" + name + "]"
				data = data[:len(data)-1]
			}
		}
		b.WriteString(hex.EncodeToString(data))
		b.WriteString(suffix)
	}
	return b.String()
}

// coreGetOp is Core GetScriptOp (script.h): it fails when a push runs past
// the end of the script.
func coreGetOp(script []byte, pc int) (op byte, data []byte, next int, ok bool) {
	op = script[pc]
	pc++
	if op > 0x4e {
		return op, nil, pc, true
	}
	n := int(op)
	switch op {
	case 0x4c:
		if len(script)-pc < 1 {
			return op, nil, pc, false
		}
		n = int(script[pc])
		pc++
	case 0x4d:
		if len(script)-pc < 2 {
			return op, nil, pc, false
		}
		n = int(script[pc]) | int(script[pc+1])<<8
		pc += 2
	case 0x4e:
		if len(script)-pc < 4 {
			return op, nil, pc, false
		}
		n = int(uint32(script[pc]) | uint32(script[pc+1])<<8 | uint32(script[pc+2])<<16 | uint32(script[pc+3])<<24)
		pc += 4
	}
	if n < 0 || len(script)-pc < n {
		return op, nil, pc, false
	}
	return op, script[pc : pc+n], pc + n, true
}

// coreScriptNumInt is CScriptNum(vch, false).getint() for a push of at
// most 4 bytes (script.h): little endian, the top bit of the last byte is
// the sign.
func coreScriptNumInt(v []byte) int64 {
	if len(v) == 0 {
		return 0
	}
	var r int64
	for i, c := range v {
		r |= int64(c) << (8 * i)
	}
	if v[len(v)-1]&0x80 != 0 {
		return -(r &^ (int64(0x80) << (8 * (len(v) - 1))))
	}
	return r
}

// coreOpName is Core GetOpName (script/script.cpp): "0", "-1" and "1".."16"
// for the small numbers, "OP_UNKNOWN" for an opcode it does not name.
func coreOpName(op byte) string {
	switch {
	case op == 0x00:
		return "0"
	case op == 0x4f:
		return "-1"
	case op >= 0x51 && op <= 0x60:
		return strconv.Itoa(int(op - 0x50))
	case op == 0xff:
		return "OP_INVALIDOPCODE"
	}
	if name := wire.OpcodeName(op); strings.HasPrefix(name, "OP_") && !strings.HasPrefix(name, "OP_UNKNOWN") {
		return name
	}
	return "OP_UNKNOWN"
}
