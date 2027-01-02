// SPDX-License-Identifier: MIT

package consensus

import (
	"encoding/hex"
	"testing"
)

// Core ScriptToAsmStr (core_write.cpp:73-115) with GetOpName
// (script/script.cpp:16-153): pushes of up to 4 bytes print as CScriptNum,
// "0", "-1" and "1".."16" for the small opcodes, OP_ names for the rest,
// "OP_UNKNOWN" for unnamed opcodes and "[error]" where GetOp fails. Each
// want is what a real Core node returned from decodescript for the hex.
func TestScriptToASMCore(t *testing.T) {
	sig := "3044022075bf866cc55a6ebfd9201850f87081c1175259b5d11b091e1ed1bf2c2499de7602207e1559c39ba148f7ca554371f43bbb22f0e6555f9cd436764dd69d84ed5490d0"
	for _, c := range []struct{ hex, want string }{
		{"76a914bd05f9fe98f24ec846f3b04b337351c25ce205c688ac", "OP_DUP OP_HASH160 bd05f9fe98f24ec846f3b04b337351c25ce205c6 OP_EQUALVERIFY OP_CHECKSIG"},
		{"0105", "5"},
		{"02e803", "1000"},
		{"0181", "-1"},
		{"04ffffffff", "-2147483647"},
		{"0480000000", "128"},
		{"4f", "-1"},
		{"00", "0"},
		{"51", "1"},
		{"60", "16"},
		{"6a0b68656c6c6f20776f726c64", "OP_RETURN 68656c6c6f20776f726c64"},
		{"4c03010203", "197121"},
		{"4d0300010203", "197121"},
		{"4e03000000010203", "197121"},
		{"0201", "[error]"},
		{"4c", "[error]"},
		{"4d01", "[error]"},
		{"ba", "OP_UNKNOWN"},
		{"ff", "OP_INVALIDOPCODE"},
		{"b1b2b0b9", "OP_CHECKLOCKTIMEVERIFY OP_CHECKSEQUENCEVERIFY OP_NOP1 OP_NOP10"},
		{"50", "OP_RESERVED"},
		{"89", "OP_RESERVED1"},
		{"6a47" + sig + "01", "OP_RETURN " + sig + "01"},
		{"47" + sig + "01", sig + "01"},
		{"0500000000ff", "00000000ff"},
		{"050000008000", "0000008000"},
	} {
		b, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatal(err)
		}
		if got := ScriptToASM(b); got != c.want {
			t.Errorf("%s: %q, want %q", c.hex, got, c.want)
		}
	}
}

// Core TxToUniv prints a scriptSig with ScriptToAsmStr(scriptSig, true)
// (core_write.cpp:166, rpc/rawtransaction.cpp:88): a valid STRICTENC
// signature push shows its sighash type in brackets, but not in a script
// that starts with OP_RETURN. The first want is the vin asm a real Core
// node returned from decoderawtransaction.
func TestScriptSigToASMCore(t *testing.T) {
	sig := "3044022075bf866cc55a6ebfd9201850f87081c1175259b5d11b091e1ed1bf2c2499de7602207e1559c39ba148f7ca554371f43bbb22f0e6555f9cd436764dd69d84ed5490d0"
	pub := "02b344eb60bba4b88ae2a7c6f9b5da14d67e1e3f97ce1ec2974f6692f5515ae001"
	for _, c := range []struct{ hex, want string }{
		{"47" + sig + "0121" + pub, sig + "[ALL] " + pub},
		{"47" + sig + "81", sig + "[ALL|ANYONECANPAY]"},
		{"47" + sig + "03", sig + "[SINGLE]"},
		{"47" + sig + "04", sig + "04"},
		{"6a47" + sig + "01", "OP_RETURN " + sig + "01"},
	} {
		b, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatal(err)
		}
		if got := ScriptSigToASM(b); got != c.want {
			t.Errorf("%s: %q, want %q", c.hex, got, c.want)
		}
	}
}
