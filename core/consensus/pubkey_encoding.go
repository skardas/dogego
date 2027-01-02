// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

func isCompressedOrUncompressedPubKey(pub []byte) bool {
	if len(pub) == 33 {
		return pub[0] == 0x02 || pub[0] == 0x03
	}
	if len(pub) == 65 {
		return pub[0] == 0x04
	}
	return false
}

// checkPubKeyEncoding is Core CheckPubKeyEncoding (interpreter.cpp): under
// STRICTENC it checks only the length and the prefix byte. A key of the right
// shape that is not on the curve passes here; CheckSig then fails, so a
// non-empty signature gives NULLFAIL, as in Core.
func checkPubKeyEncoding(pub []byte, flags ScriptVerifyFlags) ScriptError {
	if flags&ScriptVerifyStrictEnc == 0 {
		return ScriptErrOK
	}
	if !isCompressedOrUncompressedPubKey(pub) {
		return ScriptErrPubKeyType
	}
	return ScriptErrOK
}
