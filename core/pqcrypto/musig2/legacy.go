// SPDX-License-Identifier: MIT

package musig2

import (
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// ErrInvalidLegacyKey is returned by NormalizeLegacyKey for any encoding that
// legacy consensus would not accept as a valid secp256k1 public key.
var ErrInvalidLegacyKey = errors.New("musig2: invalid legacy secp256k1 public key")

// NormalizeLegacyKey parses a legacy secp256k1 public key encoding and returns
// its 33-byte compressed form, suitable as a BIP 327 KeyAgg input.
//
// Accepted encodings (exactly what libsecp256k1's secp256k1_ec_pubkey_parse,
// and therefore Bitcoin Core / Dogecoin Core CPubKey verification, accepts):
//
//   - 33 bytes, prefix 0x02/0x03 (compressed), X < p and on the curve;
//   - 65 bytes, prefix 0x04 (uncompressed), X,Y < p and on the curve;
//   - 65 bytes, prefix 0x06/0x07 (hybrid), as uncompressed but the prefix must
//     match the parity of Y (0x06 even, 0x07 odd).
//
// Hybrid keys are accepted on purpose: Dogecoin Core 1.14 (Bitcoin Core 0.14
// lineage) verifies legacy P2PKH/CHECKSIG with secp256k1_ec_pubkey_parse,
// which accepts 0x06/0x07 (see secp256k1_eckey_pubkey_parse). Rejecting them
// is only done by the SCRIPT_VERIFY_STRICTENC *policy* flag
// (IsCompressedOrUncompressedPubKey), not by consensus, so a hybrid-key P2PKH
// output is spendable on chain. Callers that want policy-strict behaviour can
// reject b[0] == 0x06 || b[0] == 0x07 themselves.
//
// Everything else (other lengths or prefixes, off-curve points, coordinates
// >= p, wrong hybrid parity) is rejected.
func NormalizeLegacyKey(b []byte) ([33]byte, error) {
	var out [33]byte
	switch {
	case len(b) == 33 && (b[0] == 0x02 || b[0] == 0x03):
	case len(b) == 65 && (b[0] == 0x04 || b[0] == 0x06 || b[0] == 0x07):
	default:
		return out, ErrInvalidLegacyKey
	}
	// decred's ParsePubKey implements the same rules: range checks, on-curve
	// check, and hybrid parity check.
	pk, err := secp.ParsePubKey(b)
	if err != nil {
		return out, ErrInvalidLegacyKey
	}
	copy(out[:], pk.SerializeCompressed())
	return out, nil
}
