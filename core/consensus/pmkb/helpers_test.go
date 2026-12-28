// SPDX-License-Identifier: MIT

package pmkb

import secp "github.com/decred/dcrd/dcrec/secp256k1/v4"

func musig2Priv(sk [32]byte) *secp.PrivateKey { return secp.PrivKeyFromBytes(sk[:]) }
