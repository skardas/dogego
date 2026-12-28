// SPDX-License-Identifier: MIT

// Package shrincs implements SHRINCS v0.2.0 (SHRINCS/shrincs-bip@aba7b302fbd9),
// a hash-based signature scheme with a stateful path (WOTS+C leaves in an
// FXMSS tree; 548 bytes for the first signature) and a stateless fallback (an
// SLH-DSA-like hypertree with FORS; 5,777 bytes). It uses only SHA-256.
//
// The encoding is byte-compatible with the Dogecoin prototype at a932417e9:
// the C++ verifier src/script/shrincs.cpp (VerifyShrincs) and the Python
// reference qa/rpc-tests/test_framework/shrincs_reference.py. Key generation
// and both signing paths are deterministic and reproduce the reference's
// vectors in testdata/vectors.json byte for byte.
//
// # Encoding
//
// Public key (48 bytes): pk_seed || sl_root || sf_root.
//
// Signature: the first byte is the indicator. 255 (StatelessIndicator) is a
// stateless signature of exactly 5,777 bytes. Any other value b is a stateful
// signature at FXMSS depth d = 255-b:
//
//	b || R(16) || leaf index (ceil(min(d,64)/8) bytes) || counter(2) || 32*16 WOTS+C || d*16 auth path
//
// so SignatureSize(b) = 17 + width + 514 + 16*d. Verify rejects any other length.
//
// # Messages and context
//
// Messages are 32 bytes (DogePQ sighashes). The prototype does not take the
// context from the wire: VerifyShrincs pins it to "dogecoin/segwit-p2mr/v1"
// (SegwitP2MRContext) for SegWit P2MR suite 0x04, and the PMKB research tools
// call the same verifier, so they share that context. Verify, SignStateful
// and SignStateless use it; VerifyContext, SignStatefulContext and
// SignStatelessContext accept any context of at most 255 bytes, as the
// reference's ctx argument does (encoded as 0x00 || len || ctx).
//
// # State
//
// A stateful leaf must never sign two different messages. The FXMSS structure
// fixed at key generation sets the number of stateful signatures:
// Unbalanced depth d gives d+1 (counter k < d signs at depth k+1, counter d at
// depth d); Balanced depth d gives 2^d, all at depth d. GenerateKey uses
// DefaultStructure (Unbalanced, depth 8), as the prototype's regtest does.
//
// PrivateKey.SignStateful takes the counter (state_ctr in the reference) from
// the caller. Keeping it durable across restarts is the caller's job; the
// key only refuses, in memory, a counter it has already used. StatefulSigner
// does the bookkeeping: it persists counter+1 through a callback before it
// signs, so a crash can waste a leaf but cannot reuse one. When the leaves
// run out (ErrStateExhausted), sign statelessly.
//
// # Differences from the reference
//
//   - Balanced trees are limited to depth MaxBalancedDepth (20). The
//     specification allows 64, but this implementation computes and caches
//     the whole tree when the key is created. Unbalanced trees support every
//     depth from 1 to 255.
//   - Messages are fixed at 32 bytes.
//   - The API names (GenerateKey, SignStateful, SignStateless, Verify) are
//     this package's own. GenerateKey takes the reference's 48-byte seed. The
//     reference's 82-byte secret key format is available through
//     PrivateKey.Bytes and ParsePrivateKey.
//
// Secret material is held in ordinary Go memory and is not zeroized.
package shrincs
