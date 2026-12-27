// Package falconpadded implements standard (randomized) Falcon-1024 with
// the fixed-length "padded" signature encoding, as specified by NIST
// round-3 Falcon and shipped by PQClean (crypto_sign/falcon-padded-1024)
// and liboqs (OQS_SIG_alg_falcon_padded_1024).
//
// Encodings:
//
//	public key  1793 bytes: 0x0A || 14-bit packed h (1024 coefficients mod q)
//	private key 2305 bytes: 0x5A || trim(f, 5 bits) || trim(g, 5 bits) || trim(F, 8 bits)
//	signature   1280 bytes: 0x3A || nonce (40 bytes) || comp(s2) || zero padding
//
// The message is hashed to a point as SHAKE256(nonce || msg), exactly as
// in the reference code (no domain separation, no pre-hash).
//
// Key generation from a seed: the 48-byte seed is absorbed into SHAKE256
// and the Falcon keygen RNG reads successive little-endian 64-bit words
// from the SHAKE256 output (FALCON_KG_CHACHA20 disabled). This is
// precisely what PQClean / liboqs crypto_sign_keypair does with the 48
// bytes it draws from randombytes(), so GenerateKey(seed) reproduces the
// NIST KAT key pairs when seed is the KAT's randombytes() output.
//
// Signing reads 40 bytes (nonce) and then 48 bytes (sampler seed) from
// rand, matching the two randombytes() calls in PQClean do_sign, so a
// deterministic rand stream reproduces reference signatures byte for
// byte.
//
// The algorithm core (keygen, FFT sampling, codecs, verification
// arithmetic) is the vendored github.com/nullun/go-falcon transliteration
// of the reference implementation, reached through its padded.go wrapper.
package falconpadded

import (
	"crypto/rand"
	"errors"
	"io"

	falcon "github.com/nullun/go-falcon"
)

const (
	logn = 10

	// PublicKeySize is the size of an encoded Falcon-1024 public key.
	PublicKeySize = 1793
	// PrivateKeySize is the size of an encoded Falcon-1024 private key.
	PrivateKeySize = 2305
	// SignatureSize is the fixed size of a Falcon-padded-1024 signature.
	SignatureSize = 1280
	// SeedSize is the seed length GenerateKey expects.
	SeedSize = 48
	// NonceSize is the length of the per-signature random nonce (salt).
	NonceSize = 40

	// SignatureHeader is the first byte of every padded signature
	// (0x30 + logn: compressed encoding, degree 1024).
	SignatureHeader = 0x30 + logn
	// PublicKeyHeader is the first byte of every public key.
	PublicKeyHeader = 0x00 + logn
	// PrivateKeyHeader is the first byte of every private key.
	PrivateKeyHeader = 0x50 + logn

	bodySize = SignatureSize - 1 - NonceSize
)

var (
	// ErrSeedSize is returned by GenerateKey for a seed that is not
	// SeedSize bytes long.
	ErrSeedSize = errors.New("falconpadded: seed must be 48 bytes")
	// ErrPrivateKey is returned by Sign for a malformed private key.
	ErrPrivateKey = errors.New("falconpadded: invalid private key")
)

// GenerateKey deterministically derives a Falcon-1024 key pair from a
// 48-byte seed (see the package documentation for the seed expansion).
func GenerateKey(seed []byte) (pk, sk []byte, err error) {
	if len(seed) != SeedSize {
		return nil, nil, ErrSeedSize
	}
	pk, sk, err = falcon.PaddedGenerateKey(logn, seed)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != PublicKeySize || len(sk) != PrivateKeySize {
		return nil, nil, errors.New("falconpadded: internal size mismatch")
	}
	return pk, sk, nil
}

// Sign produces a 1280-byte Falcon-padded-1024 signature of msg. rand
// supplies the 40-byte nonce followed by the 48-byte sampler seed; nil
// means crypto/rand.Reader.
func Sign(sk, msg []byte, rnd io.Reader) ([]byte, error) {
	if len(sk) != PrivateKeySize || sk[0] != PrivateKeyHeader {
		return nil, ErrPrivateKey
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	sig := make([]byte, SignatureSize)
	sig[0] = SignatureHeader
	if _, err := io.ReadFull(rnd, sig[1:1+NonceSize]); err != nil {
		return nil, err
	}
	err := falcon.PaddedSignBody(logn, sk, sig[1:1+NonceSize], msg, rnd, sig[1+NonceSize:])
	if errors.Is(err, falcon.ErrFormat) {
		return nil, ErrPrivateKey
	}
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// Verify reports whether sig is a valid Falcon-padded-1024 signature of
// msg under pk. It is strict: pk must be exactly PublicKeySize bytes with
// header 0x0A and canonical coefficients; sig must be exactly
// SignatureSize bytes with header 0x3A, a canonically compressed s2, and
// all padding bytes zero; and the signature vector must satisfy the
// Falcon-1024 norm bound. (PQClean additionally accepts the unpadded
// variable-length form; this function deliberately does not.) Verify
// never panics.
func Verify(pk, msg, sig []byte) bool {
	if len(pk) != PublicKeySize || pk[0] != PublicKeyHeader {
		return false
	}
	if len(sig) != SignatureSize || sig[0] != SignatureHeader {
		return false
	}
	return falcon.PaddedVerifyBody(logn, pk, sig[1:1+NonceSize], msg, sig[1+NonceSize:])
}
