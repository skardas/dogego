// SPDX-License-Identifier: MIT

package pmkb

import (
	"crypto/rand"
	"fmt"
	"io"

	"dogego/pqcrypto/musig2"
)

// JointSign runs a complete MuSig2 session locally for the given legacy
// secret keys (one per distinct signer point) and returns S over m. Fresh
// nonces are drawn from randSrc (crypto/rand when nil) for every session.
func JointSign(secrets [][32]byte, m [32]byte, randSrc io.Reader) ([JointSigSize]byte, error) {
	var out [JointSigSize]byte
	if randSrc == nil {
		randSrc = rand.Reader
	}
	bySigner := map[[33]byte][32]byte{}
	var raw [][]byte
	for _, sk := range secrets {
		pk, err := musig2.IndividualPubKey(sk)
		if err != nil {
			return out, err
		}
		bySigner[pk] = sk
		raw = append(raw, pk[:])
	}
	signers, err := SignerKeys(raw)
	if err != nil {
		return out, err
	}
	agg, _, err := musig2.KeyAgg(signers)
	if err != nil {
		return out, err
	}
	secn := make([]*musig2.SecNonce, len(signers))
	pubn := make([]musig2.PubNonce, len(signers))
	for i, pk := range signers {
		sk := bySigner[pk]
		s, p, err := musig2.NonceGen(randSrc, pk, &musig2.NonceGenOptions{SecretKey: sk[:], AggPubKey: agg[:], Msg: m[:], HasMsg: true})
		if err != nil {
			return out, err
		}
		secn[i], pubn[i] = s, p
	}
	aggNonce, err := musig2.NonceAgg(pubn)
	if err != nil {
		return out, err
	}
	sess, err := musig2.NewSession(aggNonce, signers, nil, nil, m[:])
	if err != nil {
		return out, err
	}
	psigs := make([][32]byte, len(signers))
	for i, pk := range signers {
		ps, err := sess.Sign(secn[i], bySigner[pk])
		if err != nil {
			return out, fmt.Errorf("partial signature %d: %w", i, err)
		}
		psigs[i] = ps
	}
	return sess.PartialSigAgg(psigs)
}
