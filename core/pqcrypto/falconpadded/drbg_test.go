package falconpadded

import (
	"crypto/aes"
)

// nistDRBG is the AES-256 CTR_DRBG (no derivation function, no
// prediction resistance) used by the NIST PQC KAT generators
// (rng.c / randombytes_init / randombytes) and by liboqs
// OQS_randombytes_nist_kat. Test-only.
type nistDRBG struct {
	key [32]byte
	v   [16]byte
}

func (d *nistDRBG) incV() {
	for j := 15; j >= 0; j-- {
		if d.v[j] == 0xff {
			d.v[j] = 0
		} else {
			d.v[j]++
			break
		}
	}
}

func (d *nistDRBG) update(provided *[48]byte) {
	var temp [48]byte
	blk, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	for i := 0; i < 3; i++ {
		d.incV()
		blk.Encrypt(temp[16*i:], d.v[:])
	}
	if provided != nil {
		for i := range temp {
			temp[i] ^= provided[i]
		}
	}
	copy(d.key[:], temp[:32])
	copy(d.v[:], temp[32:])
}

func newNISTDRBG(entropy []byte) *nistDRBG {
	var seed [48]byte
	copy(seed[:], entropy)
	d := &nistDRBG{}
	d.update(&seed)
	return d
}

// Read implements randombytes(x, len(x)): one call, one update.
func (d *nistDRBG) Read(x []byte) (int, error) {
	blk, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	var block [16]byte
	out := x
	for len(out) > 0 {
		d.incV()
		blk.Encrypt(block[:], d.v[:])
		k := copy(out, block[:])
		out = out[k:]
	}
	d.update(nil)
	return len(x), nil
}
