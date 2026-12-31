// SPDX-License-Identifier: MIT
// Prepare private test directories. Never point a node at the sparse archive.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func read(path string) []byte { b, err := os.ReadFile(path); check(err); return b }
func decode(s string) []byte  { b, err := hex.DecodeString(strings.TrimSpace(s)); check(err); return b }
func blocks(dir string) *store.RawBlockStore {
	rs, err := store.OpenRawBlockStoreWithOpts(dir, store.BlockStorageOpts{Layout: store.BlockLayoutBundled})
	check(err)
	return rs
}

func main() {
	root := os.Args[1]
	early := filepath.Join(root, "early")
	sparse := filepath.Join(root, "sparse")
	for _, d := range []string{early, sparse} {
		check(os.Mkdir(d, 0700))
	}
	var entries []struct {
		Height int
		Hex    string
	}
	check(json.Unmarshal(read("consensus/testdata/mainnet_field_blocks.json"), &entries))
	var chain [4][]byte
	for _, e := range entries {
		if e.Height >= 0 && e.Height < len(chain) {
			chain[e.Height] = decode(e.Hex)
		}
	}
	j, err := store.OpenHeaderChain(early, chain[0][:80])
	check(err)
	rs := blocks(early)
	for i, b := range chain {
		id := pow.BlockHashLE(b[:80])
		check(wire.ValidateBlockPayload(b, id))
		if i > 0 {
			prev := pow.BlockHashLE(chain[i-1][:80])
			if !bytes.Equal(prev[:], b[4:36]) {
				panic("broken early header chain")
			}
			check(j.AppendHeaders([][]byte{b[:80]}))
		}
		check(rs.Put(id, b))
		if i == 1 {
			check(os.WriteFile(filepath.Join(early, "rawblocks", hex.EncodeToString(id[:])+".bin"), b, 0600))
		}
	}

	// BlockCypher DOGE main 371337, six serialized transactions in block order.
	// Header and AuxPoW come from the committed mainnet_field_auxpow.json.
	const height = 371337
	raw := decode(string(read("scripts/testdata/dip/371337.hex")))
	if pow.BlockHashHex(raw[:80]) != "60323982f9c5ff1b5a954eac9dc1269352835f47c2c5222691d80f0d50dcf053" {
		panic("unexpected block")
	}
	check(wire.ValidateBlockPayload(raw, pow.BlockHashLE(raw[:80])))
	aux, ok, err := wire.ExtractAuxPowBytesFromBlock(raw)
	check(err)
	var records []struct {
		Height int
		Aux    string `json:"aux_hex"`
	}
	check(json.Unmarshal(read("consensus/testdata/mainnet_field_auxpow.json"), &records))
	if !ok || records[0].Height != height || !bytes.Equal(aux, decode(records[0].Aux)) {
		panic("AuxPoW mismatch")
	}

	// Populate real journal records for inspection. The fallback test uses a
	// separate journal with an empty slot, so it must read the full block.
	a, err := store.OpenHeaderAuxJournal(filepath.Join(early, "headers_aux.bin"), height)
	check(err)
	for i, e := range records {
		if e.Height != height+i {
			panic("out of order AuxPoW")
		}
		check(a.AppendEntries([][]byte{decode(e.Aux)}))
	}
	a.FlushOffsetIndex()
	// Only the genesis and target headers are needed for lookup. Empty
	// positions preserve the on-disk height offsets, not a synchronized chain.
	index, err := store.OpenHeaderChain(sparse, chain[0][:80])
	check(err)
	slots := make([][]byte, height)
	blank := make([]byte, 80)
	for i := range slots {
		slots[i] = blank
	}
	slots[height-1] = raw[:80]
	check(index.AppendHeaders(slots))
	check(blocks(sparse).Put(pow.BlockHashLE(raw[:80]), raw))
	empty, err := store.OpenHeaderAuxJournal(filepath.Join(sparse, "headers_aux.bin"), height+1)
	check(err)
	empty.FlushOffsetIndex()
}
