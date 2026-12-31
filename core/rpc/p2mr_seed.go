// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"dogego/consensus/p2mr"
	"dogego/store"
	"dogego/wallet"
	"dogego/wallet/p2mrkeys"
)

// setp2mrseed ( "mnemonic" "passphrase" {"account":n,"gap":n,"rescan":bool} )
//
// DogePQ seed v1, shared with Dogecoin Core: new P2MR keys come from a BIP39
// mnemonic at m/44'/3'/account'/5'/policy'/purpose'/index'/clause'. Without a
// mnemonic a new 24-word one is created and returned once. With a mnemonic,
// receive and change keys of every policy are recovered until `gap` keys
// without unspent outputs follow the last key with one.
func execSetP2MRSeed(paths *DataPaths, params []json.RawMessage) (interface{}, int, string) {
	var mnemonic, passphrase string
	opts := struct {
		Account *uint32 `json:"account"`
		Gap     *int    `json:"gap"`
		Rescan  *bool   `json:"rescan"`
	}{}
	if len(params) > 0 && string(params[0]) != "null" {
		if err := json.Unmarshal(params[0], &mnemonic); err != nil {
			return nil, -8, "setp2mrseed: mnemonic must be a string"
		}
	}
	if len(params) > 1 && string(params[1]) != "null" {
		if err := json.Unmarshal(params[1], &passphrase); err != nil {
			return nil, -8, "setp2mrseed: passphrase must be a string"
		}
	}
	if len(params) > 2 && string(params[2]) != "null" {
		if err := json.Unmarshal(params[2], &opts); err != nil {
			return nil, -8, "setp2mrseed: options must be an object"
		}
	}
	for _, c := range []byte(passphrase) {
		if c >= 0x80 {
			// Core has no NFKD; keep both implementations on the same bytes.
			return nil, -8, "setp2mrseed: the mnemonic passphrase must be ASCII"
		}
	}
	account, gap := uint32(0), 20
	if opts.Account != nil {
		account = *opts.Account
	}
	if opts.Gap != nil {
		gap = *opts.Gap
	}
	if gap < 1 || gap > 1000 {
		return nil, -8, "setp2mrseed: gap must be 1-1000"
	}
	created := mnemonic == ""
	if created {
		var err error
		if mnemonic, err = wallet.NewMnemonic(); err != nil {
			return nil, -4, err.Error()
		}
	} else {
		mnemonic = wallet.NormalizeMnemonic(mnemonic)
		if err := wallet.ValidateMnemonic(mnemonic); err != nil {
			return nil, -8, "setp2mrseed: " + err.Error()
		}
	}
	rescan := !created
	if opts.Rescan != nil {
		rescan = *opts.Rescan
	}
	seed, err := wallet.MnemonicToSeed(mnemonic, passphrase)
	if err != nil {
		return nil, -8, "setp2mrseed: " + err.Error()
	}
	s, err := p2mrStore(paths)
	if err != nil {
		return nil, -4, err.Error()
	}
	if err := s.SetSeed(seed, account); err != nil {
		return nil, -4, "setp2mrseed: " + err.Error()
	}
	recovered := 0
	if rescan {
		if recovered, err = recoverP2MRSeed(paths, s, gap); err != nil {
			return nil, -4, "setp2mrseed: " + err.Error()
		}
	}
	out := map[string]interface{}{"account": account, "recovered": recovered, "next": s.Seed().Next}
	if created {
		out["mnemonic"] = mnemonic
	}
	return out, 0, ""
}

// recoverP2MRSeed derives receive and change keys of every policy until gap
// keys without unspent outputs follow the last one with an unspent output.
func recoverP2MRSeed(paths *DataPaths, s *p2mrkeys.Store, gap int) (int, error) {
	type slot struct{ policy, purpose string }
	derived := map[slot]int{}
	byRoot := map[[32]byte]struct {
		slot
		index int
	}{}
	used := map[slot]int{}
	for {
		more := false
		for _, policy := range []string{"A", "B", "C", "D"} {
			for _, purpose := range []string{"receive", "change"} {
				k := slot{policy, purpose}
				want := gap
				if u, ok := used[k]; ok {
					want = u + 1 + gap
				}
				for i := derived[k]; i < want; i++ {
					e, err := s.NewAt(policy, purpose, uint32(i))
					if err != nil {
						return 0, err
					}
					root, err := hexRoot(e.Root)
					if err != nil {
						return 0, err
					}
					byRoot[root] = struct {
						slot
						index int
					}{k, i}
					more = true
				}
				if want > derived[k] {
					derived[k] = want
				}
			}
		}
		if !more {
			break
		}
		if paths == nil || paths.Utxo == nil {
			break
		}
		paths.Utxo.ForEachRow(func(row store.UtxoDumpRow) bool {
			root, ok := p2mr.ParseScriptPubKey(row.PkScript)
			if !ok {
				return true
			}
			if hit, ok := byRoot[root]; ok {
				if u, seen := used[hit.slot]; !seen || u < hit.index {
					used[hit.slot] = hit.index
				}
			}
			return true
		})
	}
	total := 0
	for k, u := range used {
		if err := s.SetNext(k.policy, k.purpose, uint32(u+1)); err != nil {
			return 0, err
		}
		total += u + 1
	}
	return total, nil
}

func hexRoot(h string) ([32]byte, error) {
	var r [32]byte
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return r, fmt.Errorf("bad root %q", h)
	}
	copy(r[:], b)
	return r, nil
}
