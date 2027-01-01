// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"dogego/consensus"
	"dogego/wallet/lkms"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
)

// The migration lock (§5) is separate from user locks (lockunspent). A
// coin held by an active plan never enters normal coin selection, and
// the wallet refuses to spend another coin of a protected key normally,
// because that would show the key's public key. Prefer P2MR or sponsor
// funding. This is local: another wallet with the same key is not stopped.

type lkmsProtection struct {
	locked map[string][]string // outpoint -> plans
	keys   map[[20]byte]string // key hash (both forms) -> key id
}

var (
	lkmsProtMu   sync.Mutex
	lkmsProtKey  string
	lkmsProtSave *lkmsProtection
)

// lkmsProtected returns the migration lock and the protected keys (the
// keys shown in the templates of the locking plans).
func lkmsProtected(paths *DataPaths) *lkmsProtection {
	empty := &lkmsProtection{locked: map[string][]string{}, keys: map[[20]byte]string{}}
	if paths == nil || paths.ChainDataDir == "" {
		return empty
	}
	// No state file: no migration group was ever made. Touch nothing.
	if _, err := os.Stat(filepath.Join(paths.ChainDataDir, pstbrecords.LKMSFileName)); err != nil {
		return empty
	}
	ls, err := pstbrecords.OpenLKMS(paths.ChainDataDir)
	if err != nil {
		return empty
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return empty
	}
	records := st.All()
	key := fmt.Sprintf("%s/%d/%d", paths.ChainDataDir, ls.Generation(), len(records))
	for _, r := range records {
		key += "/" + r.C
	}
	lkmsProtMu.Lock()
	defer lkmsProtMu.Unlock()
	if key == lkmsProtKey && lkmsProtSave != nil {
		return lkmsProtSave
	}
	p := &lkmsProtection{locked: ls.Locks(), keys: map[[20]byte]string{}}
	holding := map[string]bool{}
	for _, plans := range p.locked {
		for _, id := range plans {
			holding[id] = true
		}
	}
	for _, r := range records {
		if !holding[r.C] {
			continue
		}
		raw, err := hex.DecodeString(r.Base)
		if err != nil {
			continue
		}
		t0, err := wire.DeserializeTx(raw)
		if err != nil {
			continue
		}
		for _, in := range t0.Vin {
			if pub, ok := lkmsRevealedKey(in.Script); ok {
				if k, err := lkms.KeyFromPubKey(pub); err == nil {
					for _, h := range k.Hashes {
						p.keys[h] = k.ID
					}
				}
			}
		}
	}
	lkmsProtKey, lkmsProtSave = key, p
	return p
}

// excluded reports why a coin must not be picked automatically, or "".
func (p *lkmsProtection) excluded(txid string, vout uint32, script []byte) string {
	if plans := p.locked[fmt.Sprintf("%s:%d", txid, vout)]; len(plans) > 0 {
		return "migration lock"
	}
	if h, ok := lkms.P2PKHHash(script); ok {
		if id, ok := p.keys[h]; ok {
			return "spending it shows the public key of legacy key " + id + ", which a PSTB migration protects"
		}
	}
	return ""
}

// lkmsCheckPresetInputs refuses explicit inputs that are migration locked
// or belong to a protected key.
func lkmsCheckPresetInputs(paths *DataPaths, tx *wire.Tx) (int, string) {
	p := lkmsProtected(paths)
	if len(p.locked) == 0 && len(p.keys) == 0 {
		return 0, ""
	}
	for _, in := range tx.Vin {
		if consensus.IsNullOutpoint(&in) {
			continue
		}
		id := txidToRPC(in.PrevHash)
		e, _ := walletLookupOutpoint(paths, id, in.PrevIdx)
		if why := p.excluded(id, in.PrevIdx, e.PkScript); why != "" {
			return -8, fmt.Sprintf("fundrawtransaction: input %s:%d: %s. Fund from P2MR coins or a sponsor, or cancel the migration group first. To spend it anyway set allow_pstb_key_reveal", id, in.PrevIdx, why)
		}
	}
	return 0, ""
}

// lkmsCheckChange refuses change that pays a protected key: it would be
// a new coin outside the migration.
func lkmsCheckChange(paths *DataPaths, changeScript []byte) (int, string) {
	if h, ok := lkms.P2PKHHash(changeScript); ok {
		if id, ok := lkmsProtected(paths).keys[h]; ok {
			return -8, "fundrawtransaction: change would pay legacy key " + id + ", which a PSTB migration protects: set another changeAddress"
		}
	}
	return 0, ""
}
