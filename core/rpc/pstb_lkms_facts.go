// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/store"
	"dogego/wallet/lkms"
	"dogego/wallet/pstbrecords"
	"dogego/wire"
)

// Legacy Key Migration Safety: wallet facts. Everything here is wallet
// policy. Nothing changes what the node accepts or relays.
//
// Sources, all local: the wallet's own keys and coins, the node's UTXO
// set looked up for the exact two P2PKH scripts of each wallet key (so a
// coin paid to the other public key form is still found), the mempool,
// the saved PSTB records and the LKMS state file. There is no new chain
// index and no per-call chain scan. The key index below is rebuilt only
// when the tip, the mempool, the wallet address set or the LKMS state
// changes (receive, spend, reorg, rescan, import).

// lkmsGen is bumped by wallet events that the tip does not show
// (rescan, import). See InvalidateLKMS.
var lkmsGen atomic.Uint64

// InvalidateLKMS drops the cached legacy key index. Call it after a
// wallet import or rescan. Tip and mempool changes are seen directly.
func InvalidateLKMS() { lkmsGen.Add(1) }

type lkmsWalletKey struct {
	key   lkms.Key
	watch bool // watch-only (no private key in this wallet)
}

// lkmsIndex is the wallet-local legacy key index.
type lkmsIndex struct {
	mu       sync.Mutex
	cacheKey string
	keys     []lkmsWalletKey
	byHash   map[[20]byte]int // key hash -> index in keys
	coins    map[[20]byte][]store.UtxoDumpRow
	builds   int // for tests: number of rebuilds
}

var lkmsKeyIndex = &lkmsIndex{}

func lkmsTipKey(paths *DataPaths, j HeaderJournal) string {
	tip := paths.Utxo.TipHeight()
	hash := ""
	if j != nil {
		hash, _ = j.BestBlockHashHex()
	}
	return fmt.Sprintf("%d/%s", tip, hash)
}

// walletKeys lists the wallet's P2PKH keys: spendable keys with their
// public key, and watch-only scripts (with a public key if known).
func lkmsWalletKeys(paths *DataPaths, p chain.Params) []lkmsWalletKey {
	if paths == nil {
		return nil
	}
	var out []lkmsWalletKey
	seen := map[string]bool{}
	watchPub, _ := pstbrecords.OpenLKMS(paths.ChainDataDir)
	add := func(script []byte, watch bool) {
		h, ok := lkms.P2PKHHash(script)
		if !ok {
			return
		}
		addr := chain.Base58CheckEncode(p.PubkeyHashAddrID, h[:])
		var k lkms.Key
		if paths.WalletCompressedPubKeyForAddress != nil {
			if pub, ok := paths.WalletCompressedPubKeyForAddress(addr); ok {
				if kk, err := lkms.KeyFromPubKey(pub); err == nil && (kk.Hashes[0] == h || kk.Hashes[1] == h) {
					k = kk
				}
			}
		}
		if k.ID == "" && watch && watchPub != nil {
			// A key watched with importpubkey: the public key is known.
			if pubHex, ok := watchPub.WatchPubKey(hex.EncodeToString(h[:])); ok {
				if pub, err := hex.DecodeString(pubHex); err == nil {
					if kk, err := lkms.KeyFromPubKey(pub); err == nil && (kk.Hashes[0] == h || kk.Hashes[1] == h) {
						k = kk
					}
				}
			}
		}
		if k.ID == "" {
			if !watch {
				return // a spend script always has a key; skip odd entries
			}
			k = lkms.KeyFromAddress(addr, h)
		}
		if seen[k.ID] {
			return
		}
		seen[k.ID] = true
		out = append(out, lkmsWalletKey{key: k, watch: watch})
	}
	if paths.WalletSpendScripts != nil {
		for _, s := range paths.WalletSpendScripts() {
			add(s, false)
		}
	}
	for _, s := range rpcWalletWatchScripts(paths) {
		add(s, true)
	}
	return out
}

func (x *lkmsIndex) get(paths *DataPaths, j HeaderJournal, p chain.Params) ([]lkmsWalletKey, map[[20]byte]int, map[[20]byte][]store.UtxoDumpRow) {
	nScripts := 0
	if paths.WalletSpendScripts != nil {
		nScripts = len(paths.WalletSpendScripts())
	}
	nScripts += len(rpcWalletWatchScripts(paths))
	key := fmt.Sprintf("%p/%s/%d/%d", paths, lkmsTipKey(paths, j), nScripts, lkmsGen.Load())
	x.mu.Lock()
	defer x.mu.Unlock()
	if key == x.cacheKey && x.byHash != nil {
		return x.keys, x.byHash, x.coins
	}
	keys := lkmsWalletKeys(paths, p)
	byHash := map[[20]byte]int{}
	set := map[string]struct{}{}
	for i, k := range keys {
		for _, h := range k.key.Hashes {
			byHash[h] = i
			set[string(lkms.P2PKHScript(h))] = struct{}{}
		}
	}
	coins := map[[20]byte][]store.UtxoDumpRow{}
	if len(set) > 0 && paths.Utxo != nil {
		for _, row := range paths.Utxo.FilterRowsByScriptSet(set, 0) {
			if h, ok := lkms.P2PKHHash(row.PkScript); ok {
				coins[h] = append(coins[h], row)
			}
		}
	}
	x.cacheKey, x.keys, x.byHash, x.coins = key, keys, byHash, coins
	x.builds++
	return keys, byHash, coins
}

// lkmsMempool is a cached scan of the mempool for legacy key facts.
type lkmsMempoolScan struct {
	// spender of each outpoint "txid:vout"
	spender map[string]string
	// receives to a P2PKH key hash
	receives map[[20]byte][]lkms.Coin
	// revealed key hashes (HASH160 of the pushed public key) -> txid
	revealed map[[20]byte]string
	pubs     map[[20]byte][]byte
}

var (
	lkmsPoolMu    sync.Mutex
	lkmsPoolKey   string
	lkmsPoolCache *lkmsMempoolScan
)

func lkmsScanMempool(pool *mempool.Pool) *lkmsMempoolScan {
	empty := &lkmsMempoolScan{spender: map[string]string{}, receives: map[[20]byte][]lkms.Coin{}, revealed: map[[20]byte]string{}, pubs: map[[20]byte][]byte{}}
	if pool == nil {
		return empty
	}
	key := fmt.Sprintf("%p/%d", pool, pool.ChangeSequence())
	lkmsPoolMu.Lock()
	defer lkmsPoolMu.Unlock()
	if key == lkmsPoolKey && lkmsPoolCache != nil {
		return lkmsPoolCache
	}
	out := empty
	pool.ForEachTxID(func(_ [32]byte, raw []byte) {
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			return
		}
		id := txidToRPC(tx.TxHash())
		for _, in := range tx.Vin {
			out.spender[fmt.Sprintf("%s:%d", txidToRPC(in.PrevHash), in.PrevIdx)] = id
			if pub, ok := lkmsRevealedKey(in.Script); ok {
				h := [20]byte(chain.Hash160(pub))
				if _, seen := out.revealed[h]; !seen {
					out.revealed[h] = id
					out.pubs[h] = pub
				}
			}
		}
		for i, o := range tx.Vout {
			if h, ok := lkms.P2PKHHash(o.PkScript); ok {
				out.receives[h] = append(out.receives[h], lkms.Coin{Outpoint: lkms.Outpoint{Txid: id, Vout: uint32(i)}, Value: o.Value, Hash: h, PendingReceive: true})
			}
		}
	})
	lkmsPoolKey, lkmsPoolCache = key, out
	return out
}

// lkmsRevealedKey returns the public key a P2PKH-style scriptSig shows
// (two pushes, the last one a public key).
func lkmsRevealedKey(script []byte) ([]byte, bool) {
	if len(script) == 0 {
		return nil, false
	}
	pub, err := consensus.LastScriptPush(script)
	if err != nil || (len(pub) != 33 && len(pub) != 65) {
		return nil, false
	}
	if _, err := lkms.KeyFromPubKey(pub); err != nil {
		return nil, false
	}
	return pub, true
}

// lkmsPlan is one saved record seen as a plan.
type lkmsPlan struct {
	rec       pstbrecords.Record
	t0        *wire.Tx
	outpoints []lkms.Outpoint
	keys      []lkms.Key
	valid     bool
	unspent   bool
}

func lkmsLoadPlans(paths *DataPaths, net chain.Network, st *pstbrecords.Store) []lkmsPlan {
	if st == nil {
		return nil
	}
	genesis := consensus.GenesisWire(net)
	var out []lkmsPlan
	for _, r := range st.All() {
		p := lkmsPlan{rec: r}
		raw, err := hex.DecodeString(r.Base)
		if err == nil {
			p.t0, err = wire.DeserializeTx(raw)
		}
		if err == nil {
			c := pstb.Record(genesis, pstb.SignedID(p.t0))
			p.valid = hex.EncodeToString(c[:]) == r.C
			p.unspent = paths.Utxo != nil
			seen := map[string]bool{}
			for _, in := range p.t0.Vin {
				p.outpoints = append(p.outpoints, lkms.Outpoint{Txid: txidToRPC(in.PrevHash), Vout: in.PrevIdx})
				if paths.Utxo != nil {
					if _, ok := paths.Utxo.LookupOutpoint(in.PrevHash, in.PrevIdx); !ok {
						p.unspent = false
					}
				}
				if pub, ok := lkmsRevealedKey(in.Script); ok {
					if k, err := lkms.KeyFromPubKey(pub); err == nil && !seen[k.ID] {
						seen[k.ID] = true
						p.keys = append(p.keys, k)
					}
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// lkmsEnv collects the facts for one call.
type lkmsEnv struct {
	paths  *DataPaths
	j      HeaderJournal
	pool   *mempool.Pool
	ix     *store.TxIndex
	net    chain.Network
	params chain.Params
	st     *pstbrecords.Store
	ls     *pstbrecords.LKMSStore
	plans  []lkmsPlan
	pscan  *lkmsMempoolScan
	wkeys  []lkmsWalletKey
	wByH   map[[20]byte]int
	wCoins map[[20]byte][]store.UtxoDumpRow
}

func newLKMSEnv(net chain.Network, paths *DataPaths, j HeaderJournal, pool *mempool.Pool, ix *store.TxIndex) (*lkmsEnv, error) {
	if paths == nil || paths.Utxo == nil || paths.ChainDataDir == "" {
		return nil, fmt.Errorf("the UTXO set is not available")
	}
	p, err := chain.ParamsFor(net)
	if err != nil {
		return nil, err
	}
	st, err := pstbRecordStore(paths)
	if err != nil {
		return nil, err
	}
	ls, err := pstbrecords.OpenLKMS(paths.ChainDataDir)
	if err != nil {
		return nil, err
	}
	e := &lkmsEnv{paths: paths, j: j, pool: pool, ix: ix, net: net, params: p, st: st, ls: ls}
	e.plans = lkmsLoadPlans(paths, net, st)
	e.pscan = lkmsScanMempool(pool)
	e.wkeys, e.wByH, e.wCoins = lkmsKeyIndex.get(paths, j, p)
	e.refreshWatched()
	return e, nil
}

func (e *lkmsEnv) tip() int64 { return e.paths.Utxo.TipHeight() }

// synced: the UTXO view is at the header tip (when a header journal exists).
func (e *lkmsEnv) synced() bool {
	if e.j == nil {
		return true
	}
	h, err := e.j.TipHeight()
	return err == nil && h == e.tip()
}

func (e *lkmsEnv) scanComplete() bool {
	return e.paths.WalletIsScanning == nil || !e.paths.WalletIsScanning()
}

// isWalletKey reports whether the key's hash is in the wallet index.
func (e *lkmsEnv) isWalletKey(k lkms.Key) bool {
	for _, h := range k.Hashes {
		if _, ok := e.wByH[h]; ok {
			return true
		}
	}
	return false
}

func (e *lkmsEnv) cancelledPlans() map[string]bool {
	out := map[string]bool{}
	live := map[string]bool{}
	for _, g := range e.ls.Groups() {
		for _, p := range g.Plans {
			if g.Cancelled {
				out[p] = true
			} else {
				live[p] = true
			}
		}
	}
	for p := range live {
		delete(out, p)
	}
	return out
}

// keysOfRecords returns the keys shown in the saved records (all keys if
// plans is nil).
func (e *lkmsEnv) keysOfRecords(plans map[string]bool) []lkms.Key {
	var out []lkms.Key
	for _, p := range e.plans {
		if plans == nil || plans[p.rec.C] {
			out = append(out, p.keys...)
		}
	}
	return out
}

// facts builds lkms.Facts for keys. With allWallet, every wallet key that
// holds a coin or is in a plan is added.
func (e *lkmsEnv) facts(keys []lkms.Key, allWallet bool, excluded map[lkms.Outpoint]string) lkms.Facts {
	tip := e.tip()
	f := lkms.Facts{
		Tip: tip, Synced: e.synced(), ScanComplete: e.scanComplete(),
		CoinbaseMaturity: int64(consensus.LookupConsensus(e.net, max(tip, 0)).CoinbaseMaturity),
		Excluded:         excluded, KeyUnknown: map[string][]string{},
	}
	if f.CoinbaseMaturity <= 0 {
		f.CoinbaseMaturity = 30
	}
	if allWallet {
		inPlan := map[[20]byte]bool{}
		for _, k := range e.keysOfRecords(nil) {
			for _, h := range k.Hashes {
				inPlan[h] = true
			}
		}
		for _, wk := range e.wkeys {
			use := false
			for _, h := range wk.key.Hashes {
				if len(e.wCoins[h]) > 0 || len(e.pscan.receives[h]) > 0 || inPlan[h] {
					use = true
				}
			}
			if use {
				keys = append(keys, wk.key)
			}
		}
	}
	// A request may name a wallet key by one form only: use the wallet's
	// entry so both forms are checked.
	for i, k := range keys {
		for _, h := range k.Hashes {
			if wi, ok := e.wByH[h]; ok && k.Unknown() && !e.wkeys[wi].key.Unknown() {
				keys[i] = e.wkeys[wi].key
			}
		}
	}
	f.Keys = lkms.DedupKeys(keys)
	watch := map[[20]byte]bool{}
	for _, wk := range e.wkeys {
		if wk.watch {
			for _, h := range wk.key.Hashes {
				watch[h] = true
			}
		}
	}
	seen := map[lkms.Outpoint]bool{}
	addCoin := func(c lkms.Coin) {
		if seen[c.Outpoint] {
			return
		}
		seen[c.Outpoint] = true
		if sp := e.pscan.spender[c.String()]; sp != "" && !c.PendingReceive {
			c.PendingSpend = sp
		}
		f.Coins = append(f.Coins, c)
	}
	cancelled := e.cancelledPlans()
	sweeps := e.planSweepTxids()
	for _, k := range f.Keys {
		if !e.isWalletKey(k) {
			f.KeyUnknown[k.ID] = append(f.KeyUnknown[k.ID], lkms.UnknownScanIncomplete)
		}
		for _, h := range k.Hashes {
			for _, row := range e.wCoins[h] {
				c := lkms.Coin{Outpoint: lkms.Outpoint{Txid: strings.ToLower(row.TxID), Vout: row.Vout}, Value: row.Value, Height: row.Height, Coinbase: row.Coinbase, Hash: h}
				c.UserLocked = rpcWalletIsLockedOutpoint(e.paths, c.Txid, c.Vout)
				c.WatchOnly = watch[h]
				addCoin(c)
			}
			if e.isWalletKey(k) {
				for _, c := range e.pscan.receives[h] {
					addCoin(c)
				}
			}
		}
	}
	// Coins in saved records are known coins too (also for keys that are
	// not in this wallet).
	hashes := map[[20]byte]bool{}
	for _, k := range f.Keys {
		for _, h := range k.Hashes {
			hashes[h] = true
		}
	}
	for _, p := range e.plans {
		f.Plans = append(f.Plans, lkms.Plan{ID: p.rec.C, Outpoints: p.outpoints, Active: p.valid && p.unspent && !cancelled[p.rec.C]})
		if p.t0 == nil {
			continue
		}
		for i, in := range p.t0.Vin {
			ent, ok := e.paths.Utxo.LookupOutpoint(in.PrevHash, in.PrevIdx)
			h, isP2PKH := lkms.P2PKHHash(ent.PkScript)
			if !ok || !isP2PKH || !hashes[h] {
				continue
			}
			c := lkms.Coin{Outpoint: p.outpoints[i], Value: ent.Value, Height: ent.Height, Coinbase: ent.Coinbase, Hash: h}
			c.UserLocked = rpcWalletIsLockedOutpoint(e.paths, c.Txid, c.Vout)
			addCoin(c)
		}
	}
	// An unconfirmed spend by a sweep of the plan is not a conflict.
	for i := range f.Coins {
		if sp := f.Coins[i].PendingSpend; sp != "" && sweeps[sp] {
			f.Coins[i].PendingSpend = ""
		}
	}
	return f
}

// planSweepTxids lists every sweep txid the wallet saved for a record.
func (e *lkmsEnv) planSweepTxids() map[string]bool {
	out := map[string]bool{}
	for _, p := range e.plans {
		for _, fd := range p.rec.Fundings {
			if fd.SweepTxid != "" {
				out[fd.SweepTxid] = true
			}
		}
	}
	for _, g := range e.ls.Groups() {
		for _, b := range g.Batches {
			if b.SweepTxid != "" {
				out[b.SweepTxid] = true
			}
		}
	}
	return out
}

// exposure collects new evidence, stores it (never cleared) and returns
// the status and evidence of each key.
func (e *lkmsEnv) exposure(keys []lkms.Key) map[string]lkmsExposure {
	found := map[string]pstbrecords.Exposure{}
	byHash := map[[20]byte]string{}
	for _, k := range keys {
		for _, h := range k.Hashes {
			byHash[h] = k.ID
		}
	}
	note := func(id string, ex pstbrecords.Exposure) {
		if _, ok := found[id]; !ok {
			found[id] = ex
		}
	}
	// A transaction seen in this node's mempool showed the key.
	for h, txid := range e.pscan.revealed {
		if id, ok := byHash[h]; ok {
			note(id, pstbrecords.Exposure{FirstSeenTxid: txid, Source: lkms.SourceMempool, Height: e.tip()})
		}
	}
	// A sweep of this wallet was broadcast (mempool or confirmed).
	for _, p := range e.plans {
		for _, fd := range p.rec.Fundings {
			if fd.SweepTxid == "" || !(txConfirmed(e.ix, fd.SweepTxid) || (e.pool != nil && e.pool.ContainsTxID(fd.SweepTxid))) {
				continue
			}
			for _, k := range p.keys {
				if _, ok := byHash[k.Hashes[0]]; ok {
					note(k.ID, pstbrecords.Exposure{FirstSeenTxid: fd.SweepTxid, Source: lkms.SourceSweep, Height: e.tip()})
				}
			}
		}
	}
	for _, g := range e.ls.Groups() {
		for _, b := range g.Batches {
			if !b.Released {
				continue
			}
			for _, gk := range g.Keys {
				if _, ok := found[gk.KeyID]; !ok && keyListed(keys, gk.KeyID) {
					note(gk.KeyID, pstbrecords.Exposure{FirstSeenTxid: b.SweepTxid, Source: lkms.SourceSweep, Height: e.tip()})
				}
			}
		}
	}
	// Wallet history: a wallet transaction that spent a coin of the key.
	if e.paths.WalletListScannedTx != nil {
		for _, row := range e.paths.WalletListScannedTx() {
			if row.Category == "send" && e.paths.WalletTxHexLookup != nil {
				if raw, ok := e.paths.WalletTxHexLookup(row.TxID); ok {
					if b, err := hex.DecodeString(raw); err == nil {
						if tx, err := wire.DeserializeTx(b); err == nil {
							for _, in := range tx.Vin {
								if pub, ok := lkmsRevealedKey(in.Script); ok {
									if id, ok := byHash[[20]byte(chain.Hash160(pub))]; ok {
										note(id, pstbrecords.Exposure{FirstSeenTxid: row.TxID, Source: lkms.SourceWalletSpend, Height: row.BlockHeight})
									}
								}
							}
						}
					}
				}
				continue
			}
			if row.Category != "receive" || row.BlockHeight <= 0 {
				continue
			}
			h, ok := lkmsAddressHash(e.params, row.Address)
			if !ok {
				continue
			}
			id, ok := byHash[h]
			if !ok {
				continue
			}
			if _, live := e.paths.Utxo.Lookup(row.TxID, row.Vout); live || !txConfirmed(e.ix, row.TxID) {
				continue
			}
			// Any spend of a P2PKH coin shows its public key.
			note(id, pstbrecords.Exposure{Source: lkms.SourceSpentCoin, Evidence: fmt.Sprintf("%s:%d", row.TxID, row.Vout), Height: row.BlockHeight})
		}
	}
	if len(found) > 0 {
		_ = e.ls.NoteExposures(found)
	}
	pruned := corePrunedFromSummary(e.paths)
	out := map[string]lkmsExposure{}
	for _, k := range keys {
		ev, exposed := e.ls.ExposureOf(k.ID)
		incomplete := !e.isWalletKey(k) || k.Unknown() || pruned || !e.scanComplete()
		for _, wk := range e.wkeys {
			if wk.key.ID == k.ID && wk.watch {
				incomplete = true
			}
		}
		st := lkms.ExposureStatus(lkms.ExposureFacts{Exposed: exposed, HistoryIncomplete: incomplete})
		out[k.ID] = lkmsExposure{Status: st, Evidence: ev, Exposed: exposed}
	}
	return out
}

// coverage computes the exposure of the keys and the coverage report.
func (e *lkmsEnv) coverage(f *lkms.Facts, scope lkms.Scope) (lkms.Report, map[string]lkmsExposure) {
	exp := e.exposure(f.Keys)
	f.PKHVersion = e.params.PubkeyHashAddrID
	f.Exposure = map[string]lkms.ExposureFacts{}
	for id, x := range exp {
		f.Exposure[id] = lkms.ExposureFacts{Exposed: x.Exposed, FirstTxid: x.Evidence.FirstSeenTxid, HistoryIncomplete: x.Status == lkms.ExposureUnknown}
	}
	return lkms.Coverage(*f, scope), exp
}

type lkmsExposure struct {
	Status   string
	Evidence pstbrecords.Exposure
	Exposed  bool
}

func keyListed(keys []lkms.Key, id string) bool {
	for _, k := range keys {
		if k.ID == id {
			return true
		}
	}
	return false
}

func lkmsAddressHash(p chain.Params, addr string) ([20]byte, bool) {
	ver, payload, err := chain.Base58CheckDecode(addr)
	if err != nil || ver != p.PubkeyHashAddrID {
		return [20]byte{}, false
	}
	return payload, true
}

// parseLKMSKeys reads public keys (hex) or P2PKH addresses. An address of
// a wallet key is mapped to that key (both forms).
func (e *lkmsEnv) parseKeys(items []string) ([]lkms.Key, error) {
	var out []lkms.Key
	for _, s := range items {
		s = strings.TrimSpace(s)
		if b, err := hex.DecodeString(s); err == nil && (len(b) == 33 || len(b) == 65) {
			k, err := lkms.KeyFromPubKey(b)
			if err != nil {
				return nil, err
			}
			out = append(out, k)
			continue
		}
		h, ok := lkmsAddressHash(e.params, s)
		if !ok {
			return nil, fmt.Errorf("not a public key or P2PKH address: %s", s)
		}
		if i, ok := e.wByH[h]; ok {
			out = append(out, e.wkeys[i].key)
			continue
		}
		// A key shown in a saved record.
		var hit *lkms.Key
		for _, k := range e.keysOfRecords(nil) {
			if k.Hashes[0] == h || k.Hashes[1] == h {
				kk := k
				hit = &kk
				break
			}
		}
		if hit != nil {
			out = append(out, *hit)
			continue
		}
		out = append(out, lkms.KeyFromAddress(s, h))
	}
	return out, nil
}

// keysOfOutpoints finds the keys of wallet or record coins.
func (e *lkmsEnv) keysOfOutpoints(ops []lkms.Outpoint) ([]lkms.Key, error) {
	var out []lkms.Key
	for _, o := range ops {
		ent, ok := e.paths.Utxo.Lookup(o.Txid, o.Vout)
		if !ok {
			return nil, fmt.Errorf("input %s is not an unspent confirmed coin", o)
		}
		h, ok := lkms.P2PKHHash(ent.PkScript)
		if !ok {
			return nil, fmt.Errorf("input %s is not an exact P2PKH output", o)
		}
		if i, ok := e.wByH[h]; ok {
			out = append(out, e.wkeys[i].key)
			continue
		}
		found := false
		for _, k := range e.keysOfRecords(nil) {
			if k.Hashes[0] == h || k.Hashes[1] == h {
				out = append(out, k)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("input %s: its key is not in this wallet, give its public key", o)
		}
	}
	return lkms.DedupKeys(out), nil
}

func sortedOutpointStrings(ops []lkms.Outpoint) []string {
	out := make([]string, len(ops))
	for i, o := range ops {
		out[i] = o.String()
	}
	sort.Strings(out)
	return out
}

// lkmsWatched maps the key hashes of wallet and record keys to key ids,
// for the mempool hook. It is refreshed whenever facts are built.
var lkmsWatched atomic.Pointer[map[[20]byte]string]

func (e *lkmsEnv) refreshWatched() {
	m := map[[20]byte]string{}
	for _, wk := range e.wkeys {
		for _, h := range wk.key.Hashes {
			m[h] = wk.key.ID
		}
	}
	for _, k := range e.keysOfRecords(nil) {
		for _, h := range k.Hashes {
			m[h] = k.ID
		}
	}
	lkmsWatched.Store(&m)
}

// lkmsWatchMempool stores exposure evidence as soon as a transaction
// that shows a watched legacy key enters this node's mempool. The
// evidence stays even if the transaction is later dropped.
func lkmsWatchMempool(net chain.Network, paths *DataPaths, pool *mempool.Pool) {
	if pool == nil || paths == nil || paths.ChainDataDir == "" {
		return
	}
	if e, err := newLKMSEnv(net, paths, nil, nil, nil); err == nil {
		e.refreshWatched()
	}
	pool.AppendOnAdd(func(raw []byte) {
		w := lkmsWatched.Load()
		if w == nil || len(*w) == 0 {
			return
		}
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			return
		}
		found := map[string]pstbrecords.Exposure{}
		for _, in := range tx.Vin {
			pub, ok := lkmsRevealedKey(in.Script)
			if !ok {
				continue
			}
			if id, ok := (*w)[[20]byte(chain.Hash160(pub))]; ok {
				found[id] = pstbrecords.Exposure{FirstSeenTxid: txidToRPC(tx.TxHash()), Source: lkms.SourceMempool}
			}
		}
		if len(found) == 0 {
			return
		}
		if ls, err := pstbrecords.OpenLKMS(paths.ChainDataDir); err == nil {
			_ = ls.NoteExposures(found)
		}
	})
}

// lkmsInvalidateFor drops the LKMS caches for RPCs that change what the
// wallet knows (imports, rescans, abandon, pruned funds, key pool).
func lkmsInvalidateFor(method string) {
	switch method {
	case "importaddress", "importdescriptors", "importmulti", "importprivkey", "importprunedfunds", "importpubkey", "importwallet",
		"removeprunedfunds", "rescanblockchain", "abandontransaction", "lockunspent", "loadwallet", "unloadwallet", "restorewallet":
		InvalidateLKMS()
	}
}

// lkmsRememberWatchPubKey keeps the public key given to importpubkey, so
// the LKMS view knows the key of a watched address (both address forms).
func lkmsRememberWatchPubKey(paths *DataPaths, pubHex string) {
	if paths == nil || paths.ChainDataDir == "" {
		return
	}
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil {
		return
	}
	k, err := lkms.KeyFromPubKey(pub)
	if err != nil {
		return
	}
	ls, err := pstbrecords.OpenLKMS(paths.ChainDataDir)
	if err != nil {
		return
	}
	hashes := []string{hex.EncodeToString(k.Hashes[0][:]), hex.EncodeToString(k.Hashes[1][:])}
	_ = ls.AddWatchPubKey(hashes, hex.EncodeToString(pub))
}
