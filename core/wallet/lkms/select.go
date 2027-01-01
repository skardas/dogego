// SPDX-License-Identifier: MIT

package lkms

import "sort"

// Skipped is a coin of a selected key that the wallet will not put in a
// new batch, with the reason. It stays in the coverage report.
type Skipped struct {
	Outpoint string `json:"outpoint"`
	Amount   int64  `json:"amount"`
	Reason   string `json:"reason"`
	Note     string `json:"note,omitempty"`
}

// Selection is the default input set for new batches of some keys.
type Selection struct {
	Eligible []Coin    `json:"-"`
	Skipped  []Skipped `json:"skipped"`
	// AlreadyCovered lists coins that an active plan already holds. The
	// wallet does not make a second plan for them.
	AlreadyCovered []string `json:"already_covered"`
}

// KeysOfCoins returns the keys (from f.Keys) that own the given coins.
func KeysOfCoins(f Facts, picked []Outpoint) []Key {
	hashOf := map[Outpoint][20]byte{}
	for _, c := range f.Coins {
		hashOf[c.Outpoint] = c.Hash
	}
	want := map[[20]byte]bool{}
	for _, o := range picked {
		if h, ok := hashOf[o]; ok {
			want[h] = true
		}
	}
	var out []Key
	for _, k := range DedupKeys(f.Keys) {
		for _, h := range k.Hashes {
			if want[h] {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// SelectInputs returns every eligible coin of the keys with a known
// public key, both address forms: confirmed, not pending, not
// conflicted, not in an active plan, not excluded, not locked by the
// user and not watch-only without a signer. Immature coinbase coins are
// eligible: the batch then waits for their maturity. Eligible coins are
// in batch order (height, txid, vout).
func SelectInputs(f Facts, keys []Key) Selection {
	hashes := map[[20]byte]bool{}
	for _, k := range keys {
		if k.Unknown() {
			continue // the public key is needed for the scriptSig
		}
		for _, h := range k.Hashes {
			hashes[h] = true
		}
	}
	covered := map[Outpoint]bool{}
	for _, p := range f.Plans {
		if p.Active {
			for _, o := range p.Outpoints {
				covered[o] = true
			}
		}
	}
	sel := Selection{Skipped: []Skipped{}, AlreadyCovered: []string{}}
	seen := map[Outpoint]bool{}
	coins := append([]Coin(nil), f.Coins...)
	sort.Slice(coins, func(i, j int) bool { return CoinLess(coins[i], coins[j]) })
	for _, c := range coins {
		if !hashes[c.Hash] || seen[c.Outpoint] {
			continue
		}
		seen[c.Outpoint] = true
		skip := func(r string) {
			sel.Skipped = append(sel.Skipped, Skipped{Outpoint: c.String(), Amount: c.Value, Reason: r})
		}
		switch {
		case c.Conflicted:
			skip("conflicted")
		case c.PendingSpend != "":
			skip("pending_spend")
		case c.PendingReceive || c.Height <= 0:
			skip(ReasonUnconfirmed)
		case covered[c.Outpoint]:
			sel.AlreadyCovered = append(sel.AlreadyCovered, c.String())
		case f.Excluded[c.Outpoint] != "":
			sel.Skipped = append(sel.Skipped, Skipped{Outpoint: c.String(), Amount: c.Value, Reason: ReasonExcluded, Note: f.Excluded[c.Outpoint]})
		case c.UserLocked:
			skip(ReasonUserLocked)
		case c.WatchOnly && !c.ExternalSigner:
			skip(ReasonWatchOnly)
		default:
			sel.Eligible = append(sel.Eligible, c)
		}
	}
	return sel
}

// Candidates turns coins into planner candidates. uncompressed tells
// which key hashes are the 65-byte form.
func Candidates(coins []Coin, keys []Key) []Candidate {
	unc := map[[20]byte]bool{}
	for _, k := range keys {
		if len(k.Hashes) == 2 {
			unc[k.Hashes[1]] = true
		}
	}
	out := make([]Candidate, len(coins))
	for i, c := range coins {
		out[i] = Candidate{Outpoint: c.Outpoint, Value: c.Value, Height: c.Height, Uncompressed: unc[c.Hash]}
	}
	return out
}
