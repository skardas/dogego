// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package node

import (
	"fmt"
	"strings"
	"sync"

	"dogego/applog"
	"dogego/pow"
	"dogego/store"
	"dogego/wire"
)

// InvalidateBlock disconnects the chain at the block before hash (Core invalidateblock).
func InvalidateBlock(j *store.HeaderJournal, aux *store.HeaderAuxJournal, policy *store.ChainPolicy, bs *BlockStoreCtx, displayHex string) error {
	if j == nil {
		return fmt.Errorf("header journal not available")
	}
	displayHex = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(displayHex), "0x"))
	height, err := j.HeightByDisplayHash(displayHex)
	if err != nil {
		return fmt.Errorf("block not found")
	}
	if height == 0 {
		return fmt.Errorf("cannot invalidate the genesis block")
	}
	tip, err := j.TipHeight()
	if err != nil {
		return err
	}
	for h := height; h <= tip; h++ {
		h80, err := j.ReadHeaderAt(h)
		if err != nil {
			return err
		}
		if policy != nil {
			if err := policy.AddInvalid(pow.BlockHashHex(h80)); err != nil {
				return err
			}
		}
	}
	keep := height - 1
	if bs != nil && bs.Raw != nil {
		stashInvalidatedBranch(j, bs.Raw, height, tip)
	}
	applog.Line("chain", fmt.Sprintf("invalidateblock: truncating to height %d (invalidated %s…)", keep, displayHex[:12]))
	if err := TruncateChainToHeight(j, aux, bs, keep); err != nil {
		return err
	}
	return nil
}

// ReconsiderBlock removes a block from the invalid set so it may be accepted again (Core reconsiderblock).
// Descendants that invalidateblock marked together with it are cleared too, like Core.
func ReconsiderBlock(policy *store.ChainPolicy, displayHex string) error {
	if policy == nil {
		return fmt.Errorf("chain policy not available")
	}
	displayHex = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(displayHex), "0x"))
	if len(displayHex) != 64 {
		return fmt.Errorf("block hash must be 64 hex characters")
	}
	if !policy.IsInvalid(displayHex) {
		return fmt.Errorf("block not found")
	}
	if err := policy.RemoveInvalid(displayHex); err != nil {
		return err
	}
	for _, b := range stashedBranchFrom(displayHex) {
		if policy.IsInvalid(b.hashHex) {
			if err := policy.RemoveInvalid(b.hashHex); err != nil {
				return err
			}
		}
	}
	return nil
}

// Invalidated-branch stash. DogeGo drops the bodies of blocks it disconnects
// (no side-branch block index like Core), so invalidateblock keeps the bodies
// of the blocks it invalidates in memory. reconsiderblock can then reconnect
// them when they still extend the active tip (Core ActivateBestChain after
// ResetBlockFailureFlags). Bounded so a deep mainnet invalidation never holds
// large amounts of memory; beyond the bound reconsiderblock only clears flags.
const (
	invalidStashMaxBlocks = 4096
	invalidStashMaxBytes  = 64 << 20
)

type stashedBlock struct {
	hashHex   string
	parentHex string
	payload   []byte
}

var (
	invalidStashMu sync.Mutex
	invalidStash   []stashedBlock // one branch, ascending height
)

func stashInvalidatedBranch(j *store.HeaderJournal, raw *store.RawBlockStore, from, tip int64) {
	var out []stashedBlock
	total := 0
	for h := from; h <= tip; h++ {
		if len(out) >= invalidStashMaxBlocks {
			return
		}
		h80, err := j.ReadHeaderAt(h)
		if err != nil || len(h80) != 80 {
			return
		}
		payload, err := raw.Get(pow.BlockHashLE(h80))
		if err != nil || len(payload) < 80 {
			// Body not stored (headers ahead of bodies): stash what is contiguous.
			break
		}
		total += len(payload)
		if total > invalidStashMaxBytes {
			return
		}
		var prev [32]byte
		copy(prev[:], h80[4:36])
		out = append(out, stashedBlock{
			hashHex:   pow.BlockHashHex(h80),
			parentHex: pow.LEUint256DisplayHex(prev[:]),
			payload:   append([]byte(nil), payload...),
		})
	}
	if len(out) == 0 {
		return
	}
	invalidStashMu.Lock()
	invalidStash = out
	invalidStashMu.Unlock()
}

// stashedBranchFrom returns the stashed blocks from displayHex to the branch tip.
func stashedBranchFrom(displayHex string) []stashedBlock {
	invalidStashMu.Lock()
	defer invalidStashMu.Unlock()
	for i, b := range invalidStash {
		if b.hashHex == displayHex {
			return append([]stashedBlock(nil), invalidStash[i:]...)
		}
	}
	return nil
}

// ReconnectReconsideredBranch resubmits the stashed blocks starting at the
// reconsidered block (or the branch root when an ancestor was reconsidered)
// when the branch root's parent is the active tip. submit connects one block
// body and returns an error when it is rejected.
func ReconnectReconsideredBranch(j *store.HeaderJournal, displayHex string, submit func(payload []byte) error) (int, error) {
	if j == nil || submit == nil {
		return 0, nil
	}
	displayHex = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(displayHex), "0x"))
	invalidStashMu.Lock()
	branch := append([]stashedBlock(nil), invalidStash...)
	invalidStashMu.Unlock()
	if len(branch) == 0 {
		return 0, nil
	}
	found := false
	for _, b := range branch {
		if b.hashHex == displayHex {
			found = true
			break
		}
	}
	if !found {
		return 0, nil
	}
	tip, err := j.TipHeight()
	if err != nil {
		return 0, err
	}
	tipH80, err := j.ReadHeaderAt(tip)
	if err != nil {
		return 0, err
	}
	if branch[0].parentHex != pow.BlockHashHex(tipH80) {
		// The active chain moved on; the branch would need a reorg, which
		// headers from peers drive in DogeGo.
		return 0, nil
	}
	n := 0
	for _, b := range branch {
		if err := submit(b.payload); err != nil {
			return n, fmt.Errorf("reconnect %s: %w", b.hashHex, err)
		}
		n++
	}
	invalidStashMu.Lock()
	invalidStash = nil
	invalidStashMu.Unlock()
	return n, nil
}

// MarkPreciousBlock marks a block as preferred in equal-work reorgs (Core preciousblock).
func MarkPreciousBlock(j *store.HeaderJournal, policy *store.ChainPolicy, displayHex string) error {
	if j == nil {
		return fmt.Errorf("header journal not available")
	}
	displayHex = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(displayHex), "0x"))
	if _, err := j.HeightByDisplayHash(displayHex); err != nil {
		return fmt.Errorf("block not found")
	}
	if policy == nil {
		return fmt.Errorf("chain policy not available")
	}
	if err := policy.SetPrecious(displayHex); err != nil {
		return err
	}
	applog.Line("chain", fmt.Sprintf("preciousblock: marked %s…", displayHex[:12]))
	return nil
}

// HeadersBatchContainsHash reports whether any decoded header matches display hash.
func HeadersBatchContainsHash(decoded []wire.DecodedHeader, displayHex string) bool {
	displayHex = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(displayHex), "0x"))
	for _, d := range decoded {
		if strings.EqualFold(pow.BlockHashHex(d.Header80), displayHex) {
			return true
		}
	}
	return false
}
