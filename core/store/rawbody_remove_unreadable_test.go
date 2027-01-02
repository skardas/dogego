// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package store

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dogego/pow"
)

// A Put that starts after RemoveIfUnreadable found no full body must not be
// removed. Before the fix the check and the remove were two steps: submitblock
// stored the tip body between them and the connect frontier deleted it, so the
// next block failed with "missing ancestor raw blocks".
func TestRemoveIfUnreadableKeepsBodyPutDuringCheck(t *testing.T) {
	cases := []struct {
		name   string
		opts   BlockStorageOpts
		behind bool
	}{
		{"perfile", BlockStorageOpts{Layout: BlockLayoutPerFile}, false},
		{"perfile-writebehind", BlockStorageOpts{Layout: BlockLayoutPerFile}, true},
		{"bundled", BlockStorageOpts{Layout: BlockLayoutBundled}, false},
		{"bundled-writebehind", BlockStorageOpts{Layout: BlockLayoutBundled}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := OpenRawBlockStoreWithOpts(t.TempDir(), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if tc.behind {
				raw.EnableWriteBehind()
			}
			defer raw.Close()
			g80, err := pow.Header80()
			if err != nil {
				t.Fatal(err)
			}
			payload := MakeTestBlockRaw(t, g80[:])
			hash := pow.BlockHashLE(payload[:80])

			putDone := make(chan error, 1)
			putStarted := false
			SetRemoveUnreadableHookForTest(func() {
				putStarted = true
				go func() { putDone <- raw.Put(hash, payload) }()
				// Without writeMu the Put finishes here and the remove step
				// then deletes it. With writeMu the Put waits for the remove
				// step, so this wait runs out and nothing is removed.
				select {
				case err := <-putDone:
					putDone <- err
				case <-time.After(300 * time.Millisecond):
				}
			})
			defer SetRemoveUnreadableHookForTest(nil)

			removed, err := raw.RemoveIfUnreadable(hash, 80)
			if err != nil {
				t.Fatal(err)
			}
			if !putStarted {
				t.Fatal("hook did not run: no body was stored, so the check must pass it")
			}
			if err := <-putDone; err != nil {
				t.Fatalf("put: %v", err)
			}
			if removed {
				t.Fatal("RemoveIfUnreadable removed a body that was stored during its check")
			}
			if err := raw.Flush(); err != nil {
				t.Fatal(err)
			}
			if !raw.HasStoredBody(hash, 80) {
				t.Fatal("body stored during the check is gone")
			}
			got, err := raw.Get(hash)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("stored body changed")
			}
		})
	}
}

// RemoveIfUnreadable still removes a real short body, and leaves a full one.
func TestRemoveIfUnreadableRemovesStubKeepsFullBody(t *testing.T) {
	raw, err := OpenRawBlockStoreWithOpts(t.TempDir(), BlockStorageOpts{Layout: BlockLayoutPerFile})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	g80, err := pow.Header80()
	if err != nil {
		t.Fatal(err)
	}
	payload := MakeTestBlockRaw(t, g80[:])
	hash := pow.BlockHashLE(payload[:80])
	if err := raw.Put(hash, payload); err != nil {
		t.Fatal(err)
	}
	if removed, err := raw.RemoveIfUnreadable(hash, 80); err != nil || removed {
		t.Fatalf("full body: removed=%v err=%v, want kept", removed, err)
	}
	if !raw.HasStoredBody(hash, 80) {
		t.Fatal("full body should stay")
	}

	// A torn body: a file shorter than the floor and no locator.
	stubHash := hash
	stubHash[0] ^= 0xff
	stub := make([]byte, 40)
	path := filepath.Join(raw.Dir(), hex.EncodeToString(stubHash[:])+".bin")
	if err := os.WriteFile(path, stub, 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := raw.RemoveIfUnreadable(stubHash, 80)
	if err != nil {
		t.Fatal(err)
	}
	if !removed || raw.Has(stubHash) {
		t.Fatalf("stub: removed=%v has=%v, want removed", removed, raw.Has(stubHash))
	}

	// Nothing stored: nothing to remove.
	var none [32]byte
	none[0] = 1
	if removed, err := raw.RemoveIfUnreadable(none, 80); err != nil || removed {
		t.Fatalf("missing body: removed=%v err=%v", removed, err)
	}
}
