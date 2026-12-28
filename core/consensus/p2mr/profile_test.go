// SPDX-License-Identifier: MIT
package p2mr

import "testing"

func TestDogeGoProfileV1(t *testing.T) {
	for policy, want := range map[Policy][]byte{PolicyA: {0x05}, PolicyB: {0x04}, PolicyC: {0x06}, PolicyD: {0x04, 0x06}} {
		if got := policy.Suites(); string(got) != string(want) {
			t.Fatalf("suite mapping changed: %x, want %x", got, want)
		}
	}
}
