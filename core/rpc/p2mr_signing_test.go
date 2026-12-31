// SPDX-License-Identifier: MIT

package rpc

import "testing"

func TestP2MRAddressValidatedTip(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	paths := activeP2MRTestPaths(t)
	reject := func(p *DataPaths) {
		t.Helper()
		if res, code, msg := execGetNewP2MRAddress("regtest", p, nil); code != -8 || res != nil {
			t.Fatalf("issued address without validated activation block: %v %d %s", res, code, msg)
		}
	}
	reject(&DataPaths{ChainDataDir: t.TempDir()})
	paths.Utxo.SetTipHeightForTest(p2mrRPCTestH - 1)
	reject(paths)
	paths.Utxo.SetTipHeightForTest(p2mrRPCTestH)
	res, code, msg := execGetNewP2MRAddress("regtest", paths, nil)
	if code != 0 || res.(map[string]any)["policy"] != "D" {
		t.Fatalf("expected default D at activation: %v %d %s", res, code, msg)
	}
	paths.Utxo.SetTipHeightForTest(p2mrRPCTestH - 1)
	reject(paths)
}
