// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/json"
	"strings"
	"testing"

	"dogego/wallet"
)

func TestSetP2MRSeed(t *testing.T) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	raw := func(v interface{}) json.RawMessage { b, _ := json.Marshal(v); return b }

	paths := &DataPaths{ChainDataDir: t.TempDir()}
	res, code, msg := execSetP2MRSeed(paths, nil)
	if code != 0 {
		t.Fatal(msg)
	}
	words := res.(map[string]interface{})["mnemonic"].(string)
	if len(strings.Fields(words)) != 24 || wallet.ValidateMnemonic(words) != nil {
		t.Fatalf("created mnemonic %q", words)
	}
	if _, code, _ := execSetP2MRSeed(paths, nil); code == 0 {
		t.Fatal("second seed accepted")
	}

	abandon := strings.Repeat("abandon ", 11) + "about"
	paths = &DataPaths{ChainDataDir: t.TempDir()}
	if _, code, msg := execSetP2MRSeed(paths, []json.RawMessage{raw(abandon), raw("p\u00e4ss")}); code == 0 || !strings.Contains(msg, "ASCII") {
		t.Fatalf("non-ASCII passphrase: %d %s", code, msg)
	}
	if _, code, _ := execSetP2MRSeed(paths, []json.RawMessage{raw(strings.Repeat("abandon ", 12))}); code == 0 {
		t.Fatal("bad checksum accepted")
	}
	// Without a UTXO set, recovery derives gap keys and nothing is used.
	res, code, msg = execSetP2MRSeed(paths, []json.RawMessage{raw(abandon), raw(""), raw(map[string]int{"gap": 2})})
	if code != 0 {
		t.Fatal(msg)
	}
	if _, ok := res.(map[string]interface{})["mnemonic"]; ok {
		t.Fatal("mnemonic echoed on restore")
	}
	s, err := p2mrStore(paths)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Entries()); n != 16 { // 4 policies x 2 purposes x gap 2
		t.Fatalf("recovered %d entries", n)
	}
	e, err := s.New("A", false, "")
	if err != nil || e.Root != "6869cd2c305de5ad8d58e6bac86270d4d7113c4a0b884538f5b1801de829e669" {
		t.Fatalf("first A key after recovery: %+v %v", e, err)
	}
}
