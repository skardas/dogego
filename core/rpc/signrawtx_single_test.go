// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/hex"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/wire"
)

func TestSignRawSingleMissingOutput(t *testing.T) {
	p, err := chain.ParamsFor(chain.RebootTestnet)
	if err != nil {
		t.Fatal(err)
	}
	sec := make([]byte, 32)
	sec[0] = 0x11
	wif, err := chain.EncodeWIF(sec, p.PrivKeyWIFVersion, true)
	if err != nil {
		t.Fatal(err)
	}
	spk := append([]byte{33}, mustPubCompressed(t, sec)...)
	spk = append(spk, 0xac)
	tx := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{1}}, {PrevHash: [32]byte{2}}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	prev := []map[string]any{}
	for _, id := range []string{"01", "02"} {
		prev = append(prev, map[string]any{"txid": strings.Repeat("00", 31) + id, "vout": 0, "scriptPubKey": hex.EncodeToString(spk)})
	}
	for _, mode := range []string{"SINGLE", "SINGLE|ANYONECANPAY", "ALL"} {
		params := p2mrRPCParams(t, hex.EncodeToString(tx.SerializeForHash()), prev, []string{wif}, mode)
		res, code, msg := execSignRawTransaction("test", nil, params)
		if code != 0 {
			t.Fatal(msg)
		}
		raw, err := hex.DecodeString(res["hex"].(string))
		if err != nil {
			t.Fatal(err)
		}
		signed, err := wire.DeserializeTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		complete := mode == "ALL"
		if res["complete"] != complete || len(signed.Vin[0].Script) == 0 || (len(signed.Vin[1].Script) > 0) != complete {
			t.Fatalf("%s: complete=%v errors=%v", mode, res["complete"], res["errors"])
		}
	}
}
