// SPDX-License-Identifier: MIT

package rpc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/p2mr"
	"dogego/store"
	"dogego/wire"
)

const p2mrRPCTestH = int64(120)

func activeP2MRTestPaths(t *testing.T) *DataPaths {
	u := store.NewUtxoCache()
	u.SetTipHeightForTest(p2mrRPCTestH)
	return &DataPaths{ChainDataDir: t.TempDir(), Utxo: u}
}

func p2mrRPCSchedule(t *testing.T, h int64) {
	t.Setenv("DOGEGO_SHRINCS_GUARD_DIR", t.TempDir())
	t.Helper()
	old := consensus.P2MRActivationHeight(chain.Regtest)
	if err := consensus.SetRegtestP2MRHeight(h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = consensus.SetRegtestP2MRHeight(old) })
}

func p2mrRPCParams(t *testing.T, vals ...any) []json.RawMessage {
	t.Helper()
	out := make([]json.RawMessage, len(vals))
	for i, v := range vals {
		if r, ok := v.(json.RawMessage); ok {
			out[i] = r
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = b
	}
	return out
}

// p2mrRPCNewKey creates a keystore entry and returns its scriptPubKey hex.
func p2mrRPCNewKey(t *testing.T, paths *DataPaths, policy string, stateful bool) string {
	t.Helper()
	res, code, msg := execGetNewP2MRAddress("regtest", paths, p2mrRPCParams(t, policy, stateful))
	if code != 0 {
		t.Fatalf("getnewp2mraddress %s/%v: %d %s", policy, stateful, code, msg)
	}
	return res.(map[string]interface{})["scriptPubKey"].(string)
}

// p2mrRPCNextPositions returns next_position of every stateful key by root.
func p2mrRPCNextPositions(t *testing.T, paths *DataPaths) map[string]float64 {
	t.Helper()
	res, code, msg := execListP2MRAddresses("regtest", paths)
	if code != 0 {
		t.Fatalf("listp2mraddresses: %d %s", code, msg)
	}
	b, _ := json.Marshal(res)
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, r := range rows {
		for i, k := range r["keys"].([]any) {
			if np, ok := k.(map[string]any)["next_position"]; ok {
				out[fmt.Sprintf("%s/%d", r["root"], i)] = np.(float64)
			}
		}
	}
	return out
}

func p2mrRPCUnsigned(t *testing.T, prevs ...[32]byte) string {
	t.Helper()
	tx := &wire.Tx{Version: 1}
	for _, p := range prevs {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: p, PrevIdx: 0, Sequence: 0xffffffff})
	}
	tx.Vout = []wire.TxOut{{Value: 9 * 100_000_000, PkScript: append([]byte{0x76, 0xa9, 0x14}, append(make([]byte, 20), 0x88, 0xac)...)}}
	b, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func p2mrRPCPrev(prev [32]byte, spkHex string, amount any) map[string]any {
	return map[string]any{"txid": txidToRPC(prev), "vout": 0, "scriptPubKey": spkHex, "amount": amount}
}

func TestP2MRRPCGetNewAddressNegatives(t *testing.T) {
	paths := activeP2MRTestPaths(t)
	p2mrRPCSchedule(t, consensus.NoActivationHeight)
	if _, code, msg := execGetNewP2MRAddress("regtest", paths, nil); code == 0 || !strings.Contains(msg, "not scheduled") {
		t.Fatalf("unscheduled network: code=%d msg=%q", code, msg)
	}
	if _, code, _ := execGetNewP2MRAddress("main", paths, nil); code == 0 {
		t.Fatal("mainnet issued a P2MR address")
	}
	p2mrRPCSchedule(t, p2mrRPCTestH)
	for _, c := range []struct {
		what   string
		params []json.RawMessage
	}{
		{"unknown policy", p2mrRPCParams(t, "E")},
		{"empty policy", p2mrRPCParams(t, "")},
		{"numeric policy", p2mrRPCParams(t, 2)},
		{"stateful A", p2mrRPCParams(t, "A", true)},
		{"stateful C", p2mrRPCParams(t, "C", true)},
		{"stateful not bool", p2mrRPCParams(t, "B", "yes")},
		{"label not string", p2mrRPCParams(t, "B", false, 7)},
	} {
		if res, code, msg := execGetNewP2MRAddress("regtest", paths, c.params); code == 0 {
			t.Fatalf("%s: accepted: %v", c.what, res)
		} else {
			t.Logf("%s: %d %s", c.what, code, msg)
		}
	}
	res, code, _ := execListP2MRAddresses("regtest", paths)
	if code != 0 || len(res.([]interface{})) != 0 {
		t.Fatalf("failed calls left keystore entries: %v", res)
	}
	// Lower-case policy is accepted and normalized.
	if _, code, msg := execGetNewP2MRAddress("regtest", paths, p2mrRPCParams(t, " d ")); code != 0 {
		t.Fatalf("policy ' d ': %d %s", code, msg)
	}
}

// TestP2MRRPCSignNegatives: malformed input never signs, and nothing that
// fails reserves (burns) a stateful SHRINCS position.
func TestP2MRRPCSignNegatives(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	paths := activeP2MRTestPaths(t)
	spk := p2mrRPCNewKey(t, paths, "B", true)
	before := p2mrRPCNextPositions(t, paths)
	if len(before) != 1 {
		t.Fatalf("stateful positions %v", before)
	}
	prev := [32]byte{1}
	unsigned := p2mrRPCUnsigned(t, prev)
	otherRoot := hex.EncodeToString(p2mr.ScriptPubKey([32]byte{0xee}))

	for _, c := range []struct {
		what   string
		params []json.RawMessage
	}{
		{"no params", nil},
		{"hex not a string", p2mrRPCParams(t, 5)},
		{"bad hex", p2mrRPCParams(t, "zz")},
		{"odd hex", p2mrRPCParams(t, unsigned[:len(unsigned)-1])},
		{"not a tx", p2mrRPCParams(t, "00")},
		{"truncated tx", p2mrRPCParams(t, unsigned[:20])},
		{"missing prevout", p2mrRPCParams(t, unsigned)},
		{"prevtxs not array", p2mrRPCParams(t, unsigned, map[string]any{"txid": "x"})},
		{"prevtxs other outpoint", p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev([32]byte{2}, spk, 10)})},
		{"prevtxs bad spk hex", p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev(prev, "zz", 10)})},
		{"prevtxs negative amount", p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev(prev, spk, -1)})},
		{"prevtxs amount string", p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev(prev, spk, "ten")})},
	} {
		if res, code, msg := execSignP2MRTransaction("regtest", paths, c.params); code == 0 {
			t.Fatalf("%s: accepted: %v", c.what, res)
		} else {
			t.Logf("%s: %d %s", c.what, code, msg)
		}
		if after := p2mrRPCNextPositions(t, paths); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Fatalf("%s: stateful position moved %v -> %v", c.what, before, after)
		}
	}

	t.Run("prevtxs amount above MaxMoney", func(t *testing.T) {
		res, code, _ := execSignP2MRTransaction("regtest", paths, p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev(prev, spk, 1e12)}))
		if code == 0 {
			t.Fatalf("amount 1e12 DOGE accepted: %v", res)
		}
		if after := p2mrRPCNextPositions(t, paths); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Fatalf("stateful position moved %v -> %v", before, after)
		}
	})

	// A root the keystore does not own: not signed, incomplete, no position used.
	res, code, msg := execSignP2MRTransaction("regtest", paths, p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev(prev, otherRoot, 10)}))
	if code != 0 {
		t.Fatalf("foreign root: %d %s", code, msg)
	}
	m := res.(map[string]interface{})
	if m["complete"] != false || m["signed"] != 0 || m["errors"] == nil {
		t.Fatalf("foreign root result %v", m)
	}
	if after := p2mrRPCNextPositions(t, paths); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("foreign root moved stateful position %v -> %v", before, after)
	}

	// A good call uses exactly one position.
	res, code, msg = execSignP2MRTransaction("regtest", paths, p2mrRPCParams(t, unsigned, []any{p2mrRPCPrev(prev, spk, 10)}))
	if code != 0 || res.(map[string]interface{})["complete"] != true {
		t.Fatalf("good sign: %v %d %s", res, code, msg)
	}
	for k, v := range p2mrRPCNextPositions(t, paths) {
		if v != before[k]+1 {
			t.Fatalf("position after one signature %v, before %v", v, before[k])
		}
	}
}

// TestP2MRRPCSignMixedInputs signs a P2PKH + P2MR transaction: only the
// P2MR input gets a witness, an existing P2PKH scriptSig is kept, and the
// P2MR signature does not depend on the P2PKH scriptSig (so the legacy input
// can be signed before or after).
func TestP2MRRPCSignMixedInputs(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	paths := activeP2MRTestPaths(t)
	spk := p2mrRPCNewKey(t, paths, "A", false)
	legacySpk := hex.EncodeToString(append([]byte{0x76, 0xa9, 0x14}, append(bytes.Repeat([]byte{3}, 20), 0x88, 0xac)...))
	pL, pM := [32]byte{0x10}, [32]byte{0x20}
	prevtxs := []any{p2mrRPCPrev(pL, legacySpk, 5), p2mrRPCPrev(pM, spk, 10)}
	unsigned := p2mrRPCUnsigned(t, pL, pM)

	sign := func(hexTx string) *wire.Tx {
		t.Helper()
		res, code, msg := execSignP2MRTransaction("regtest", paths, p2mrRPCParams(t, hexTx, prevtxs))
		if code != 0 {
			t.Fatalf("sign: %d %s", code, msg)
		}
		m := res.(map[string]interface{})
		if m["signed"] != 1 {
			t.Fatalf("signed %v", m)
		}
		b, _ := hex.DecodeString(m["hex"].(string))
		tx, err := wire.DeserializeTx(b)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	a := sign(unsigned)
	if len(a.Vin[0].Witness) != 0 || len(a.Vin[1].Witness) == 0 {
		t.Fatalf("witness placement: legacy %d items, p2mr %d items", len(a.Vin[0].Witness), len(a.Vin[1].Witness))
	}
	// Legacy input already carries a scriptSig (signed first).
	b0, _ := hex.DecodeString(unsigned)
	pre, _ := wire.DeserializeTx(b0)
	pre.Vin[0].Script = []byte{0x01, 0xab, 0x01, 0xcd}
	preB, _ := pre.Serialize()
	b := sign(hex.EncodeToString(preB))
	if !bytes.Equal(b.Vin[0].Script, pre.Vin[0].Script) {
		t.Fatalf("legacy scriptSig changed: %x", b.Vin[0].Script)
	}
	if len(b.Vin[1].Script) != 0 {
		t.Fatal("P2MR input kept a scriptSig")
	}
	// Policy A is P-521 (randomized ECDSA), so compare the verifiable digest
	// instead of bytes: the witness from the first order must verify on the
	// transaction carrying the legacy scriptSig.
	b.Vin[1].Witness = a.Vin[1].Witness
	spkB, _ := hex.DecodeString(spk)
	legacyB, _ := hex.DecodeString(legacySpk)
	so := []p2mr.SpentOutput{{Value: 5 * 100_000_000, PkScript: legacyB}, {Value: 10 * 100_000_000, PkScript: spkB}}
	cache, err := p2mr.NewSigHashCache(b, so)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := p2mr.ParseScriptPubKey(spkB)
	if _, err := p2mr.VerifyInput(p2mr.InputContext{Tx: b, Index: 1, Cache: cache, Genesis: consensus.GenesisWire(chain.Regtest)}, root); err != nil {
		t.Fatalf("P2MR witness depends on the legacy scriptSig: %v", err)
	}
}

// TestP2MRRPCSignConcurrentStateful signs on one stateful key from many
// goroutines: every call succeeds and each uses its own position.
func TestP2MRRPCSignConcurrentStateful(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	paths := activeP2MRTestPaths(t)
	spk := p2mrRPCNewKey(t, paths, "B", true)
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan string, n)
	sigs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			prev := [32]byte{0x40, byte(i)}
			params := p2mrRPCParams(t, p2mrRPCUnsigned(t, prev), []any{p2mrRPCPrev(prev, spk, 10)})
			res, code, msg := execSignP2MRTransaction("regtest", paths, params)
			if code != 0 {
				errs <- msg
				return
			}
			m := res.(map[string]interface{})
			if m["complete"] != true {
				errs <- fmt.Sprint(m)
				return
			}
			b, _ := hex.DecodeString(m["hex"].(string))
			tx, err := wire.DeserializeTx(b)
			if err != nil {
				errs <- err.Error()
				return
			}
			sigs <- hex.EncodeToString(tx.Vin[0].Witness[1])
		}(i)
	}
	wg.Wait()
	close(errs)
	close(sigs)
	for e := range errs {
		t.Fatalf("concurrent sign: %s", e)
	}
	seen := map[string]bool{}
	for s := range sigs {
		if seen[s] {
			t.Fatal("two calls produced the same signer item")
		}
		seen[s] = true
	}
	for k, v := range p2mrRPCNextPositions(t, paths) {
		if v != n {
			t.Fatalf("%s next_position %v after %d signatures", k, v, n)
		}
	}
}

func TestP2MRRPCValidateAddressEdges(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	p, err := chain.ParamsFor(chain.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	hrp := chain.Bech32HRP(chain.Regtest)
	enc := func(v int, prog []byte) string {
		a, err := chain.EncodeSegWitAddress(hrp, v, prog)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	v2 := enc(2, bytes.Repeat([]byte{9}, 32))
	va := func(addr string) map[string]interface{} {
		return validateAddressResult("regtest", nil, addr, p, nil)
	}
	r := va(v2)
	if r["isvalid"] != true || r["scriptPubKey"].(map[string]interface{})["type"] != "witness_v2_p2mr" || r["ismine"] != false {
		t.Fatalf("v2/32: %v", r)
	}
	if r := va(strings.ToUpper(v2)); r["isvalid"] != true || r["address"] != v2 {
		t.Fatalf("upper-case v2: %v", r)
	}
	mixed := strings.ToUpper(v2[:6]) + v2[6:]
	if r := va(mixed); r["isvalid"] != false {
		t.Fatalf("mixed-case bech32 accepted: %v", r)
	}
	if r := va(enc(0, bytes.Repeat([]byte{9}, 20))); r["isvalid"] != false {
		t.Fatalf("witness v0 address valid (v0 spends always fail): %v", r)
	}
	if r := va(enc(0, bytes.Repeat([]byte{9}, 32))); r["isvalid"] != false {
		t.Fatalf("witness v0/32 address valid: %v", r)
	}
	r = va(enc(1, bytes.Repeat([]byte{9}, 32)))
	if r["isvalid"] != false {
		t.Fatalf("v1 accepted: %v", r)
	}
	other, _ := chain.EncodeSegWitAddress(chain.Bech32HRP(chain.MainnetDogecoin), 2, bytes.Repeat([]byte{9}, 32))
	if main, _, _ := ValidateAddressString("main", other); main["isvalid"] != false {
		t.Fatal("unscheduled mainnet address accepted")
	}
	if r := va(other); r["isvalid"] != false {
		t.Fatalf("mainnet P2MR address valid on regtest: %v", r)
	}
	// createrawtransaction refuses a non-32-byte v2 output; validateaddress
	// must not call it valid either (a v2 spend needs the 32-byte program,
	// so coins sent there are lost).
	for _, l := range []int{20, 33, 40} {
		a := enc(2, bytes.Repeat([]byte{9}, l))
		if _, code, _ := buildUnsignedTxFromRPC("regtest", nil, map[string]json.RawMessage{a: json.RawMessage("1")}, 0, 1, nil); code == 0 {
			t.Fatalf("createrawtransaction paid v2/%d", l)
		}
	}
	t.Run("v2 wrong length", func(t *testing.T) {
		for _, l := range []int{20, 33, 40} {
			if r := va(enc(2, bytes.Repeat([]byte{9}, l))); r["isvalid"] != false {
				t.Fatalf("v2/%d address valid: %v", l, r)
			}
		}
	})
}

func TestP2MRRPCDecodeScriptV2Lengths(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	for _, c := range []struct {
		script []byte
		p2mr   bool
	}{
		{append([]byte{0x52, 0x20}, bytes.Repeat([]byte{1}, 32)...), true},
		{append([]byte{0x52, 0x14}, bytes.Repeat([]byte{1}, 20)...), false},
		{append([]byte{0x52, 0x21}, bytes.Repeat([]byte{1}, 33)...), false},
		{append([]byte{0x52, 0x1f}, bytes.Repeat([]byte{1}, 31)...), false},
		{append([]byte{0x51, 0x20}, bytes.Repeat([]byte{1}, 32)...), false},
		{append([]byte{0x00, 0x20}, bytes.Repeat([]byte{1}, 32)...), false},
		// 0x52 followed by a non-push: not a witness program at all.
		{append([]byte{0x52, 0x4c, 0x20}, bytes.Repeat([]byte{1}, 32)...), false},
	} {
		out, code, msg := execDecodeScript("regtest", p2mrRPCParams(t, hex.EncodeToString(c.script)))
		if code != 0 {
			t.Fatalf("%x: %d %s", c.script, code, msg)
		}
		if got := out["type"] == "witness_v2_p2mr"; got != c.p2mr {
			t.Fatalf("%x: type %v", c.script, out["type"])
		}
	}
}

func TestP2MRRPCCreateRawTransactionP2MROutput(t *testing.T) {
	addr := chain.WitnessAddressFromScript(chain.Regtest, p2mr.ScriptPubKey([32]byte{7}))
	in := []json.RawMessage{json.RawMessage(`{"txid":"` + strings.Repeat("11", 32) + `","vout":0}`)}
	outs := map[string]json.RawMessage{addr: json.RawMessage("1")}
	p2mrRPCSchedule(t, consensus.NoActivationHeight)
	if _, code, msg := buildUnsignedTxFromRPC("regtest", in, outs, 0, 1, nil); code == 0 || !strings.Contains(msg, "not enabled") {
		t.Fatalf("unscheduled network built a P2MR output: %d %s", code, msg)
	}
	p2mrRPCSchedule(t, p2mrRPCTestH)
	paths := activeP2MRTestPaths(t)
	paths.Utxo.SetTipHeightForTest(p2mrRPCTestH - 1)
	if _, code, _ := buildUnsignedTxFromRPC("regtest", in, outs, 0, 1, nil, paths); code == 0 {
		t.Fatal("created a premature payment")
	}
	if _, code, _ := execGetNewP2MRAddress("regtest", paths, nil); code == 0 {
		t.Fatal("issued a premature address")
	}
	paths.Utxo.SetTipHeightForTest(p2mrRPCTestH)
	tx, code, msg := buildUnsignedTxFromRPC("regtest", in, outs, 0, 1, nil, paths)
	if code != 0 {
		t.Fatalf("scheduled network: %d %s", code, msg)
	}
	if !bytes.Equal(tx.Vout[0].PkScript, p2mr.ScriptPubKey([32]byte{7})) || tx.Vout[0].Value != 100_000_000 {
		t.Fatalf("output %x %d", tx.Vout[0].PkScript, tx.Vout[0].Value)
	}
	// A mainnet-HRP P2MR address is not an output for regtest.
	main, _ := chain.EncodeSegWitAddress(chain.Bech32HRP(chain.MainnetDogecoin), 2, bytes.Repeat([]byte{7}, 32))
	if _, code, _ := buildUnsignedTxFromRPC("regtest", in, map[string]json.RawMessage{main: json.RawMessage("1")}, 0, 1, nil); code == 0 {
		t.Fatal("mainnet P2MR address accepted on regtest")
	}
}

func TestP2MRStatelessOverride(t *testing.T) {
	p2mrRPCSchedule(t, p2mrRPCTestH)
	paths := activeP2MRTestPaths(t)
	spk := p2mrRPCNewKey(t, paths, "B", true)
	before := fmt.Sprint(p2mrRPCNextPositions(t, paths))
	prev := [32]byte{1}
	res, code, msg := execSignP2MRTransaction("regtest", paths, p2mrRPCParams(t, p2mrRPCUnsigned(t, prev), []any{p2mrRPCPrev(prev, spk, 10)}, map[string]any{"stateless": true}))
	if code != 0 || res.(map[string]any)["complete"] != true {
		t.Fatalf("stateless signing failed: %s", msg)
	}
	if fmt.Sprint(p2mrRPCNextPositions(t, paths)) != before {
		t.Fatal("consumed a position")
	}
}

func TestP2MRDeploymentsAndCookbook(t *testing.T) {
	p2mrRPCSchedule(t, 120)
	heights := map[string]int64{"p2mr": 120}
	examples := map[string]int{"signp2mrtransaction": 3, "getnewp2mraddress": 3}

	oldCommit, old := consensus.PSTBCommitHeight(chain.Regtest), consensus.PSTBActivationHeight(chain.Regtest)
	if err := consensus.SetRegtestPSTBHeights(125, 140); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = consensus.SetRegtestPSTBHeights(oldCommit, old) })
	heights["pstb"] = 140
	heights["pstbcommit"] = 125
	examples["createpstbrecord"] = 3
	examples["createpstbsweep"] = 3
	examples["getpstbanchor"] = 1
	examples["createpstbrefund"] = 2

	j := &memJournal{tip: 0, count: 1, hdrs: [][]byte{make([]byte, 80)}}
	result, code, msg := execGetDeploymentInfo(j, nil, nil, "regtest", nil)
	if code != 0 {
		t.Fatal(msg)
	}
	deps := result.(map[string]any)["deployments"].(map[string]any)
	for name, h := range heights {
		dep, ok := deps[name].(map[string]any)
		if !ok || dep["height"] != h || dep["active"] != false {
			t.Fatalf("deployment %s: %v", name, dep)
		}
		for _, tip := range []int64{h - 1, h} {
			soft, _ := BuildSoftforksForTip(nil, tip, chain.Regtest)
			found := false
			for _, item := range soft {
				m := item.(map[string]any)
				if m["id"] == name {
					found = m["reject"].(map[string]any)["status"] == (tip >= h)
				}
			}
			if !found {
				t.Fatalf("%s at %d: %v", name, tip, soft)
			}
		}
	}
	for name, n := range examples {
		if got := len(CookbookExampleParams(name)); got != n {
			t.Fatalf("%s: %d params", name, got)
		}
	}
}
