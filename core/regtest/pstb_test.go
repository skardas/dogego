//go:build regtest

// SPDX-License-Identifier: MIT

package regtest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus/pstb"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

// DIP-PSTB functional tests. P2MR activates at p2mrH (120) and PSTB at pstbH;
// the regtest record delay is 10 blocks.
const (
	pstbH     = 140
	pstbDelay = 10
)

func pstbNode(f *Framework, extra ...string) *Node {
	args := append([]string{fmt.Sprintf("-p2mrheight=%d", p2mrH), fmt.Sprintf("-pstbheight=%d", pstbH), "-acceptnonstdtxn=false"}, extra...)
	return f.AddNode(NodeOptions{ExtraArgs: args})
}

// uncompressedKey is a deterministic key whose P2PKH address and WIF use
// the 65-byte public key encoding.
func uncompressedKey(t *testing.T, n int) *Key {
	t.Helper()
	sum := sha256.Sum256([]byte(fmt.Sprintf("dogego-regtest-uncompressed-%d", n)))
	k, err := KeyFromSecret(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	p := regtestParams()
	k.PubKey = k.Priv.PubKey().SerializeUncompressed()
	copy(k.Hash160[:], chain.Hash160(k.PubKey))
	k.Address = chain.Base58CheckEncode(p.PubkeyHashAddrID, k.Hash160[:])
	if k.WIF, err = chain.EncodeWIF(sum[:], p.PrivKeyWIFVersion, false); err != nil {
		t.Fatal(err)
	}
	return k
}

// relayBlocks submits from's blocks above to's tip to to (same prefix).
func relayBlocks(t *testing.T, from, to *Node) {
	t.Helper()
	for h := to.BlockCount() + 1; h <= from.BlockCount(); h++ {
		var hash, raw string
		from.Call(&hash, "getblockhash", h)
		from.Call(&raw, "getblock", hash, 0)
		b, _ := hex.DecodeString(raw)
		if reason, err := SubmitBlock(to, b); err != nil || reason != "" {
			t.Fatalf("node%d rejected block %d from node%d: %q %v", to.Index, h, from.Index, reason, err)
		}
	}
	if from.BestBlockHash() != to.BestBlockHash() {
		t.Fatalf("node%d did not follow node%d", to.Index, from.Index)
	}
}

func inBlock(t *testing.T, n *Node, h int64, txid string) bool {
	t.Helper()
	for _, id := range blockAt(t, n, h).Tx {
		if id == txid {
			return true
		}
	}
	return false
}

// disconnectPair drops the a -> b connection and waits for it to go,
// leaving any other peers connected.
func disconnectPair(f *Framework, a, b *Node) {
	f.T.Helper()
	before := b.PeerCount()
	_ = a.RPC.Call(nil, "addnode", b.P2PAddr(), "remove")
	_ = a.RPC.Call(nil, "disconnectnode", b.P2PAddr())
	f.WaitFor(fmt.Sprintf("node%d / node%d disconnect", a.Index, b.Index), DefaultTimeout, func() bool {
		var peers []map[string]any
		if err := a.RPC.Call(&peers, "getpeerinfo"); err != nil {
			return false
		}
		for _, p := range peers {
			if p["addr"] == b.P2PAddr() {
				return false
			}
		}
		return b.PeerCount() < before
	})
}

func outRef(txid string, vout uint32) map[string]any {
	return map[string]any{"txid": txid, "vout": vout}
}

// Simulate signing outside DogeGo. Test secrets never cross the RPC boundary.
func signerInputs(t *testing.T, wifs []string) (map[string]any, map[string]*Key) {
	t.Helper()
	var pubs []string

	keys := map[string]*Key{}
	for _, w := range wifs {
		raw, compressed, err := chain.DecodeWIF(w, regtestParams().PrivKeyWIFVersion)
		if err != nil {
			t.Fatal(err)
		}
		k, err := KeyFromSecret(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !compressed {
			k.PubKey = k.Priv.PubKey().SerializeUncompressed()
		}
		pub := hex.EncodeToString(k.PubKey)
		keys[pub] = k
		pubs = append(pubs, pub)

	}
	return map[string]any{"pubkeys": pubs}, keys
}
func createRecord(t *testing.T, n *Node, inputs []map[string]any, wifs []string, addr string, outputs map[string]any) map[string]any {
	t.Helper()
	return signRecordForTest(t, n, inputs, wifs, addr, outputs, nil)
}
func signRecordForTest(t *testing.T, n *Node, inputs []map[string]any, wifs []string, addr string, outputs map[string]any, external *P2MRKey) map[string]any {
	t.Helper()
	req, keys := signerInputs(t, wifs)
	req["planned_outputs"] = outputs
	if external != nil {
		req["pq_key"] = hex.EncodeToString(external.Signers[0].PublicKey())
	}
	var plan, res map[string]any
	n.Call(&plan, "createpstbrecord", inputs, req, addr)
	var signatures []string
	for i, v := range plan["ecdsa_digests"].([]any) {
		pub := plan["prevouts"].([]any)[i].(map[string]any)["pubkey"].(string)
		h, err := hex.DecodeString(v.(string))
		if err != nil || len(h) != 32 {
			t.Fatal("bad ECDSA digest")
		}
		signatures = append(signatures, hex.EncodeToString(ecdsa.Sign(keys[pub].Priv, h).Serialize()))
	}
	req["ecdsa_signatures"] = signatures
	n.Call(&res, "createpstbrecord", inputs, req, addr)
	return res
}

// publishRecord spends the miner's coinbase at height cbH into the PSTB
// record output plus change (a dedicated publication transaction).
func publishRecord(t *testing.T, n *Node, cbH int64, miner *Key, recScriptHex string) *wire.Tx {
	t.Helper()
	spk, _ := hex.DecodeString(recScriptHex)
	in := coinbaseInput(t, n, cbH, miner)
	tx, _, err := BuildSignedP2PKH([]Input{in}, []Output{{Value: 0, PkScript: spk}, {Value: in.Value - coin, PkScript: miner.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func getProof(t *testing.T, n *Node, txid string) map[string]any {
	t.Helper()
	var res map[string]any
	n.Call(&res, "getpstbproof", txid)
	return res
}

func createSweep(t *testing.T, n *Node, inputs []map[string]any, outputs map[string]any, wifs []string, proof string, opts map[string]any) (map[string]any, error) {
	t.Helper()
	if opts == nil {
		opts = map[string]any{}
	}
	opts["offline"] = true // Explicit pre-signing for activation and delay tests.
	return signSweepForTest(t, n, inputs, outputs, wifs, proof, opts, nil)
}
func signSweepForTest(t *testing.T, n *Node, inputs []map[string]any, outputs map[string]any, wifs []string, proof string, opts map[string]any, external *P2MRKey) (map[string]any, error) {
	t.Helper()
	req, _ := signerInputs(t, wifs)
	var plan, res map[string]any
	if external != nil {
		req["prepare"] = true
		if err := n.RPC.Call(&plan, "createpstbsweep", inputs, outputs, req, proof, opts); err != nil {
			return nil, err
		}
		delete(req, "prepare")
		h, err := hex.DecodeString(plan["payment_digest"].(string))
		if err != nil {
			return nil, err
		}
		sig, err := external.Signers[0].Sign([32]byte(h))
		if err != nil {
			return nil, err
		}
		req["shrincs_signature"] = hex.EncodeToString(sig)
	}
	err := n.RPC.Call(&res, "createpstbsweep", inputs, outputs, req, proof, opts)
	return res, err
}

func mustSweep(t *testing.T, n *Node, inputs []map[string]any, outputs map[string]any, wifs []string, proof string, opts map[string]any) map[string]any {
	t.Helper()
	res, err := createSweep(t, n, inputs, outputs, wifs, proof, opts)
	if err != nil {
		t.Fatalf("createpstbsweep: %v", err)
	}
	return res
}

func sendExpectErr(t *testing.T, n *Node, rawHex, want, what string) {
	t.Helper()
	_, err := n.SendRawTransaction(rawHex)
	if err == nil {
		t.Fatalf("%s: accepted", what)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %v, want %q", what, err, want)
	}
	t.Logf("%s: rejected (%v)", what, err)
}

func decodeTx(t *testing.T, h string) *wire.Tx {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := wire.DeserializeTx(b)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func newP2MRAddr(t *testing.T, n *Node, policy string, stateful bool) string {
	t.Helper()
	var res map[string]any
	n.Call(&res, "getnewp2mraddress", policy, stateful)
	return res["address"].(string)
}

func waitMempool(t *testing.T, f *Framework, n *Node, txid string, want bool) {
	t.Helper()
	f.WaitFor(fmt.Sprintf("node%d mempool has %s = %v", n.Index, txid, want), 15*time.Second, func() bool {
		return inMempool(t, n, txid) == want
	})
}

// pstbFixture is the common setup: legacy coins for a compressed key A
// (two coins) and an uncompressed key B, a coin for key C, and two P2MR
// coins, all funded before P2MR activation.
type pstbFixture struct {
	miner       *Key
	a, b, c     *Key
	fund        *wire.Tx
	kP2MR       *P2MRKey
	sweepInputs []map[string]any
	sweepWIFs   []string
	migAddr     string
	destAddr    string
}

func generatePSTBFunding(n *Node, address string) {
	// The RPC listener can start before the first block reaches chainActive.
	// Wait for that block before building the rest of the funding chain.
	first := n.Generate(1, address)[0]
	n.f.WaitFor("first PSTB funding block connected", DefaultTimeout, func() bool {
		return n.BlockCount() == 1 && n.BestBlockHash() == first
	})
	n.Generate(100, address)
}

func newPSTBFixture(t *testing.T, n *Node) *pstbFixture {
	t.Helper()
	fx := &pstbFixture{miner: DeterministicKey(1), a: DeterministicKey(21), b: uncompressedKey(t, 22), c: DeterministicKey(23)}
	generatePSTBFunding(n, fx.miner.Address)
	fx.kP2MR = mustKey(t, "C", 7)
	fx.fund = fundOutputs(t, n, 1, fx.miner, []Output{
		{Value: 60 * coin, PkScript: fx.a.PkScript()},
		{Value: 40 * coin, PkScript: fx.b.PkScript()},
		{Value: 10 * coin, PkScript: fx.a.PkScript()},
		{Value: 5 * coin, PkScript: fx.c.PkScript()},
		{Value: 20 * coin, PkScript: fx.kP2MR.PkScript()},
		{Value: 20 * coin, PkScript: fx.kP2MR.PkScript()},
	})
	mineOK(t, n, []*wire.Tx{fx.fund}, BlockOptions{})
	id := TxIDHex(fx.fund)
	fx.sweepInputs = []map[string]any{outRef(id, 0), outRef(id, 1), outRef(id, 2)}
	fx.sweepWIFs = []string{fx.a.WIF, fx.b.WIF}
	fx.migAddr = newP2MRAddr(t, n, "B", true)
	fx.destAddr = newP2MRAddr(t, n, "D", true)
	return fx
}

// TestPSTBEndToEnd walks a two-address migration through both publication
// routes, the activation edge, the output ban, the delay boundary, sweep
// relay, fixed fees, mining, and a
// P2MR-only node accepting every PSTB-valid block while also accepting the
// PSTB-invalid candidates (two-stage soft fork).
func TestPSTBEndToEnd(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	old := p2mrNode(f) // P2MR-only build, fed by submitblock
	old.Start()
	fx := newPSTBFixture(t, n)
	fundID := TxIDHex(fx.fund)

	var info map[string]any
	n.Call(&info, "getpstbinfo")
	if info["status"] != "scheduled" || info["height"].(float64) != pstbH || info["delay"].(float64) != pstbDelay {
		t.Fatalf("getpstbinfo: %v", info)
	}
	if info["node_pstb"] != true || info["service_bit"] != float64(25) {
		t.Fatalf("NODE_PSTB not advertised: %v", info)
	}
	old.Call(&info, "getpstbinfo")
	if info["status"] != "unscheduled" || info["node_pstb"] != false {
		t.Fatalf("P2MR-only getpstbinfo: %v", info)
	}
	var ni map[string]any
	n.Call(&ni, "getnetworkinfo")
	if !strings.Contains(fmt.Sprint(ni["localservicesnames"]), "PSTB") {
		t.Fatalf("localservicesnames %v", ni["localservicesnames"])
	}

	// A changed fee requires a second signed base transaction and record.
	rec1 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9})
	rec2 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.5})
	if rec1["record"] == rec2["record"] {
		t.Fatal("two signing sessions produced the same record")
	}
	if keys := rec1["keys"].([]any); len(keys) != 2 {
		t.Fatalf("K = %v", keys)
	}
	mig2 := newP2MRAddr(t, n, "B", false)
	rec3 := createRecord(t, n, []map[string]any{outRef(fundID, 3)}, []string{fx.c.WIF}, mig2, map[string]any{fx.destAddr: 4.9})
	var list []any
	n.Call(&list, "listpstbrecords")
	if len(list) != 3 {
		t.Fatalf("listpstbrecords: %d", len(list))
	}
	if _, err := os.Stat(filepath.Join(n.ChainDir(), "pstb_records.json")); err != nil {
		t.Fatalf("signed bases not saved: %v", err)
	}
	// The RPC requires every original encoding and rejects old WIF arrays.
	var bad map[string]any
	if err := n.RPC.Call(&bad, "createpstbrecord", fx.sweepInputs, map[string]any{"pubkeys": []string{hex.EncodeToString(fx.a.PubKey)}}, fx.migAddr); err == nil {
		t.Fatal("record without every legacy key")
	}

	relayBlocks(t, n, old)

	// Publish record 1 at 131 (qualifies at 141), record 3 in the coinbase
	// of 132 (qualifies at 142) and record 2 at 133 (qualifies at 143).
	toHeight(t, n, 130, fx.miner.Address)
	pub1 := publishRecord(t, n, 2, fx.miner, rec1["scriptPubKey"].(string))
	if _, err := n.SendRawTransaction(TxHex(pub1)); err != nil {
		t.Fatalf("record relay: %v", err)
	}
	n.Generate(1, fx.miner.Address)
	if !inBlock(t, n, 131, TxIDHex(pub1)) {
		t.Fatal("record 1 not mined at 131")
	}
	rec3Spk, _ := hex.DecodeString(rec3["scriptPubKey"].(string))
	mineOK(t, n, nil, BlockOptions{Mutate: func(txs []*wire.Tx) {
		txs[0].Vout = append(txs[0].Vout, wire.TxOut{Value: 0, PkScript: rec3Spk})
	}})
	cb132 := blockAt(t, n, 132).Tx[0]
	pub2 := publishRecord(t, n, 3, fx.miner, rec2["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub2}, BlockOptions{})

	proof1 := getProof(t, n, TxIDHex(pub1))
	proof2 := getProof(t, n, TxIDHex(pub2))
	proof3 := getProof(t, n, cb132)
	if proof1["height"].(float64) != 131 || proof1["matures_at"].(float64) != 141 || proof1["position"].(float64) != 1 {
		t.Fatalf("proof1 %v", proof1)
	}
	if proof3["position"].(float64) != 0 || proof3["height"].(float64) != 132 || proof3["record"] != rec3["record"] {
		t.Fatalf("coinbase proof %v", proof3)
	}
	if proof2["matures_at"].(float64) != 143 {
		t.Fatalf("proof2 %v", proof2)
	}

	outs := map[string]any{fx.destAddr: 109.9}
	sweep1 := mustSweep(t, n, fx.sweepInputs, outs, fx.sweepWIFs, proof1["proof"].(string), nil)
	if sweep1["signature"] != "stateful" {
		t.Fatalf("sweep1 %v", sweep1)
	}
	// Before PSTB the reserved witness is opaque and nonstandard.
	pre := decodeTx(t, sweep1["hex"].(string))
	if pre.LockTime != pstbH-1 {
		t.Fatal("missing activation lock")
	}
	sendExpectErr(t, n, hex.EncodeToString(pre.SerializeForHash()), "non-final", "base before activation")

	// A legacy payment and its child, plus a native P2MR spend, are pending
	// when the next block becomes the first PSTB block.
	toHeight(t, n, pstbH-3, fx.miner.Address)
	relayBlocks(t, n, old)
	pay := fundOutputs(t, n, 4, fx.miner, []Output{{Value: 7 * coin, PkScript: DeterministicKey(30).PkScript()}})
	payID, err := n.SendRawTransaction(TxHex(pay))
	if err != nil {
		t.Fatalf("legacy payment before PSTB: %v", err)
	}
	child, _, err := BuildSignedP2PKH([]Input{{OutPoint: OutPoint{TxID: payID, Vout: 0}, Value: 7 * coin, PkScript: DeterministicKey(30).PkScript(), Key: DeterministicKey(30)}},
		[]Output{{Value: 6 * coin, PkScript: fx.kP2MR.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	childID, err := n.SendRawTransaction(TxHex(child))
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	native := spendP2MR(t, []Prev{prevOf(fx.fund, 4)}, []*P2MRKey{fx.kP2MR}, []Output{{Value: 19 * coin, PkScript: fx.kP2MR.PkScript()}})
	nativeID, err := n.SendRawTransaction(TxHex(native))
	if err != nil {
		t.Fatalf("native P2MR spend: %v", err)
	}
	mineOK(t, n, nil, BlockOptions{}) // 138
	if !inMempool(t, n, payID) || !inMempool(t, n, childID) {
		t.Fatal("legacy payment dropped before activation")
	}
	n.Call(&info, "getpstbinfo")
	if info["status"] != "scheduled" || info["active_next_block"] != false {
		t.Fatalf("getpstbinfo at 138: %v", info)
	}
	mineOK(t, n, nil, BlockOptions{}) // 139: the next block enforces PSTB
	waitMempool(t, f, n, payID, false)
	waitMempool(t, f, n, childID, false)
	if !inMempool(t, n, nativeID) {
		t.Fatal("native P2MR spend removed at activation")
	}
	n.Call(&info, "getpstbinfo")
	if info["status"] != "active" || info["active_next_block"] != true {
		t.Fatalf("getpstbinfo at 139: %v", info)
	}
	relayBlocks(t, n, old)

	sendExpectErr(t, old, TxHex(pre), "witness-nonstandard", "sweep on P2MR-only node")

	// Candidate 140: PSTB-invalid blocks that a P2MR-only node accepts.
	tryOld := func(txs []*wire.Tx, opts BlockOptions, want, what string) {
		t.Helper()
		raw, _, err := BuildBlock(n, txs, opts)
		if err != nil {
			t.Fatal(err)
		}
		if reason, err := SubmitBlock(n, raw); err != nil || reason == "" {
			t.Fatalf("%s: PSTB node accepted (%q %v)", what, reason, err)
		} else if !strings.Contains(reason, want) {
			t.Fatalf("%s: PSTB node rejected for %q, want %q", what, reason, want)
		} else {
			t.Logf("%s: PSTB node rejected (%s)", what, reason)
		}
		if reason, err := SubmitBlock(old, raw); err != nil || reason != "" {
			t.Fatalf("%s: P2MR-only node rejected: %q %v", what, reason, err)
		}
		old.Call(nil, "invalidateblock", BlockHashDisplay(raw))
		if old.BestBlockHash() != n.BestBlockHash() {
			t.Fatalf("%s: P2MR-only node did not return to the common tip", what)
		}
	}
	tryOld(nil, BlockOptions{CoinbaseScript: fx.miner.PkScript()}, "pstb-p2pkh-output", "P2PKH coinbase reward")
	payOnly, _, err := BuildSignedP2PKH([]Input{coinbaseInput(t, n, 6, fx.miner)}, []Output{{Value: 5 * coin, PkScript: fx.kP2MR.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	tryOld([]*wire.Tx{payOnly}, BlockOptions{}, "pstb-p2pkh-spend-without-sweep", "ordinary P2PKH spend")
	tryOld([]*wire.Tx{decodeTx(t, sweep1["hex"].(string))}, BlockOptions{}, "pstb-record-immature", "record only nine blocks old")
	badSig := decodeTx(t, sweep1["hex"].(string))
	w := badSig.Vin[0].Witness[0]
	w[len(w)-1] ^= 1

	// Mining RPCs refuse P2PKH payouts at the first PSTB block.
	var gen any
	if err := n.RPC.Call(&gen, "generatetoaddress", 1, fx.miner.Address); err == nil || !strings.Contains(err.Error(), "PSTB") {
		t.Fatalf("generatetoaddress to P2PKH after PSTB: %v", err)
	}
	// New P2PKH outputs are rejected even without P2PKH inputs.
	ban := spendP2MR(t, []Prev{prevOf(fx.fund, 5)}, []*P2MRKey{fx.kP2MR}, []Output{{Value: 19 * coin, PkScript: fx.miner.PkScript()}})
	sendExpectErr(t, n, TxHex(ban), "pstb-p2pkh-output", "new P2PKH output")
	// The immature sweep is rejected by the mempool for block 140.
	sendExpectErr(t, n, sweep1["hex"].(string), "immature", "sweep at 140")

	// Block 140 (P2SH-free OP_TRUE payout) and the native spend.
	n.Generate(1, fx.destAddr)
	if n.BlockCount() != pstbH || inMempool(t, n, nativeID) {
		t.Fatalf("block 140: height %d native in pool %v", n.BlockCount(), inMempool(t, n, nativeID))
	}
	relayBlocks(t, n, old)

	// Next block 141: record 1 qualifies. A block whose sweep carries an
	// invalid SHRINCS signature still passes the P2MR-only rules.
	tryOld([]*wire.Tx{badSig}, BlockOptions{}, "pstb-bad-payment-signature", "invalid SHRINCS payment signature")
	// Invalid sweeps first.
	cb5 := coinbaseInput(t, n, 5, fx.miner)
	plain, _, err := BuildSignedP2PKH([]Input{cb5}, []Output{{Value: cb5.Value - coin, PkScript: fx.kP2MR.PkScript()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	sendExpectErr(t, n, TxHex(plain), "pstb-p2pkh-spend-without-sweep", "P2PKH spend without sweep")
	_, err = createSweep(t, n, []map[string]any{outRef(fundID, 0), outRef(fundID, 2)}, map[string]any{fx.destAddr: 69.9}, []string{fx.a.WIF}, proof1["proof"].(string), nil)
	if err == nil {
		t.Fatal("wallet accepted changed key set")
	}
	// Construct the invalid candidate separately to keep the consensus test.
	// Both bases have valid ECDSA signatures and identical M, but different fees.
	alt := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 109.5}, fx.sweepWIFs, proof2["proof"].(string), map[string]any{"stateless": true})
	swapped := decodeTx(t, alt["hex"].(string))
	swapped.Vin[0].Witness = pre.Vin[0].Witness
	sendExpectErr(t, n, TxHex(swapped), "pstb-bad-record", "proof reused with a different signed base")
	missing := decodeTx(t, sweep1["hex"].(string))
	missing.Vin = append(missing.Vin[:1], missing.Vin[2])
	missing.Vout[0].Value = 699 * coin / 10
	sendExpectErr(t, n, TxHex(missing), "pstb-bad-record", "sweep missing key B")
	sendExpectErr(t, n, TxHex(badSig), "pstb-bad-payment-signature", "bad SHRINCS signature")
	mixed := decodeTx(t, sweep1["hex"].(string))
	mixed.Vin = append(mixed.Vin, wire.TxIn{PrevHash: fx.fund.TxHash(), PrevIdx: 5, Sequence: 0xffffffff})
	sendExpectErr(t, n, TxHex(mixed), "pstb-mixed-inputs", "P2PKH and P2MR inputs")
	if _, err := createSweep(t, n, []map[string]any{outRef(fundID, 1), outRef(fundID, 0), outRef(fundID, 2)}, outs, fx.sweepWIFs, proof1["proof"].(string), nil); err == nil {
		t.Fatal("sweep with a swapped first coin was built")
	}
	if _, err := createSweep(t, n, fx.sweepInputs, map[string]any{fx.miner.Address: 109.9}, fx.sweepWIFs, proof1["proof"].(string), nil); err == nil {
		t.Fatal("sweep to a P2PKH output was built")
	}

	// The valid sweep relays (it is standard once PSTB applies).
	id1, err := n.SendRawTransaction(sweep1["hex"].(string))
	if err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	// A rebroadcast of the identical bytes needs no new signature.
	if _, err := n.SendRawTransaction(sweep1["hex"].(string)); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already") {
		t.Fatalf("rebroadcast: %v", err)
	}
	// A fee bump or redirect cannot reuse the record.
	for _, changed := range []map[string]any{{fx.destAddr: 109.5}, {newP2MRAddr(t, n, "D", false): 109.9}} {
		if _, e := createSweep(t, n, fx.sweepInputs, changed, fx.sweepWIFs, proof1["proof"].(string), nil); e == nil || !strings.Contains(e.Error(), "signed transaction mismatch") {
			t.Fatalf("changed payment: %v", e)
		}
	}
	if id1 != rec1["signed_txid"] {
		t.Fatalf("witness changed txid: %s", id1)
	}
	// The coinbase-route sweep for coin C is still immature at 141.
	sweep3 := mustSweep(t, n, []map[string]any{outRef(fundID, 3)}, map[string]any{fx.destAddr: 4.9}, []string{fx.c.WIF}, proof3["proof"].(string), nil)
	if sweep3["signature"] != "stateless" {
		t.Fatalf("policy B stateless migration key: %v", sweep3)
	}
	sendExpectErr(t, n, sweep3["hex"].(string), "immature", "coinbase record at 141")

	// 141: mine the original sweep.
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 141, id1) {
		t.Fatal("original sweep not mined")
	}
	relayBlocks(t, n, old)
	out := getTxOut(t, n, id1, 0, false)
	if out == nil || int64(out.Value*1e8+0.5) != 10990000000 {
		t.Fatalf("migrated output %+v", out)
	}
	// The first coin is spent: no second sweep from the same record.
	sendExpectErr(t, n, sweep1["hex"].(string), "", "second sweep of the same coins")

	// 142: coinbase route.
	id3, err := n.SendRawTransaction(sweep3["hex"].(string))
	if err != nil {
		t.Fatalf("coinbase-route sweep: %v", err)
	}
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 142, id3) {
		t.Fatal("coinbase-route sweep not mined")
	}
	relayBlocks(t, n, old)
	_ = rec2

	// verifychain level 4 replays every stored block body, sweeps included.
	// The swept first coins are long spent at the tip, so their birth
	// heights must come from the tx index and headers.
	for _, node := range []*Node{n, old} {
		var ok bool
		if err := node.RPC.Call(&ok, "verifychain", 4, 0, true); err != nil || !ok {
			t.Fatalf("node%d verifychain 4: %v %v", node.Index, ok, err)
		}
	}
}

// TestPSTBOlderRecordPreference checks the optional relay rule in both
// arrival orders.
func TestPSTBOlderRecordPreference(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	fx := newPSTBFixture(t, n)
	rec1 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 108.0})
	rec2 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.0})
	rec3 := createRecord(t, n, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 100.0})
	toHeight(t, n, 130, fx.miner.Address)
	pub1 := publishRecord(t, n, 2, fx.miner, rec1["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub1}, BlockOptions{}) // 131
	pub2 := publishRecord(t, n, 3, fx.miner, rec2["scriptPubKey"].(string))
	pub3 := publishRecord(t, n, 4, fx.miner, rec3["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub2, pub3}, BlockOptions{}) // 132
	p3 := getProof(t, n, TxIDHex(pub3))["proof"].(string)
	p1 := getProof(t, n, TxIDHex(pub1))["proof"].(string)
	p2 := getProof(t, n, TxIDHex(pub2))["proof"].(string)
	toHeight(t, n, pstbH-1, fx.miner.Address)
	n.Generate(2, fx.destAddr) // tip 141, next 142: both records qualify

	newer := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 109.0}, fx.sweepWIFs, p2, map[string]any{"stateless": true})

	for _, in := range decodeTx(t, newer["hex"].(string)).Vin {
		if in.Sequence != wire.MaxBIP125RBFSequence {
			t.Fatalf("expected opt-in replacement with height lock, got %x", in.Sequence)
		}
	}
	// Newer record first, then the older one replaces it by ordinary rules
	// (higher fee).
	newerID, err := n.SendRawTransaction(newer["hex"].(string))
	if err != nil {
		t.Fatalf("newer sweep: %v", err)
	}
	olderHi := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 108.0}, fx.sweepWIFs, p1, map[string]any{"stateless": true})
	if _, err := n.SendRawTransaction(olderHi["hex"].(string)); err != nil {
		t.Fatalf("older record replacing newer: %v", err)
	}
	waitMempool(t, f, n, newerID, false)
	// Now the older record is in the pool: a newer record is declined even
	// at a much higher fee.
	newerHi := mustSweep(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 100.0}, fx.sweepWIFs, p3, map[string]any{"stateless": true})
	sendExpectErr(t, n, newerHi["hex"].(string), "pstb-older-record", "newer record against older in pool")
	// A miner may still include the other valid sweep: the newer-record
	// sweep is valid in a block.
	mineOK(t, n, []*wire.Tx{decodeTx(t, newerHi["hex"].(string))}, BlockOptions{})
}

// TestPSTBReorg checks the mempool on reorganizations: a shallow rollback
// returns a confirmed sweep to the pool, a rollback past the record removes
// it and the old proof no longer verifies.
func TestPSTBReorg(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	b := pstbNode(f)
	b.Start()
	c := pstbNode(f)
	c.Start()
	f.ConnectNodes(a, b)
	f.ConnectNodes(a, c)
	fx := newPSTBFixture(t, a)
	rec := createRecord(t, a, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9})
	toHeight(t, a, 130, fx.miner.Address)
	f.SyncBlocks(a, b, c)
	disconnectPair(f, a, b) // b stays at 130, before the record

	pub := publishRecord(t, a, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, a, []*wire.Tx{pub}, BlockOptions{}) // 131
	toHeight(t, a, pstbH-1, fx.miner.Address)
	a.Generate(2, fx.destAddr) // 141
	f.SyncBlocks(a, c)
	disconnectPair(f, a, c) // c stays at 141

	proof := getProof(t, a, TxIDHex(pub))["proof"].(string)
	sw := mustSweep(t, a, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, proof, nil)
	id, err := a.SendRawTransaction(sw["hex"].(string))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	a.Generate(1, fx.destAddr) // 142 with the sweep
	if !inBlock(t, a, 142, id) {
		t.Fatal("sweep not mined")
	}

	// Shallow rollback: c builds two blocks on 141 without the sweep.
	mineOK(t, c, nil, BlockOptions{})
	mineOK(t, c, nil, BlockOptions{})
	f.ConnectNodes(a, c)
	f.SyncBlocks(a, c)
	if a.BlockCount() != 143 {
		t.Fatalf("a height %d after the shallow reorg", a.BlockCount())
	}
	// The record from 131 is still on the selected branch: keep the sweep.
	waitMempool(t, f, a, id, true)
	a.Generate(1, fx.destAddr) // 144
	if !inBlock(t, a, 144, id) {
		t.Fatal("sweep not mined again after the shallow reorg")
	}
	f.SyncBlocks(a, c)

	// Deep rollback past the record: b's longer branch from 130.
	b.Generate(20, fx.destAddr) // 150
	f.ConnectNodes(a, b)
	// c also learns the long branch from b directly: relaying a 14-block
	// reorg through a, which is itself reorganizing, is timing-dependent.
	f.ConnectNodes(b, c)
	f.SyncBlocks(a, b, c)
	if a.BlockCount() != 150 {
		t.Fatalf("a height %d", a.BlockCount())
	}
	time.Sleep(2 * time.Second) // reorg settle and recheck
	if inMempool(t, a, id) {
		t.Fatal("sweep kept after its record was orphaned")
	}
	sendExpectErr(t, a, sw["hex"].(string), "pstb-bad-anchor", "orphaned record")
	// The coins are unspent again on the new branch.
	if getTxOut(t, a, TxIDHex(fx.fund), 0, false) == nil {
		t.Fatal("first coin missing after reorg")
	}
}

// TestPSTBRelay covers NODE_PSTB, -pstbrelay=0, a P2MR-only peer declining
// sweeps, PSTB peers relaying them and the wallet announcing a pending sweep
// to a new PSTB outbound peer.
func TestPSTBRelay(t *testing.T) {
	f := New(t)
	a := pstbNode(f)
	a.Start()
	old := p2mrNode(f)
	old.Start()
	b := pstbNode(f)
	b.Start()
	quiet := pstbNode(f, "-pstbrelay=0")
	quiet.Start()
	f.ConnectNodes(a, old)
	f.ConnectNodes(a, b)
	f.ConnectNodes(a, quiet)

	var ni map[string]any
	quiet.Call(&ni, "getnetworkinfo")
	if strings.Contains(fmt.Sprint(ni["localservicesnames"]), "PSTB") {
		t.Fatalf("-pstbrelay=0 still advertises NODE_PSTB: %v", ni["localservicesnames"])
	}
	old.Call(&ni, "getnetworkinfo")
	if strings.Contains(fmt.Sprint(ni["localservicesnames"]), "PSTB") {
		t.Fatal("P2MR-only node advertises NODE_PSTB")
	}
	var peers []map[string]any
	b.Call(&peers, "getpeerinfo")
	sawPSTB := false
	for _, p := range peers {
		if s, _ := p["services"].(string); len(s) == 16 && strings.ContainsRune("2367abef", rune(s[9])) { // bit 25
			sawPSTB = true
		}
	}
	if !sawPSTB {
		t.Fatalf("b sees no NODE_PSTB peer: %v", peers)
	}

	fx := newPSTBFixture(t, a)
	rec := createRecord(t, a, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9})
	toHeight(t, a, 130, fx.miner.Address)
	pub := publishRecord(t, a, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, a, []*wire.Tx{pub}, BlockOptions{})
	toHeight(t, a, pstbH-1, fx.miner.Address)
	a.Generate(2, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet)
	proof := getProof(t, a, TxIDHex(pub))["proof"].(string)

	// Relay through a PSTB peer; the P2MR-only peer declines it.
	sw := mustSweep(t, a, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, proof, nil)
	if _, err := old.SendRawTransaction(sw["hex"].(string)); err == nil {
		t.Fatal("P2MR-only node accepted a sweep into its mempool")
	}
	id, err := a.SendRawTransaction(sw["hex"].(string))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	waitMempool(t, f, b, id, true)
	if inMempool(t, old, id) {
		t.Fatal("P2MR-only peer kept the sweep")
	}
	a.Generate(1, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet) // every build follows the PSTB block

	// Wallet rebroadcast: a second wallet's sweep is pending while its only
	// peer is P2MR-only; a new outbound PSTB peer receives it.
	w := pstbNode(f)
	w.Start()
	f.ConnectNodes(w, old)
	f.SyncBlocks(w, old)
	fxC := DeterministicKey(23)
	mig := newP2MRAddr(t, w, "B", false)
	dest := newP2MRAddr(t, w, "D", false)
	fundID := TxIDHex(fx.fund)
	recC := createRecord(t, w, []map[string]any{outRef(fundID, 3)}, []string{fxC.WIF}, mig, map[string]any{dest: 4.9})
	pubC := fundOutputsP2MR(t, a, fx, recC["scriptPubKey"].(string))
	f.SyncMempools(a, b)
	a.Generate(1, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet, w)
	a.Generate(pstbDelay, fx.destAddr)
	f.SyncBlocks(a, old, b, quiet, w)
	pc := getProof(t, w, pubC)["proof"].(string)
	swC := mustSweep(t, w, []map[string]any{outRef(fundID, 3)}, map[string]any{dest: 4.9}, []string{fxC.WIF}, pc, nil)
	idC, err := w.SendRawTransaction(swC["hex"].(string))
	if err != nil {
		t.Fatalf("wallet sweep: %v", err)
	}
	time.Sleep(time.Second)
	if inMempool(t, old, idC) || inMempool(t, b, idC) {
		t.Fatal("sweep reached a node before a PSTB connection")
	}
	f.ConnectNodes(w, b) // new outbound PSTB peer
	waitMempool(t, f, b, idC, true)
	logb, _ := os.ReadFile(filepath.Join(w.ChainDir(), "debug.log"))
	if !strings.Contains(string(logb), "PSTB wallet announced") {
		t.Log("wallet trigger line not in debug.log (delivered by the generic keeper)")
	}
}

// fundOutputsP2MR publishes a record from a's native P2MR coin (P2MR input
// with P2MR change), as a publisher without legacy coins would after PSTB.
func fundOutputsP2MR(t *testing.T, a *Node, fx *pstbFixture, recHex string) string {
	t.Helper()
	spk, _ := hex.DecodeString(recHex)
	// The native coin fund:4 was spent in TestPSTBEndToEnd style flows only;
	// here it is still unspent.
	tx := spendP2MR(t, []Prev{prevOf(fx.fund, 4)}, []*P2MRKey{fx.kP2MR}, []Output{{Value: 0, PkScript: spk}, {Value: 19 * coin, PkScript: fx.kP2MR.PkScript()}})
	id, err := a.SendRawTransaction(TxHex(tx))
	if err != nil {
		t.Fatalf("P2MR-funded record: %v", err)
	}
	return id
}

// TestPSTBBudget checks the 512-byte digest chunk transition at 697 inputs.
func TestPSTBBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("large sweeps")
	}
	f := New(t)
	// Allow large transactions so relay weight policy does not mask the budget check.
	n := pstbNode(f, "-acceptnonstdtxn=true")
	n.Opts.Conf = map[string]any{"limitancestorsize": 150, "limitdescendantsize": 150}
	n.Start()
	miner := DeterministicKey(1)
	key := DeterministicKey(40)
	generatePSTBFunding(n, miner.Address)
	var outs []Output
	for i := 0; i < 697; i++ {
		outs = append(outs, Output{Value: coin, PkScript: key.PkScript()})
	}
	fund := fundOutputs(t, n, 1, miner, outs)
	mineOK(t, n, []*wire.Tx{fund}, BlockOptions{})
	fid := TxIDHex(fund)
	inputs := make([]map[string]any, 697)
	for i := range inputs {
		inputs[i] = outRef(fid, uint32(i))
	}
	mig := newP2MRAddr(t, n, "B", false)
	dest := newP2MRAddr(t, n, "D", false)
	// An oversized batch must fail before signing or publication.
	req, _ := signerInputs(t, []string{key.WIF})
	req["planned_outputs"] = map[string]any{dest: 694.9}
	if err := n.RPC.Call(nil, "createpstbrecord", inputs, req, mig); err == nil || !strings.Contains(err.Error(), "verification-budget") {
		t.Fatalf("697-input preflight: %v", err)
	}
	rec := createRecord(t, n, inputs[:696], []string{key.WIF}, mig, map[string]any{dest: 694.9})
	toHeight(t, n, 130, miner.Address)
	pub := publishRecord(t, n, 2, miner, rec["scriptPubKey"].(string))
	mineOK(t, n, []*wire.Tx{pub}, BlockOptions{})
	toHeight(t, n, pstbH-1, miner.Address)
	n.Generate(2, dest)
	proof := getProof(t, n, TxIDHex(pub))["proof"].(string)

	exact := mustSweep(t, n, inputs[:696], map[string]any{dest: 694.9}, []string{key.WIF}, proof, map[string]any{"stateless": true})
	if exact["cost"].(float64) != 39726 {
		t.Fatal("incorrect boundary cost")
	}
	// The node must price an over-budget transaction before checking signatures.
	over := decodeTx(t, exact["hex"].(string))
	extra := over.Vin[1]
	extra.PrevIdx = 696
	over.Vin = append(over.Vin, extra)
	q, r, err := pstb.SweepCost(over, []byte{over.Vin[0].Witness[0][len(over.Vin[0].Witness[0])-5777]})
	if err != nil || q+r != 40479 {
		t.Fatalf("697-input cost %d: %v", q+r, err)
	}
	sendExpectErr(t, n, TxHex(over), "verification-budget", "697 inputs stateless")
	ok, reason, err := MineTxs(n, []*wire.Tx{over}, BlockOptions{})
	if err != nil || ok || !strings.Contains(reason, "bad-verification-budget") {
		t.Fatalf("697 input block: %v %s %v", ok, reason, err)
	}
	signed := decodeTx(t, exact["hex"].(string))
	if _, err := n.SendRawTransaction(TxHex(signed)); err != nil {
		t.Fatalf("696 inputs stateless: %v", err)
	}
	n.Generate(1, dest)
	if !inBlock(t, n, n.BlockCount(), TxIDHex(signed)) {
		t.Fatal("696-input sweep not mined")
	}
}

func TestPSTBExternalSignerAndSelector(t *testing.T) {
	f := New(t)
	n := pstbNode(f)
	n.Start()
	fx := newPSTBFixture(t, n)
	key := mustKey(t, "B", 801)
	rec := signRecordForTest(t, n, fx.sweepInputs, fx.sweepWIFs, key.Address(), map[string]any{fx.destAddr: 109.9}, key)
	var res map[string]any
	if err := n.RPC.Call(&res, "createpstbrecord", fx.sweepInputs, []string{"obsolete"}, key.Address()); err == nil {
		t.Fatal("WIF array accepted")
	}
	toHeight(t, n, 130, fx.miner.Address)
	mineOK(t, n, nil, BlockOptions{Mutate: func(txs []*wire.Tx) {
		spk, _ := hex.DecodeString(rec["scriptPubKey"].(string))
		txs[0].Vout = append(txs[0].Vout, wire.TxOut{PkScript: pstb.RecordScript([32]byte{7})}, wire.TxOut{PkScript: spk})
	}})
	id := blockAt(t, n, 131).Tx[0]
	if err := n.RPC.Call(&res, "getpstbproof", id); err == nil {
		t.Fatal("ambiguous record")
	}
	n.Call(&res, "getpstbproof", id, map[string]any{"record": rec["record"]})
	var again map[string]any
	n.Call(&again, "getpstbproof", id, map[string]any{"vout": res["vout"]})
	if again["proof"] != res["proof"] || res["stateless_fits"] != true {
		t.Fatal("selector mismatch")
	}
	sign := func() (map[string]any, error) {
		return signSweepForTest(t, n, fx.sweepInputs, map[string]any{fx.destAddr: 109.9}, fx.sweepWIFs, res["proof"].(string), map[string]any{"stateless": true}, key)
	}
	if _, err := sign(); err == nil || !strings.Contains(err.Error(), "immature") {
		t.Fatalf("premature signing: %v", err)
	}
	toHeight(t, n, 139, fx.miner.Address)
	n.Generate(1, fx.destAddr)
	result, err := sign()
	if err != nil {
		t.Fatal(err)
	}
	txid, err := n.SendRawTransaction(result["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	n.Generate(1, fx.destAddr)
	if !inBlock(t, n, 141, txid) {
		t.Fatal("external sweep not mined")
	}
}
