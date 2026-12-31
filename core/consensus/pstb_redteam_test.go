package consensus

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"dogego/chain"
	"dogego/consensus/p2mr"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// Red-team tests for PSTB v3 with SIGHASH_NONE (0x02). Each case runs the
// full input check: the script engine (ECDSA) and the sweep rules.

type rtCoin struct {
	prev   [32]byte
	vout   uint32
	height int64
	value  int64
	key    *secp256k1.PrivateKey
}

func (c rtCoin) pub() []byte { return c.key.PubKey().SerializeCompressed() }
func (c rtCoin) script() []byte {
	return append(append([]byte{0x76, 0xa9, 20}, chain.Hash160(c.pub())...), 0x88, 0xac)
}

type rtParty struct {
	signer *p2mr.SHRINCSSigner
	pq     [pstb.PQKeySize]byte
	root   [32]byte
}

func rtNewParty(t *testing.T, seed byte) *rtParty {
	t.Helper()
	_, sk, err := shrincs.GenerateKey(bytes.Repeat([]byte{seed}, 48))
	if err != nil {
		t.Fatal(err)
	}
	p := &rtParty{signer: &p2mr.SHRINCSSigner{Key: sk}}
	p.pq = [pstb.PQKeySize]byte(p.signer.PublicKey())
	if p.root, err = pstb.MigrationRoot(p.pq); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	rtDelay   = 10
	rtFunding = 100000000
	rtLock    = 109 // H_S - 1
)

type rtWorld struct {
	t    *testing.T
	net  chain.Network
	view mapView
}

// commit builds the plan for the coins and the party, and funds it at
// the given outpoint and height. Only public data is needed.
func (w *rtWorld) commit(p *rtParty, coins []rtCoin, at [32]byte, vout uint32, height int64) []byte {
	w.t.Helper()
	return w.commitWith(p.root, p.root, coins, at, vout, height, rtFunding, rtDelay)
}

// commitWith also picks the root inside M, the root in the body, the
// funding value and the delay in the body.
func (w *rtWorld) commitWith(planRoot, bodyRoot [32]byte, coins []rtCoin, at [32]byte, vout uint32, height, value, delay int64) []byte {
	w.t.Helper()
	tx := &wire.Tx{Version: 2, LockTime: rtLock}
	spent := make([]pstb.SpentOutput, len(coins))
	keys := make([][]byte, len(coins))
	for i, c := range coins {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: c.prev, PrevIdx: c.vout, Sequence: pstb.LegacySequence(rtLock)})
		spent[i] = pstb.SpentOutput{Height: c.height, Value: c.value, PkScript: c.script()}
		keys[i] = c.pub()
	}
	m, err := pstb.Plan(GenesisWire(w.net), planRoot, tx, spent, keys)
	if err != nil {
		w.t.Fatal(err)
	}
	body := pstb.FundingBody(m, delay, bodyRoot)
	w.fund(body, at, vout, height, value)
	return body
}

// fund puts a commitment with this exact body at the outpoint.
func (w *rtWorld) fund(body []byte, at [32]byte, vout uint32, height, value int64) {
	w.view[outpointKey(at, vout)] = PrevOut{Height: height, Value: value, PkScript: p2mr.ScriptPubKey(p2mr.LeafHash(pstb.LeafVersion, body))}
}

// refund builds a refund of the commitment to the party's own root and
// signs it when the refund rules allow. The bool says if it was signed.
func (w *rtWorld) refund(p *rtParty, body []byte, at [32]byte, vout uint32, pay, height int64, change func(*wire.Tx)) (*wire.Tx, bool) {
	w.t.Helper()
	sig := make([]byte, shrincs.StatelessSignatureSize)
	sig[0] = shrincs.StatelessIndicator
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: at, PrevIdx: vout, Sequence: uint32(pstb.RefundDelay(rtDelay)), Witness: [][]byte{p.pq[:], sig, body, {pstb.Control}}}},
		Vout: []wire.TxOut{{Value: pay, PkScript: p2mr.ScriptPubKey(p.root)}}}
	if change != nil {
		change(tx)
	}
	e := w.view[outpointKey(at, vout)]
	ctx := pstb.Context{Genesis: GenesisWire(w.net), Height: height, CommitHeight: 99, ActivationHeight: 110, Delay: rtDelay}
	d, err := pstb.RefundDigest(ctx, tx, pstb.SpentOutput{Value: e.Value, Height: e.Height, PkScript: e.PkScript})
	if err != nil {
		return tx, false
	}
	if tx.Vin[0].Witness[1], err = p.signer.Sign(d); err != nil {
		w.t.Fatal(err)
	}
	return tx, true
}

// frame builds the sweep without any signature.
func (w *rtWorld) frame(p *rtParty, coins []rtCoin, body []byte, at [32]byte, vout uint32, pay int64) *wire.Tx {
	tx := &wire.Tx{Version: 2, LockTime: rtLock}
	for _, c := range coins {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: c.prev, PrevIdx: c.vout, Sequence: pstb.LegacySequence(rtLock)})
	}
	sig := make([]byte, shrincs.StatelessSignatureSize)
	sig[0] = shrincs.StatelessIndicator
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: at, PrevIdx: vout, Sequence: rtDelay, Witness: [][]byte{p.pq[:], sig, body, {pstb.Control}}})
	tx.Vout = []wire.TxOut{{Value: pay, PkScript: p2mr.ScriptPubKey([32]byte{0xee})}}
	return tx
}

func (w *rtWorld) signLegacy(tx *wire.Tx, i int, c rtCoin) {
	w.t.Helper()
	h, err := wire.CalcSignatureHashLegacy(c.script(), pstb.LegacyHash, tx, i)
	if err != nil {
		w.t.Fatal(err)
	}
	sig := append(ecdsa.Sign(c.key, h[:]).Serialize(), pstb.LegacyHash)
	tx.Vin[i].Script = append(append(append([]byte{byte(len(sig))}, sig...), byte(len(c.pub()))), c.pub()...)
}

func (w *rtWorld) release(p *rtParty, tx *wire.Tx, height int64) {
	w.t.Helper()
	spent, err := resolveSpent(tx, w.view)
	if err != nil {
		w.t.Fatal(err)
	}
	coins := make([]pstb.SpentOutput, len(spent))
	for i, s := range spent {
		coins[i] = pstb.SpentOutput{Height: s.Height, Value: s.Value, PkScript: s.PkScript}
	}
	ctx := pstb.Context{Genesis: GenesisWire(w.net), Height: height, CommitHeight: 99, ActivationHeight: 110, Delay: rtDelay}
	d, err := pstb.ReleaseDigest(ctx, tx, coins)
	if err != nil {
		w.t.Fatal(err)
	}
	if tx.Vin[len(tx.Vin)-1].Witness[1], err = p.signer.Sign(d); err != nil {
		w.t.Fatal(err)
	}
}

// check is the consensus input check for a block at this height.
func (w *rtWorld) check(tx *wire.Tx, height int64) error {
	if !IsFinalTx(tx, height, 0) {
		return errors.New("non-final")
	}
	return VerifyScriptFlagsEnv(tx, w.view, ScriptVerifyP2MR|ScriptVerifyWitness|ScriptVerifyPSTB, w.net, &PSTBEnv{Height: height})
}

func rtClone(tx *wire.Tx) *wire.Tx {
	c := *tx
	c.Vin = append([]wire.TxIn(nil), tx.Vin...)
	c.Vout = append([]wire.TxOut(nil), tx.Vout...)
	for i := range c.Vin {
		c.Vin[i].Script = bytes.Clone(tx.Vin[i].Script)
		c.Vin[i].Witness = append([][]byte(nil), tx.Vin[i].Witness...)
		for j := range c.Vin[i].Witness {
			c.Vin[i].Witness[j] = bytes.Clone(tx.Vin[i].Witness[j])
		}
	}
	return &c
}

func TestPSTBRedTeam(t *testing.T) {
	withPSTBHeight(t, 98, 110)
	w := &rtWorld{t: t, net: witnessTestNet, view: mapView{}}
	var coins []rtCoin
	for i := byte(1); i <= 3; i++ {
		c := rtCoin{prev: [32]byte{i}, vout: uint32(i), height: int64(i), value: 50 * rtFunding, key: secp256k1.PrivKeyFromBytes([]byte{i})}
		coins = append(coins, c)
		w.view[outpointKey(c.prev, c.vout)] = PrevOut{Height: c.height, Value: c.value, PkScript: c.script()}
	}
	// The attacker owns one more ordinary coin.
	own := rtCoin{prev: [32]byte{9}, height: 5, value: rtFunding, key: secp256k1.PrivKeyFromBytes([]byte{9})}
	w.view[outpointKey(own.prev, own.vout)] = PrevOut{Height: own.height, Value: own.value, PkScript: own.script()}

	owner, attacker := rtNewParty(t, 7), rtNewParty(t, 8)
	const total = 150*rtFunding + rtFunding
	const h = 130

	// The owner's honest sweep: commitment at O, mined at 111.
	o := [32]byte{0xa1}
	body := w.commit(owner, coins, o, 0, 111)
	honest := w.frame(owner, coins, body, o, 0, total-rtFunding)
	for i, c := range coins {
		w.signLegacy(honest, i, c)
	}
	w.release(owner, honest, h)
	if err := w.check(honest, h); err != nil {
		t.Fatalf("honest sweep: %v", err)
	}
	if err := w.check(honest, 120); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("honest sweep before the delay: %v", err)
	}
	reject := func(name string, tx *wire.Tx, want string) {
		t.Helper()
		err := w.check(tx, h)
		if err == nil {
			t.Fatalf("ATTACK SUCCEEDED: %s", name)
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: rejected for another reason: %v", name, err)
		}
		t.Logf("%-58s rejected: %v", name, err)
	}
	// steal builds an attacker sweep over the coins with the attacker's
	// own matured commitment, copies the given scriptSigs and signs the
	// release with the attacker's key.
	steal := func(at byte, use []rtCoin, scripts [][]byte) *wire.Tx {
		t.Helper()
		p := [32]byte{at}
		b := w.commit(attacker, use, p, 0, 100)
		tx := w.frame(attacker, use, b, p, 0, 1)
		for i := range scripts {
			tx.Vin[i].Script = bytes.Clone(scripts[i])
		}
		if len(scripts) == len(use) {
			w.release(attacker, tx, h)
		}
		return tx
	}
	sigs := [][]byte{honest.Vin[0].Script, honest.Vin[1].Script, honest.Vin[2].Script}

	// 1. Copied scriptSigs next to the attacker's own commitment. The
	// attacker's record is well formed, so only ECDSA stops this.
	tx := steal(0xb1, coins, sigs)
	reject("1 copied signatures, attacker commitment", tx, "input 0")
	spent, _ := resolveSpent(tx, w.view)
	so := make([]pstb.SpentOutput, len(spent))
	for i, s := range spent {
		so[i] = pstb.SpentOutput{Height: s.Height, Value: s.Value, PkScript: s.PkScript}
	}
	ctx := pstb.Context{Genesis: GenesisWire(w.net), Height: h, CommitHeight: 99, ActivationHeight: 110, Delay: rtDelay}
	if err := pstb.VerifySweep(ctx, tx, so); err != nil {
		t.Fatalf("the sweep rules alone should accept the attacker's own record: %v", err)
	}

	// 2. A subset, an added input, and reordered inputs.
	reject("2a subset, attacker commitment", steal(0xb2, coins[:2], sigs[:2]), "input 0")
	reject("2a single input, attacker commitment", steal(0xb3, coins[1:2], sigs[1:2]), "input 0")
	tx = rtClone(honest)
	tx.Vin = append(tx.Vin[:2:2], tx.Vin[3])
	reject("2a subset, owner commitment", tx, "")
	added := steal(0xb4, append(append([]rtCoin{}, coins...), own), sigs)
	w.signLegacy(added, 3, own)
	w.release(attacker, added, h)
	reject("2b added input, attacker commitment", added, "input 0")
	tx = rtClone(honest)
	tx.Vin = append(append(tx.Vin[:3:3], wire.TxIn{PrevHash: own.prev, Sequence: pstb.LegacySequence(rtLock)}), tx.Vin[3])
	w.signLegacy(tx, 3, own)
	reject("2b added input, owner commitment", tx, "")
	swapped := []rtCoin{coins[1], coins[0], coins[2]}
	reject("2c reordered, attacker commitment", steal(0xb5, swapped, [][]byte{sigs[1], sigs[0], sigs[2]}), "input 0")
	tx = rtClone(honest)
	tx.Vin[0], tx.Vin[1] = tx.Vin[1], tx.Vin[0]
	reject("2c reordered, owner commitment", tx, "")

	// 3. The owner's sweep with changed payments, without the owner's key.
	tx = rtClone(honest)
	tx.Vout[0].PkScript = p2mr.ScriptPubKey(attacker.root)
	reject("3 changed recipient", tx, "")
	tx = rtClone(honest)
	tx.Vout[0].Value -= 1000
	reject("3 changed amount", tx, "")
	tx = rtClone(honest)
	tx.Vout = append(tx.Vout, wire.TxOut{Value: 1, PkScript: p2mr.ScriptPubKey(attacker.root)})
	tx.Vout[0].Value--
	reject("3 added output", tx, "")

	// 4. The same record funded twice. The signatures name outpoint O, so
	// they fail at O2, even when the owner's key signs the release again.
	o2 := [32]byte{0xa2}
	if !bytes.Equal(w.commit(owner, coins, o2, 1, 111), body) {
		t.Fatal("expected the same record")
	}
	second := w.frame(owner, coins, body, o2, 1, total-rtFunding)
	for i := range sigs {
		second.Vin[i].Script = bytes.Clone(sigs[i])
	}
	w.release(owner, second, h)
	reject("4 same record, second outpoint, old signatures", second, "input 0")
	for i, c := range coins {
		w.signLegacy(second, i, c)
	}
	w.release(owner, second, h)
	if err := w.check(second, h); err != nil {
		t.Fatalf("owner signs again for the second outpoint: %v", err)
	}

	// 5. The owner's commitment with the attacker's key.
	tx = rtClone(honest)
	tx.Vin[3].Witness[0] = attacker.pq[:]
	reject("5 owner commitment, attacker key, old release", tx, "")
	// The attacker's own record body on the owner's outpoint.
	tx = rtClone(honest)
	tx.Vin[3].Witness[0] = attacker.pq[:]
	tx.Vin[3].Witness[2] = steal(0xb6, coins, sigs).Vin[3].Witness[2]
	reject("5 owner outpoint, attacker body and key", tx, "")

	// 6. A leaked signature outside the owner's sweep.
	// Before H_S the locktime keeps every transaction with it out.
	for _, at := range []int64{99, 105, 109} {
		if IsFinalTx(honest, at, 0) {
			t.Fatalf("ATTACK SUCCEEDED: sweep is final at %d", at)
		}
	}
	// A plain spend of one coin, before H_S (no PSTB flags) and after.
	plain := &wire.Tx{Version: 2, LockTime: rtLock, Vin: []wire.TxIn{{PrevHash: coins[0].prev, PrevIdx: coins[0].vout, Sequence: pstb.LegacySequence(rtLock), Script: bytes.Clone(sigs[0])}},
		Vout: []wire.TxOut{{Value: 1, PkScript: p2mr.ScriptPubKey(attacker.root)}}}
	if err := VerifyScriptFlagsNet(plain, w.view, 0, w.net); err == nil {
		t.Fatal("ATTACK SUCCEEDED: leaked signature spends the coin alone before H_S")
	}
	reject("6 leaked signature, coin alone after H_S", plain, "")
	// The same three coins next to another input of the attacker.
	tx = rtClone(honest)
	tx.Vin[3] = wire.TxIn{PrevHash: own.prev, Sequence: pstb.LegacySequence(rtLock)}
	w.signLegacy(tx, 3, own)
	if err := VerifyScriptFlagsNet(tx, w.view, 0, w.net); err == nil {
		t.Fatal("ATTACK SUCCEEDED: leaked signatures work next to another input before H_S")
	}
	reject("6 leaked signatures, other last input after H_S", tx, "")
	// The exact owner inputs before H_S, with no PSTB rules: the locktime
	// is the only guard there, and prepare-phase rules also refuse it.
	if err := VerifyScriptFlagsEnv(honest, w.view, ScriptVerifyP2MR|ScriptVerifyWitness|ScriptVerifyPSTBPrepare, w.net, &PSTBEnv{Height: 105}); err == nil {
		t.Fatal("ATTACK SUCCEEDED: sweep accepted in the preparation phase")
	}
	// Other version, locktime or own sequence: each signature covers them.
	for name, mutate := range map[string]func(*wire.Tx){
		"version":  func(x *wire.Tx) { x.Version = 1 },
		"locktime": func(x *wire.Tx) { x.LockTime = 0 },
		"sequence": func(x *wire.Tx) { x.Vin[0].Sequence = wire.SequenceFinal },
	} {
		tx = rtClone(honest)
		mutate(tx)
		reject("6 changed "+name, tx, "")
		for i := range coins {
			hh, _ := wire.CalcSignatureHashLegacy(coins[i].script(), pstb.LegacyHash, tx, i)
			sig, _ := ecdsa.ParseDERSignature(tx.Vin[i].Script[1:tx.Vin[i].Script[0]])
			if name != "sequence" || i == 0 {
				if sig.Verify(hh[:], coins[i].key.PubKey()) {
					t.Fatalf("ATTACK SUCCEEDED: signature %d survives a changed %s", i, name)
				}
			}
		}
	}

	// 7. A commitment made early by the attacker that names the victim's
	// public keys. Without the private keys it is case 1. With the private
	// keys (a later key break) it works at once, with no new wait.
	tx = steal(0xc1, coins, sigs)
	reject("7 early attacker commitment, no private keys", tx, "input 0")
	for i, c := range coins {
		w.signLegacy(tx, i, c)
	}
	w.release(attacker, tx, 110)
	if err := w.check(tx, 110); err != nil {
		t.Fatalf("7: expected the known result (private keys plus an early commitment sweep at H_S): %v", err)
	}
	t.Log("7 known: early commitment + stolen private keys sweeps at H_S with no new wait")

	// 8. Other ideas.
	// A third party flips S in one legacy signature: the txid changes and
	// the release signature fails.
	tx = rtClone(honest)
	sc := tx.Vin[0].Script
	der := sc[1:sc[0]] // 30 len 02 rl r 02 sl s
	rl := int(der[3])
	order, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	hi := new(big.Int).Sub(order, new(big.Int).SetBytes(der[6+rl:])).Bytes()
	if hi[0]&0x80 != 0 {
		hi = append([]byte{0}, hi...)
	}
	flipped := append(append(bytes.Clone(der[:4+rl]), 2, byte(len(hi))), hi...)
	flipped[1] = byte(len(flipped) - 2)
	flipped = append(flipped, pstb.LegacyHash)
	if hh, _ := wire.CalcSignatureHashLegacy(coins[0].script(), pstb.LegacyHash, honest, 0); true {
		if high, e := ecdsa.ParseDERSignature(flipped[:len(flipped)-1]); e != nil || !high.Verify(hh[:], coins[0].key.PubKey()) {
			t.Fatal("the flipped signature should still be valid ECDSA", e)
		}
	}
	tx.Vin[0].Script = append(append(append([]byte{byte(len(flipped))}, flipped...), sc[sc[0]+1]), sc[sc[0]+2:]...)
	reject("8 malleated legacy signature", tx, "")
	// The commitment sequence is not covered by the legacy signatures.
	// The frame rule and the release signature fix it.
	tx = rtClone(honest)
	tx.Vin[3].Sequence = 0
	reject("8 changed commitment sequence", tx, "")
	// The owner's signatures next to a refundable copy of the record at
	// another outpoint (a new funding after a refund or a reorg).
	reject("8 old signatures after a new funding", func() *wire.Tx {
		x := rtClone(second)
		for i := range sigs {
			x.Vin[i].Script = bytes.Clone(sigs[i])
		}
		return x
	}(), "")
	// A stripped sweep (no witness) and a sweep without the commitment.
	tx = rtClone(honest)
	tx.Vin[3].Witness = nil
	reject("8 no witness", tx, "")
	tx = rtClone(honest)
	tx.Vin = tx.Vin[:3]
	reject("8 no commitment input", tx, "")
	// 9. The migration key also signs the refund. The body is always
	// "PSTB" || N || M || R, with R = the policy B root of the witness key.
	const refundAt = 111 + 30*rtDelay
	const back = rtFunding - 1000000
	refundOK := func(name string, p *rtParty, b []byte, at [32]byte, pay, height int64) *wire.Tx {
		t.Helper()
		x, signed := w.refund(p, b, at, 0, pay, height, nil)
		if !signed {
			t.Fatalf("%s: refund not signable", name)
		}
		if err := w.check(x, height); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return x
	}
	refundBad := func(name string, x *wire.Tx, height int64) {
		t.Helper()
		err := w.check(x, height)
		if err == nil {
			t.Fatalf("ATTACK SUCCEEDED: %s", name)
		}
		t.Logf("%-58s rejected: %v", name, err)
	}
	good := refundOK("owner refund", owner, body, o, back, refundAt)

	// a. A refund with a key other than P.
	x, signed := w.refund(attacker, body, o, 0, back, refundAt, nil)
	if signed {
		t.Fatal("ATTACK SUCCEEDED: refund rules accept another key for the owner's body")
	}
	refundBad("9a refund of the owner's commitment, attacker key", x, refundAt)
	// The attacker signs anyway, over the same digest the owner would sign.
	x = rtClone(good)
	x.Vin[0].Witness[0] = attacker.pq[:]
	refundBad("9a owner refund with the key swapped", x, refundAt)
	// The owner's outpoint with the attacker's root in the body.
	abody := append(bytes.Clone(body[:40]), attacker.root[:]...)
	x, _ = w.refund(attacker, abody, o, 0, back, refundAt, nil)
	refundBad("9a owner outpoint, body with attacker R", x, refundAt)

	// b. Wrong refund shapes. First change a signed refund, then try to
	// sign the changed refund: the refund rules refuse to give a digest.
	for name, change := range map[string]func(*wire.Tx){
		"other script": func(x *wire.Tx) { x.Vout[0].PkScript = p2mr.ScriptPubKey(attacker.root) },
		"P2PKH output": func(x *wire.Tx) { x.Vout[0].PkScript = own.script() },
		"two outputs": func(x *wire.Tx) {
			x.Vout = append(x.Vout, wire.TxOut{Value: 1, PkScript: p2mr.ScriptPubKey(attacker.root)})
		},
		"wrong sequence": func(x *wire.Tx) { x.Vin[0].Sequence-- },
		"sweep sequence": func(x *wire.Tx) { x.Vin[0].Sequence = rtDelay },
		"locktime":       func(x *wire.Tx) { x.LockTime = 1 },
		"zero value":     func(x *wire.Tx) { x.Vout[0].Value = 0 },
		"above funding":  func(x *wire.Tx) { x.Vout[0].Value = rtFunding + 1 },
		"added input": func(x *wire.Tx) {
			x.Vin = append([]wire.TxIn{{PrevHash: coins[0].prev, PrevIdx: coins[0].vout, Sequence: wire.SequenceFinal, Script: bytes.Clone(sigs[0])}}, x.Vin...)
		},
	} {
		x = rtClone(good)
		change(x)
		refundBad("9b refund, "+name+" (changed after signing)", x, refundAt)
		if name == "added input" {
			continue
		}
		x, signed = w.refund(owner, body, o, 0, back, refundAt, change)
		if signed {
			t.Fatalf("ATTACK SUCCEEDED: refund rules give a digest for %s", name)
		}
		refundBad("9b refund, "+name, x, refundAt)
	}
	if err := w.check(good, refundAt-1); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("ATTACK SUCCEEDED or wrong error: early refund: %v", err)
	}
	t.Log("9b early refund (one block before 30 N)                     rejected: pstb-immature")

	// c. The 40-byte body, funded as such, for the sweep and the refund.
	o40 := [32]byte{0xd0}
	w.fund(body[:40], o40, 0, 111, rtFunding)
	tx = w.frame(owner, coins, bytes.Clone(body[:40]), o40, 0, total-rtFunding)
	for i, c := range coins {
		w.signLegacy(tx, i, c)
	}
	reject("9c sweep with a 40-byte body", tx, "pstb-bad-witness")
	x, signed = w.refund(owner, bytes.Clone(body[:40]), o40, 0, back, refundAt, nil)
	if signed {
		t.Fatal("ATTACK SUCCEEDED: refund rules accept a 40-byte body")
	}
	refundBad("9c refund with a 40-byte body", x, refundAt)

	// d. The victim's M (made for the owner's R) in a body with the
	// attacker's R, funded by the attacker. The witness key must match the
	// body R, and then M no longer matches.
	o3 := [32]byte{0xd1}
	mixed := w.commitWith(owner.root, attacker.root, coins, o3, 0, 111, rtFunding, rtDelay)
	if !bytes.Equal(mixed[8:40], body[8:40]) {
		t.Fatal("expected the owner's M")
	}
	tx = w.frame(attacker, coins, mixed, o3, 0, 1)
	for i, c := range coins {
		w.signLegacy(tx, i, c) // even with the victim tricked into signing
	}
	reject("9d body R differs from R inside M (attacker key)", tx, "pstb-bad-record")
	tx = w.frame(owner, coins, mixed, o3, 0, 1)
	for i, c := range coins {
		w.signLegacy(tx, i, c)
	}
	reject("9d witness key differs from body R (owner key)", tx, "pstb-bad-witness")
	tx = rtClone(honest)
	tx.Vin[3].Witness[0] = attacker.pq[:]
	reject("9d owner sweep with the key swapped", tx, "pstb-bad-witness")
	// The attacker can only take its own funding back from O3.
	refundOK("9d attacker refund of its own funding", attacker, mixed, o3, back, refundAt)
	x, _ = w.refund(owner, mixed, o3, 0, back, refundAt, nil)
	refundBad("9d owner key on the attacker's commitment", x, refundAt)

	// e. An early attacker commitment that names the victim's coins. The
	// refund returns only the attacker's own funding. It has one input,
	// so it cannot touch a victim coin.
	early := [32]byte{0xd2}
	eb := w.commit(attacker, coins, early, 0, 100)
	ref := refundOK("9e attacker refund of an early commitment", attacker, eb, early, back, 100+30*rtDelay)
	if len(ref.Vin) != 1 || ref.Vout[0].Value != back || !bytes.Equal(ref.Vout[0].PkScript, p2mr.ScriptPubKey(attacker.root)) {
		t.Fatal("9e: refund shape")
	}
	tx = w.frame(attacker, coins, eb, early, 0, 1)
	for i := range sigs {
		tx.Vin[i].Script = bytes.Clone(sigs[i])
	}
	w.release(attacker, tx, h)
	reject("9e early commitment, no private keys", tx, "input 0")

	// f. After the refund the commitment is spent. The sweep with the old
	// legacy signatures has no commitment to spend.
	saved := w.view[outpointKey(o, 0)]
	delete(w.view, outpointKey(o, 0))
	reject("9f sweep after the refund (commitment spent)", honest, "")
	w.view[outpointKey(o, 0)] = saved

	// h. Any positive funding value. The sweep is valid, the fee counts the
	// real value, and the refund returns the real value.
	for i, value := range []int64{1000, rtFunding / 3, 9 * rtFunding} {
		at := [32]byte{0xe0, byte(i)}
		vb := w.commitWith(owner.root, owner.root, coins, at, 0, 111, value, rtDelay)
		const fee = 5000000
		x := w.frame(owner, coins, vb, at, 0, 150*rtFunding+value-fee)
		for j, c := range coins {
			w.signLegacy(x, j, c)
		}
		w.release(owner, x, h)
		if err := w.check(x, h); err != nil {
			t.Fatalf("9h funding %d: %v", value, err)
		}
		sp, _ := resolveSpent(x, w.view)
		got := -x.Vout[0].Value
		for _, p := range sp {
			got += p.Value
		}
		if got != fee {
			t.Fatalf("9h funding %d: fee %d", value, got)
		}
		// One koinu more than the inputs hold is refused.
		x.Vout[0].Value += fee + 1
		w.release(owner, x, h)
		if err := CheckTxInputsAtHeight(x, w.view, h, w.net); err == nil {
			t.Fatalf("ATTACK SUCCEEDED: funding %d: outputs above inputs", value)
		}
		if value > 1000000 {
			refundOK("refund of another funding value", owner, vb, at, value-1000000, refundAt)
		}
		// The owner's signatures for another value's outpoint do not move.
		x = w.frame(owner, coins, vb, at, 0, 1)
		for j := range sigs {
			x.Vin[j].Script = bytes.Clone(sigs[j])
		}
		w.release(owner, x, h)
		reject("9h other funding value, existing signatures", x, "input 0")
	}

	// i. The same M with another N in the body. A short N would skip the
	// wait, so the body N must be the network N.
	for i, n := range []int64{1, 5, 9, 11, 1440} {
		at := [32]byte{0xf0, byte(i)}
		nb := w.commitWith(owner.root, owner.root, coins, at, 0, 111, rtFunding, n)
		for _, seq := range []uint32{rtDelay, uint32(n)} {
			x := w.frame(owner, coins, nb, at, 0, total-rtFunding)
			x.Vin[3].Sequence = seq
			for j, c := range coins {
				w.signLegacy(x, j, c)
			}
			// Sign the release directly: the wallet path refuses this body.
			sp, _ := resolveSpent(x, w.view)
			cs := make([]pstb.SpentOutput, len(sp))
			for j, p := range sp {
				cs[j] = pstb.SpentOutput{Height: p.Height, Value: p.Value, PkScript: p.PkScript}
			}
			root, _ := p2mr.ParseScriptPubKey(sp[3].PkScript)
			sig, err := owner.signer.Sign(pstb.PaymentDigest(GenesisWire(w.net), x, cs, root))
			if err != nil {
				t.Fatal(err)
			}
			x.Vin[3].Witness[1] = sig
			if err := w.check(x, 111+1440); err == nil {
				t.Fatalf("ATTACK SUCCEEDED: body N=%d with sequence %d", n, seq)
			} else if seq == rtDelay {
				t.Logf("9i body N=%-4d rejected: %v", n, err)
			}
		}
	}

	// The honest sweep is still valid after all of this.
	if err := w.check(honest, h); err != nil {
		t.Fatal(err)
	}
}
