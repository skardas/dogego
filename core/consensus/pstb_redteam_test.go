package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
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

// Red-team tests for PSTB v3, the handover form (ALL|ANYONECANPAY, one
// output to the migration key's own address). Each case runs the full
// input check: the script engine (ECDSA), the sweep rules and the value
// rule. The commitment body is C || P and the d6 witness is [sig, body, d7].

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

// template builds T0 without signatures: the coins and the one output.
func (w *rtWorld) template(root [32]byte, coins []rtCoin, value int64) *wire.Tx {
	tx := &wire.Tx{Version: 2, LockTime: rtLock, Vout: []wire.TxOut{{Value: value, PkScript: p2mr.ScriptPubKey(root)}}}
	for _, c := range coins {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: c.prev, PrevIdx: c.vout, Sequence: pstb.LegacySequence})
	}
	return tx
}

// body is the commitment body C || P for this exact T0 and p's key.
func (w *rtWorld) body(t0 *wire.Tx, p *rtParty) []byte {
	return pstb.FundingBody(pstb.Record(GenesisWire(w.net), pstb.SignedID(t0)), p.pq)
}

// sweep adds the commitment input to a copy of T0. The key is in the body.
func (w *rtWorld) sweep(t0 *wire.Tx, body []byte, at [32]byte, vout uint32) *wire.Tx {
	tx := rtClone(t0)
	sig := make([]byte, shrincs.StatelessSignatureSize)
	sig[0] = shrincs.StatelessIndicator
	tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: at, PrevIdx: vout, Sequence: rtDelay, Witness: [][]byte{sig, bytes.Clone(body), {pstb.Control}}})
	return tx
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
	tx := &wire.Tx{Version: 2, Vin: []wire.TxIn{{PrevHash: at, PrevIdx: vout, Sequence: uint32(pstb.RefundDelay(rtDelay)), Witness: [][]byte{sig, body, {pstb.Control}}}},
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
	if tx.Vin[0].Witness[0], err = p.signer.Sign(d); err != nil {
		w.t.Fatal(err)
	}
	return tx, true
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

func (w *rtWorld) coins(tx *wire.Tx) []pstb.SpentOutput {
	w.t.Helper()
	spent, err := resolveSpent(tx, w.view)
	if err != nil {
		w.t.Fatal(err)
	}
	coins := make([]pstb.SpentOutput, len(spent))
	for i, s := range spent {
		coins[i] = pstb.SpentOutput{Height: s.Height, Value: s.Value, PkScript: s.PkScript}
	}
	return coins
}

func (w *rtWorld) ctx(height int64) pstb.Context {
	return pstb.Context{Genesis: GenesisWire(w.net), Height: height, CommitHeight: 99, ActivationHeight: 110, Delay: rtDelay}
}

// release signs the release digest with p's key. It signs even when the
// sweep rules refuse the transaction: the attacker signs what it likes.
func (w *rtWorld) release(p *rtParty, tx *wire.Tx) {
	w.t.Helper()
	sig, err := p.signer.Sign(pstb.PaymentDigest(GenesisWire(w.net), tx, w.coins(tx)))
	if err != nil {
		w.t.Fatal(err)
	}
	tx.Vin[len(tx.Vin)-1].Witness[0] = sig
}

// ecdsaOK checks the legacy signatures the way OP_CHECKSIG does.
func (w *rtWorld) ecdsaOK(tx *wire.Tx) bool {
	coins := w.coins(tx)
	for i := 0; i < len(tx.Vin)-1; i++ {
		sc := tx.Vin[i].Script
		sig, err := ecdsa.ParseDERSignature(sc[1:sc[0]])
		if err != nil {
			return false
		}
		pub, err := secp256k1.ParsePubKey(sc[int(sc[0])+2:])
		if err != nil {
			return false
		}
		h, err := wire.CalcSignatureHashLegacy(coins[i].PkScript, uint32(sc[sc[0]]), tx, i)
		if err != nil || !sig.Verify(h[:], pub) {
			return false
		}
	}
	return true
}

// checkWithoutP is the experiment of case 10. It is NOT a consensus rule.
// It applies every sweep rule and ECDSA, but it does not verify the
// release signature of the migration key.
func (w *rtWorld) checkWithoutP(tx *wire.Tx, height int64) error {
	if !IsFinalTx(tx, height, 0) {
		return errors.New("non-final")
	}
	if _, err := pstb.ReleaseDigest(w.ctx(height), tx, w.coins(tx)); err != nil {
		return err
	}
	if !w.ecdsaOK(tx) {
		return errors.New("ECDSA")
	}
	if err := CheckTxInputsAtHeight(tx, w.view, height, w.net); err != nil {
		return err
	}
	return nil
}

// check is the consensus input check for a block at this height: the
// scripts and PSTB rules, then the ordinary value rule.
func (w *rtWorld) check(tx *wire.Tx, height int64) error {
	if !IsFinalTx(tx, height, 0) {
		return errors.New("non-final")
	}
	if err := VerifyScriptFlagsEnv(tx, w.view, ScriptVerifyP2MR|ScriptVerifyWitness|ScriptVerifyPSTB, w.net, &PSTBEnv{Height: height}); err != nil {
		return err
	}
	return CheckTxInputsAtHeight(tx, w.view, height, w.net)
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

func (w *rtWorld) signLegacyType(tx *wire.Tx, i int, c rtCoin, ht byte) {
	w.t.Helper()
	h, err := wire.CalcSignatureHashLegacy(c.script(), uint32(ht), tx, i)
	if err != nil {
		w.t.Fatal(err)
	}
	sig := append(ecdsa.Sign(c.key, h[:]).Serialize(), ht)
	tx.Vin[i].Script = append(append(append([]byte{byte(len(sig))}, sig...), byte(len(c.pub()))), c.pub()...)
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
	const paid = 150 * rtFunding // the one output: every legacy koinu
	const h = 130

	// The owner's honest flow. The legacy keys sign T0 first. T0 pays the
	// owner's migration address. Then the commitment at O, mined at 111.
	t0 := w.template(owner.root, coins, paid)
	for i, c := range coins {
		w.signLegacy(t0, i, c)
	}
	body := w.body(t0, owner)
	o := [32]byte{0xa1}
	w.fund(body, o, 0, 111, rtFunding)
	honest := w.sweep(t0, body, o, 0)
	w.release(owner, honest)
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
		t.Logf("%-62s rejected: %v", name, err)
	}
	// The experiment of case 10 collects here what would pass without the
	// release signature of the migration key.
	var open10 []string
	without := func(name string, tx *wire.Tx) {
		t.Helper()
		if err := w.checkWithoutP(tx, h); err != nil {
			return
		}
		// Whatever passes must still pay exactly what the legacy keys signed.
		if len(tx.Vout) != 1 || tx.Vout[0].Value != paid || !bytes.Equal(tx.Vout[0].PkScript, p2mr.ScriptPubKey(owner.root)) {
			t.Fatalf("ATTACK SUCCEEDED in the experiment: %s moves value away from the owner", name)
		}
		open10 = append(open10, name)
	}
	// Outpoints 0x30.. for attempts. They must not reach the fixed ones (0xa1..).
	next := byte(0x30)
	// attempt makes a mature commitment for this T0 with key's P in the
	// body and lets `signer` sign the release. The attacker can do all of
	// this with public data.
	attempt := func(t0 *wire.Tx, key, signer *rtParty, funding int64) *wire.Tx {
		t.Helper()
		next++
		at := [32]byte{next}
		b := w.body(t0, key)
		w.fund(b, at, 0, 100, funding)
		tx := w.sweep(t0, b, at, 0)
		w.release(signer, tx)
		return tx
	}
	withOutput := func(root [32]byte, value int64) *wire.Tx {
		x := rtClone(t0)
		x.Vout[0] = wire.TxOut{Value: value, PkScript: p2mr.ScriptPubKey(root)}
		return x
	}

	// 1. The signed T0 is public after broadcast. The attacker copies it
	// and makes an own commitment.
	// a. Own key P' in the body: the output still pays R = PolicyB(P).
	reject("1a copied T0, attacker key in the body", attempt(t0, attacker, attacker, rtFunding), "pstb-bad-record")
	// b. The attacker also changes the output to R'. The sweep rules are
	// now satisfied, so only ECDSA stops it: the signatures cover the output.
	tx := attempt(withOutput(attacker.root, paid), attacker, attacker, rtFunding)
	if err := pstb.VerifySweep(w.ctx(h), tx, w.coins(tx)); err != nil {
		t.Fatalf("1b: the sweep rules alone should accept this shape: %v", err)
	}
	reject("1b copied signatures, output changed to the attacker", tx, "input 0")
	// c. A smaller value to the owner (more fee), with the owner's root.
	reject("1c copied signatures, smaller output value", attempt(withOutput(owner.root, paid-1000), owner, attacker, rtFunding), "input 0")
	// d. The owner's body at an attacker-funded outpoint. Everything is the
	// owner's but the release signature.
	tx = attempt(t0, owner, attacker, rtFunding)
	reject("1d same body, attacker funding, no owner release", tx, "pstb-bad-payment-signature")
	without("a third party finishes the owner's sweep with its own funding", tx)

	// 2. Every mix of the key in the body and the output root. Only the
	// all-owner mix has a valid shape and valid ECDSA, and that one needs
	// the owner's release signature.
	type side struct {
		name string
		p    *rtParty
	}
	sides := []side{{"owner", owner}, {"attacker", attacker}}
	for _, key := range sides {
		for _, out := range sides {
			x := attempt(withOutput(out.p.root, paid), key.p, attacker, rtFunding)
			reject("2 body key "+key.name+", output "+out.name, x, "")
			without("mix "+key.name+"/"+out.name, x)
		}
	}
	// The key in the body must sign. A T0 that pays PolicyB(P'), with
	// body C' || P', but signed by P: only the signature check fails.
	other := w.template(attacker.root, coins, paid)
	for i, c := range coins {
		w.signLegacy(other, i, c)
	}
	x := attempt(other, attacker, owner, rtFunding)
	if err := pstb.VerifySweep(w.ctx(h), x, w.coins(x)); !errors.Is(err, pstb.ErrPaymentSig) {
		t.Fatalf("2: body key differs from the signing key: %v", err)
	}
	reject("2 body key P', release signed by P", x, "pstb-bad-payment-signature")
	// D has no root, but Y (the txid) holds the funding outpoint. The
	// owner's release signature does not move to another funded outpoint
	// with the same body.
	moved := rtClone(honest)
	moved.Vin[3].PrevHash = [32]byte{0xa2}
	w.fund(body, moved.Vin[3].PrevHash, 0, 111, rtFunding)
	reject("2 owner release signature, other funding outpoint", moved, "pstb-bad-payment-signature")
	// The old witness form is refused.
	old4 := rtClone(honest)
	old4.Vin[3].Witness = append([][]byte{owner.pq[:]}, old4.Vin[3].Witness...)
	reject("2 old 4-item witness [P, sig, body, d7]", old4, "pstb-bad-witness")

	// 3. A subset, an added input, and reordered inputs. The 0x81
	// signatures are per input, so they stay valid ECDSA in these shapes.
	subset := rtClone(t0)
	subset.Vin = subset.Vin[:2]
	extra := rtClone(t0)
	extra.Vin = append(extra.Vin, wire.TxIn{PrevHash: own.prev, PrevIdx: own.vout, Sequence: pstb.LegacySequence})
	w.signLegacy(extra, 3, own)
	swapped := rtClone(t0)
	swapped.Vin[0], swapped.Vin[1] = swapped.Vin[1], swapped.Vin[0]
	for _, v := range []struct {
		name    string
		t0      *wire.Tx
		funding int64 // what the attacker must put in to balance the output
	}{{"subset", subset, 51 * rtFunding}, {"added input", extra, rtFunding}, {"reordered", swapped, rtFunding}} {
		// With the owner's commitment: X is another one.
		x := w.sweep(v.t0, body, o, 0)
		w.release(owner, x)
		reject("3 "+v.name+", owner commitment", x, "pstb-bad-record")
		// With a new commitment for the changed T0, paid by the attacker.
		x = attempt(v.t0, owner, attacker, v.funding)
		if !w.ecdsaOK(x) {
			t.Fatalf("3 %s: expected valid per-input signatures", v.name)
		}
		reject("3 "+v.name+", attacker commitment", x, "pstb-bad-payment-signature")
		without("T0 variant ("+v.name+"), with attacker funding", x)
		// The attacker's own key cannot stand in.
		reject("3 "+v.name+", attacker commitment and key", attempt(v.t0, attacker, attacker, v.funding), "pstb-bad-record")
	}
	// A subset cannot pay the signed value by itself: the gap must come
	// from the commitment, so from the one who funds it.
	x = attempt(subset, owner, attacker, rtFunding)
	if err := CheckTxInputsAtHeight(x, w.view, h, w.net); err == nil {
		t.Fatal("ATTACK SUCCEEDED: subset sweep creates value")
	}

	// 4. A commitment made by someone who has only the public keys. It
	// needs signatures to hash, so the attacker uses made-up ones.
	fake := w.template(attacker.root, coins, paid)
	for i, c := range coins {
		fake.Vin[i].Script = append(append([]byte{9, 0x30, 6, 2, 1, 1, 2, 1, 1, pstb.LegacyHash}, byte(len(c.pub()))), c.pub()...)
	}
	early := [32]byte{0xc1}
	fbody := w.body(fake, attacker)
	w.fund(fbody, early, 0, 100, rtFunding)
	tx = w.sweep(fake, fbody, early, 0)
	w.release(attacker, tx)
	if err := pstb.VerifySweep(w.ctx(h), tx, w.coins(tx)); err != nil {
		t.Fatalf("4: the sweep rules alone should accept this shape: %v", err)
	}
	reject("4 early commitment over made-up signatures", tx, "input 0")
	// Later the attacker gets the private keys. Real signatures give
	// another X, so the early commitment is useless.
	real := w.template(attacker.root, coins, paid)
	for i, c := range coins {
		w.signLegacy(real, i, c)
	}
	tx = w.sweep(real, fbody, early, 0)
	w.release(attacker, tx)
	reject("4 early commitment, real signatures later", tx, "pstb-bad-record")
	// A new commitment works only after the full delay.
	late := [32]byte{0xc2}
	rbody := w.body(real, attacker)
	w.fund(rbody, late, 0, h-rtDelay+1, rtFunding)
	tx = w.sweep(real, rbody, late, 0)
	w.release(attacker, tx)
	if err := w.check(tx, h); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("ATTACK SUCCEEDED or wrong error: stolen keys sweep without the full wait: %v", err)
	}
	if err := w.check(tx, h+1); err != nil {
		t.Fatalf("4: known result expected (stolen private keys sweep after the full wait): %v", err)
	}
	t.Log("4 known: stolen private keys can sweep, but only after a new commitment and the full wait")

	// 5. T0 itself as a normal transaction, without the commitment.
	for _, at := range []int64{99, 105, 109} {
		if IsFinalTx(t0, at, 0) {
			t.Fatalf("ATTACK SUCCEEDED: T0 is final at %d", at)
		}
	}
	if err := VerifyScriptFlagsNet(t0, w.view, 0, w.net); err != nil {
		t.Fatalf("5: T0 has valid signatures, only the locktime guards it before H_S: %v", err)
	}
	if !IsFinalTx(t0, 110, 0) {
		t.Fatal("5: T0 should be final at H_S")
	}
	for _, at := range []int64{110, h} {
		err := VerifyScriptFlagsEnv(t0, w.view, ScriptVerifyP2MR|ScriptVerifyWitness|ScriptVerifyPSTB, w.net, &PSTBEnv{Height: at})
		if !errors.Is(err, pstb.ErrMissingSweep) {
			t.Fatalf("ATTACK SUCCEEDED or wrong error: T0 alone at %d: %v", at, err)
		}
	}
	t.Log("5 T0 alone: non-final before H_S, pstb-p2pkh-spend-without-sweep from H_S")

	// 6. Signature malleation. A flipped S is still valid ECDSA.
	flip := rtClone(t0)
	sc := flip.Vin[0].Script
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
	flip.Vin[0].Script = append(append(append([]byte{byte(len(flipped))}, flipped...), sc[sc[0]+1]), sc[sc[0]+2:]...)
	x = w.sweep(flip, body, o, 0)
	x.Vin[3].Witness[0] = bytes.Clone(honest.Vin[3].Witness[0])
	if !w.ecdsaOK(x) {
		t.Fatal("6: the flipped signature should still be valid ECDSA")
	}
	reject("6 flipped S, owner commitment", x, "pstb-bad-record")
	x = attempt(flip, owner, attacker, rtFunding)
	reject("6 flipped S, attacker commitment", x, "pstb-bad-payment-signature")
	without("a malleated copy of the owner's T0, with attacker funding", x)
	// Longer DER (a padded R) is refused before anything else.
	pad := rtClone(t0)
	padded := append([]byte{0x30, der[1] + 1, 2, der[3] + 1, 0}, der[4:]...)
	padded = append(padded, pstb.LegacyHash)
	pad.Vin[0].Script = append(append(append([]byte{byte(len(padded))}, padded...), sc[sc[0]+1]), sc[sc[0]+2:]...)
	reject("6 padded DER, attacker commitment", attempt(pad, owner, attacker, rtFunding), "pstb-bad-scriptsig")

	// 7. Other output shapes. Even the owner's key cannot release them, and
	// a commitment made for exactly that shape does not help.
	out := honest.Vout[0]
	for _, v := range []struct {
		name string
		outs []wire.TxOut
	}{
		{"two outputs", []wire.TxOut{out, {Value: 1, PkScript: p2mr.ScriptPubKey(attacker.root)}}},
		{"two outputs to R", []wire.TxOut{{Value: paid / 2, PkScript: out.PkScript}, {Value: paid / 2, PkScript: out.PkScript}}},
		{"data output", []wire.TxOut{out, {PkScript: []byte{0x6a, 1, 1}}}},
		{"other P2MR root", []wire.TxOut{{Value: paid, PkScript: p2mr.ScriptPubKey(attacker.root)}}},
		{"P2PKH output", []wire.TxOut{{Value: paid, PkScript: own.script()}}},
		{"zero value", []wire.TxOut{{Value: 0, PkScript: out.PkScript}}},
		{"no output", nil},
	} {
		m := rtClone(t0)
		m.Vout = v.outs
		for i, c := range coins {
			w.signLegacy(m, i, c) // the legacy keys even sign this shape
		}
		x := attempt(m, owner, owner, rtFunding)
		if err := w.check(x, h); err == nil {
			t.Fatalf("ATTACK SUCCEEDED: 7 %s", v.name)
		} else if !errors.Is(err, pstb.ErrRecord) && !errors.Is(err, pstb.ErrP2PKHOutput) && !strings.Contains(err.Error(), "vout") {
			t.Fatalf("7 %s: rejected for another reason: %v", v.name, err)
		} else {
			t.Logf("%-62s rejected: %v", "7 "+v.name+", signed by all owner keys", err)
		}
		without("output shape: "+v.name, x)
	}

	// 8. Other hash types, signed by the real keys, with a commitment made
	// for exactly those signatures and the owner's release.
	for _, ht := range []byte{0x02, 0x82, 0x83, 0x01, 0x03, 0x80} {
		m := rtClone(t0)
		w.signLegacyType(m, 1, coins[1], ht)
		x := attempt(m, owner, owner, rtFunding)
		reject("8 hash type "+string("0123456789abcdef"[ht>>4])+string("0123456789abcdef"[ht&15]), x, "pstb-bad-scriptsig")
		without("another hash type", x)
	}

	// 9. The refund. The migration key signs it, and it pays only R.
	const refundAt = 111 + 30*rtDelay
	const back = rtFunding - 1000000
	refundBad := func(name string, x *wire.Tx, height int64) {
		t.Helper()
		err := w.check(x, height)
		if err == nil {
			t.Fatalf("ATTACK SUCCEEDED: %s", name)
		}
		t.Logf("%-62s rejected: %v", name, err)
	}
	good, signed := w.refund(owner, body, o, 0, back, refundAt, nil)
	if !signed {
		t.Fatal("owner refund not signable")
	}
	if err := w.check(good, refundAt); err != nil {
		t.Fatalf("owner refund: %v", err)
	}
	// a. A key other than P.
	x, signed = w.refund(attacker, body, o, 0, back, refundAt, nil)
	if signed {
		t.Fatal("ATTACK SUCCEEDED: refund rules accept another key for the owner's body")
	}
	refundBad("9a refund of the owner's commitment, attacker key", x, refundAt)
	abody := append(bytes.Clone(body[:32]), attacker.pq[:]...)
	x = rtClone(good)
	x.Vin[0].Witness[1] = abody
	refundBad("9a owner refund with the key in the body swapped", x, refundAt)
	x, _ = w.refund(attacker, abody, o, 0, back, refundAt, nil)
	refundBad("9a owner outpoint, body with attacker P", x, refundAt)
	// b. Wrong refund shapes, changed after signing and signed after the change.
	for name, change := range map[string]func(*wire.Tx){
		"other script": func(x *wire.Tx) { x.Vout[0].PkScript = p2mr.ScriptPubKey(attacker.root) },
		"P2PKH output": func(x *wire.Tx) { x.Vout[0].PkScript = own.script() },
		"two outputs": func(x *wire.Tx) {
			x.Vout = append(x.Vout, wire.TxOut{Value: 1, PkScript: p2mr.ScriptPubKey(attacker.root)})
		},
		"wrong sequence": func(x *wire.Tx) { x.Vin[0].Sequence-- },
		"sweep sequence": func(x *wire.Tx) { x.Vin[0].Sequence = rtDelay },
		"zero value":     func(x *wire.Tx) { x.Vout[0].Value = 0 },
		"added input": func(x *wire.Tx) {
			x.Vin = append([]wire.TxIn{{PrevHash: coins[0].prev, PrevIdx: coins[0].vout, Sequence: wire.SequenceFinal, Script: bytes.Clone(t0.Vin[0].Script)}}, x.Vin...)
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
	// The locktime is free now, but the refund signature covers it: a
	// change after signing fails, a refund signed with it passes.
	x = rtClone(good)
	x.LockTime = 1
	refundBad("9b refund, locktime (changed after signing)", x, refundAt)
	for _, lock := range []uint32{1, refundAt - 1} {
		x, signed = w.refund(owner, body, o, 0, back, refundAt, func(x *wire.Tx) { x.LockTime = lock })
		if err := w.check(x, refundAt); !signed || err != nil {
			t.Fatalf("9b: refund signed with locktime %d should pass: %v", lock, err)
		}
		t.Logf("%-62s accepted", fmt.Sprintf("9b refund signed with locktime %d", lock))
	}
	// Paying more than the commitment holds gets a digest now, but the
	// ordinary value rule refuses it.
	x, signed = w.refund(owner, body, o, 0, back, refundAt, func(x *wire.Tx) { x.Vout[0].Value = rtFunding + 1 })
	if !signed {
		t.Fatal("9b: refund above funding should get a digest (the value rule refuses it)")
	}
	if err := w.check(x, refundAt); err == nil {
		t.Fatal("ATTACK SUCCEEDED: refund pays more than the commitment holds")
	} else {
		t.Logf("%-62s rejected: %v", "9b refund above funding (value rule)", err)
	}
	if err := w.check(good, refundAt-1); !errors.Is(err, pstb.ErrImmature) {
		t.Fatalf("ATTACK SUCCEEDED or wrong error: early refund: %v", err)
	}
	// c. The old 72-byte body "PSTB" || N || C || R, funded as such, and
	// the old 4-item witness, for the sweep and the refund.
	old72 := append(append(binary.LittleEndian.AppendUint32([]byte("PSTB"), rtDelay), body[:32]...), owner.root[:]...)
	o72 := [32]byte{0xd0}
	w.fund(old72, o72, 0, 111, rtFunding)
	x = w.sweep(t0, old72, o72, 0)
	w.release(owner, x)
	reject("9c sweep with a 72-byte body", x, "pstb-bad-witness")
	x, signed = w.refund(owner, bytes.Clone(old72), o72, 0, back, refundAt, nil)
	if signed {
		t.Fatal("ATTACK SUCCEEDED: refund rules accept a 72-byte body")
	}
	refundBad("9c refund with a 72-byte body", x, refundAt)
	x = rtClone(good)
	x.Vin[0].Witness = append([][]byte{owner.pq[:]}, x.Vin[0].Witness...)
	refundBad("9c refund with the old 4-item witness", x, refundAt)
	// e. The attacker refunds its early commitment of case 4: it gets only
	// its own funding back, in a transaction with one input.
	ref, signed := w.refund(attacker, fbody, early, 0, back, 100+30*rtDelay, nil)
	if err := w.check(ref, 100+30*rtDelay); !signed || err != nil || len(ref.Vin) != 1 || ref.Vout[0].Value != back ||
		!bytes.Equal(ref.Vout[0].PkScript, p2mr.ScriptPubKey(attacker.root)) {
		t.Fatal("9e: attacker refund of its own funding", signed, err)
	}
	// f. After the refund the commitment is spent. The owner's T0 stays a
	// valid handover: a new commitment for the same T0 sweeps again later.
	saved := w.view[outpointKey(o, 0)]
	delete(w.view, outpointKey(o, 0))
	if err := VerifyScriptFlagsEnv(honest, w.view, ScriptVerifyP2MR|ScriptVerifyWitness|ScriptVerifyPSTB, w.net, &PSTBEnv{Height: h}); err == nil {
		t.Fatal("ATTACK SUCCEEDED: sweep after the refund")
	}
	w.view[outpointKey(o, 0)] = saved
	again := attempt(t0, owner, owner, 3*rtFunding)
	if err := w.check(again, h); err != nil {
		t.Fatalf("9f: the owner commits the same T0 again (other value): %v", err)
	}
	// The body holds no N: the sequence must be the network N.
	for _, n := range []uint32{1, 5, 9, 11, 1440} {
		x := w.sweep(t0, body, o, 0)
		x.Vin[3].Sequence = n
		w.release(owner, x)
		if err := w.check(x, 111+1440); err == nil {
			t.Fatalf("ATTACK SUCCEEDED: sequence %d", n)
		}
	}

	// 10. The experiment: what would pass if the release signature of the
	// migration key were not checked. Nothing in the `open10` list moves
	// value away from the owner (checked in `without`). The merge below
	// is the exception: there the owner would lose a coin to fees.
	noSig := rtClone(honest)
	noSig.Vin[3].Witness[0] = make([]byte, shrincs.StatelessSignatureSize)
	noSig.Vin[3].Witness[0][0] = shrincs.StatelessIndicator
	reject("10 owner sweep without a valid release signature", noSig, "pstb-bad-payment-signature")
	without("anyone who knows T0 and P's public key finishes the sweep at the owner's commitment", noSig)
	// The one case where the release signature protects value: a merge.
	// The owner hands over two coins one by one, to the same address and
	// with the same output value. Each 0x81 signature covers only its own
	// input and that output, so both fit one transaction with ONE output.
	// The second coin would then go to fees (a miner gains it).
	const one = 50 * rtFunding
	ha, hb := w.template(owner.root, coins[:1], one), w.template(owner.root, coins[1:2], one)
	w.signLegacy(ha, 0, coins[0])
	w.signLegacy(hb, 0, coins[1])
	merged := rtClone(ha)
	merged.Vin = append(merged.Vin, rtClone(hb).Vin[0])
	mx := attempt(merged, owner, attacker, rtFunding)
	if !w.ecdsaOK(mx) {
		t.Fatal("10 merge: expected valid per-input signatures")
	}
	reject("10 merge of two handovers with the same output", mx, "pstb-bad-payment-signature")
	if err := w.checkWithoutP(mx, h); err != nil {
		t.Fatalf("10 merge: expected to pass in the experiment: %v", err)
	}
	t.Logf("10 would pass without the release signature AND LOSE VALUE: merge of two handovers, %d koinu of the owner go to fees", int64(one))
	for _, name := range open10 {
		t.Logf("10 would pass without the release signature: %s", name)
	}
	if len(open10) != 7 {
		t.Fatalf("10: expected 7 cases in the experiment, got %d: %v", len(open10), open10)
	}

	// The honest sweep is still valid after all of this.
	if err := w.check(honest, h); err != nil {
		t.Fatal(err)
	}
}
