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

// commit builds the record for the coins and the party, and funds it at
// the given outpoint and height. Only public data is needed.
func (w *rtWorld) commit(p *rtParty, coins []rtCoin, at [32]byte, vout uint32, height int64) []byte {
	w.t.Helper()
	tx := &wire.Tx{Version: 2, LockTime: rtLock}
	spent := make([]pstb.SpentOutput, len(coins))
	keys := make([][]byte, len(coins))
	for i, c := range coins {
		tx.Vin = append(tx.Vin, wire.TxIn{PrevHash: c.prev, PrevIdx: c.vout, Sequence: pstb.LegacySequence(rtLock)})
		spent[i] = pstb.SpentOutput{Height: c.height, Value: c.value, PkScript: c.script()}
		keys[i] = c.pub()
	}
	m, err := pstb.AuthorizationMessage(GenesisWire(w.net), p.root, rtFunding, rtDelay, tx, spent, keys)
	if err != nil {
		w.t.Fatal(err)
	}
	c := pstb.Record(m)
	w.view[outpointKey(at, vout)] = PrevOut{Height: height, Value: rtFunding, PkScript: pstb.FundingScript(c, rtDelay, nil)}
	return pstb.FundingBody(c, rtDelay, nil)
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
	if _, err := pstb.ReleaseDigest(ctx, tx, func() []pstb.SpentOutput {
		s, _ := resolveSpent(tx, w.view)
		r := make([]pstb.SpentOutput, len(s))
		for i := range s {
			r[i] = pstb.SpentOutput{Height: s[i].Height, Value: s[i].Value, PkScript: s[i].PkScript}
		}
		return r
	}()); !errors.Is(err, pstb.ErrRecord) {
		t.Fatalf("5: the attacker's key must not match the record: %v", err)
	}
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
	// The honest sweep is still valid after all of this.
	if err := w.check(honest, h); err != nil {
		t.Fatal(err)
	}
}
