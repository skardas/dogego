// SPDX-License-Identifier: MIT

package node

import (
	"crypto/sha256"
	"net"
	"sync"
	"testing"
	"time"

	"dogego/chain"
	"dogego/consensus/pstb"
	"dogego/mempool"
	"dogego/pqcrypto/shrincs"
	"dogego/rpc"
	"dogego/secp256k1"
	"dogego/secp256k1/ecdsa"
	"dogego/wire"
)

// resetTxRelay clears the process-wide relay state (recentRejects, mapRelay,
// the request tracker, orphan senders) for one test, in place so no other
// goroutine sees a swapped pointer.
func resetTxRelay(t *testing.T) {
	t.Helper()
	g := txRelay
	g.rejectsMu.Lock()
	g.rejects.Reset()
	g.rejectsTip = ""
	g.rejectsMu.Unlock()
	g.requests.mu.Lock()
	g.requests.byTx = map[[32]byte]map[string]*txAnnouncement{}
	g.requests.byPeer = map[string]map[[32]byte]*txAnnouncement{}
	g.requests.inFlight = map[string]int{}
	g.requests.mu.Unlock()
	g.relayMu.Lock()
	g.mapRelay = map[[32]byte]relayEntry{}
	g.relayExp = nil
	g.relayMu.Unlock()
	g.orphanMu.Lock()
	g.orphanFrom = map[string]string{}
	g.orphanMu.Unlock()
	g.keyMu.Lock()
	g.keys = map[string]invSortKey{}
	g.keyMu.Unlock()
	g.tipSource.Store(nil)
}

type wireMsg struct {
	cmd string
	pl  []byte
}

// fakePeer is the remote end of one session.
type fakePeer struct {
	addr   string
	link   *peerLink
	remote net.Conn
	msgs   chan wireMsg
}

// next returns the next message within d, or ok=false.
func (p *fakePeer) next(d time.Duration) (wireMsg, bool) {
	select {
	case m := <-p.msgs:
		return m, true
	case <-time.After(d):
		return wireMsg{}, false
	}
}

// nextCmd skips messages until one with cmd arrives within d.
func (p *fakePeer) nextCmd(cmd string, d time.Duration) (wireMsg, bool) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		m, ok := p.next(time.Until(deadline))
		if !ok {
			return wireMsg{}, false
		}
		if m.cmd == cmd {
			return m, true
		}
	}
	return wireMsg{}, false
}

var relayTestMagic = [4]byte{0xfa, 0xbf, 0xb5, 0xda}

type relayFixture struct {
	t       *testing.T
	pm      *PeerMgr
	pool    *mempool.Pool
	orphans *mempool.OrphanPool
	ban     rpc.BanManager
	mb      *MisbehaviorTracker
	net     chain.Network

	priv     *secp256k1.PrivateKey
	pubC     []byte
	pkScript []byte
	funding  *wire.Tx

	mu    sync.Mutex
	peers []*fakePeer
}

// newRelayFixture builds a PeerMgr whose relay loop is marked running (the
// tests drive it by hand), a mempool holding one funding tx with 60
// P2PKH outputs of 100 DOGE, and an orphan pool.
func newRelayFixture(t *testing.T) *relayFixture {
	t.Helper()
	resetTxRelay(t)
	f := &relayFixture{t: t, net: chain.MainnetDogecoin}
	f.pm = NewPeerMgr(P2PModeSettings{}, chain.Params{}, "test", net.Dialer{})
	f.pm.txRelayOn.Store(true)
	f.pool = mempool.New(1000)
	f.orphans = mempool.NewOrphanPool(100)
	f.ban = rpc.NewMemoryBanManager()
	f.mb = NewMisbehaviorTracker(f.ban)
	f.mb.SetPeerMgr(f.pm)
	f.pm.SetRelayEnv(RelayEnv{Network: f.net, FullNode: true, Pool: f.pool, Orphans: f.orphans, Misbehavior: f.mb})

	sec := make([]byte, 32)
	sec[0] = 0x5a
	f.priv, _ = secp256k1.PrivKeyFromBytes(sec)
	f.pubC = f.priv.PubKey().SerializeCompressed()
	h160 := testHash160(f.pubC)
	f.pkScript = append(append([]byte{0x76, 0xa9, 0x14}, h160[:]...), 0x88, 0xac)
	f.funding = &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevHash: [32]byte{0x77, 0x01}, PrevIdx: 0, Sequence: 0xffffffff}}}
	for i := 0; i < 60; i++ {
		f.funding.Vout = append(f.funding.Vout, wire.TxOut{Value: 100_00000000, PkScript: f.pkScript})
	}
	raw, err := f.funding.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Add(raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, p := range f.peers {
			_ = p.remote.Close()
			if p.link.conn != nil {
				_ = p.link.conn.Close()
			}
		}
	})
	return f
}

// addPeer registers a session with a reader on the remote end.
func (f *relayFixture) addPeer(addr string, inbound, primary bool) *fakePeer {
	f.t.Helper()
	local, remote := net.Pipe()
	mw := NewMsgWriter(local, relayTestMagic)
	mw.txRelayManaged.Store(true)
	link := &peerLink{
		addr: addr, inbound: inbound, primary: primary, conn: local, mw: mw,
		peer: &wire.DecodedVersion{ProtocolVersion: 70015, Services: chain.ServiceNetwork, RelayTxes: true},
	}
	p := &fakePeer{addr: addr, link: link, remote: remote, msgs: make(chan wireMsg, 4096)}
	go func() {
		for {
			cmd, pl, err := wire.ReadMessage(remote, relayTestMagic)
			if err != nil {
				return
			}
			p.msgs <- wireMsg{cmd: cmd, pl: pl}
		}
	}()
	f.pm.mu.Lock()
	f.pm.sessions[addr] = link
	if primary {
		f.pm.primary = addr
	}
	f.pm.mu.Unlock()
	f.mu.Lock()
	f.peers = append(f.peers, p)
	f.mu.Unlock()
	return p
}

func (f *relayFixture) env() txMsgEnv { return f.pm.coreTxEnv() }

// sign builds a tx spending prev:idx (P2PKH of the fixture key) to one
// output of outVal, signed with key (nil = the fixture key).
func (f *relayFixture) sign(prev *wire.Tx, idx uint32, outVal int64, key *secp256k1.PrivateKey, mutate func(*wire.Tx)) *wire.Tx {
	f.t.Helper()
	tx := &wire.Tx{
		Version: 1,
		Vin:     []wire.TxIn{{PrevHash: prev.TxHash(), PrevIdx: idx, Sequence: 0xffffffff}},
		Vout:    []wire.TxOut{{Value: outVal, PkScript: append([]byte(nil), f.pkScript...)}},
	}
	if mutate != nil {
		mutate(tx)
	}
	if key == nil {
		key = f.priv
	}
	digest, err := wire.CalcSignatureHashLegacy(f.pkScript, wire.SigHashAll, tx, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	sig := append(ecdsa.Sign(key, digest[:]).Serialize(), byte(wire.SigHashAll))
	pub := key.PubKey().SerializeCompressed()
	var ss []byte
	ss = append(ss, byte(len(sig)))
	ss = append(ss, sig...)
	ss = append(ss, byte(len(pub)))
	ss = append(ss, pub...)
	tx.Vin[0].Script = ss
	return tx
}

func txRaw(t *testing.T, tx *wire.Tx) []byte {
	t.Helper()
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// toSend lists the txs queued for a peer's next trickle.
func toSend(p *fakePeer) map[[32]byte]bool {
	st := p.link.txRelayState()
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[[32]byte]bool{}
	for h := range st.toSend {
		out[h] = true
	}
	return out
}

// flush runs one due send round for the peer synchronously (the trickle
// timer is moved to the past first) and returns the tx invs it sent.
func (f *relayFixture) flush(p *fakePeer) []wire.InvEntry {
	f.t.Helper()
	st := p.link.txRelayState()
	st.mu.Lock()
	st.nextInvSend = time.Time{}
	st.mu.Unlock()
	var snap txRelayLinkSnap
	found := false
	for _, s := range f.pm.txRelaySnapshot() {
		if s.addr == p.addr {
			snap, found = s, true
		}
	}
	if !found {
		f.t.Fatalf("no session %s", p.addr)
	}
	now := time.Now()
	f.pm.txRelayHasWork(snap, st, f.pm.relayEnv, now)
	f.pm.sendTxMessages(snap, st, f.pm.relayEnv, now)
	var out []wire.InvEntry
	for {
		m, ok := p.next(150 * time.Millisecond)
		if !ok {
			return out
		}
		if m.cmd != "inv" {
			continue
		}
		inv, err := wire.DecodeInvPayload(m.pl)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, inv...)
	}
}

// pstbShapeSweep builds a tx that passes pstb.CheckFrame (shape only).
func pstbShapeSweep(t *testing.T, f *relayFixture) *wire.Tx {
	t.Helper()
	digest := sha256.Sum256([]byte("PSTB shape only"))
	sig := append(ecdsa.Sign(f.priv, digest[:]).Serialize(), pstb.LegacyHash)
	var ss []byte
	ss = append(ss, byte(len(sig)))
	ss = append(ss, sig...)
	ss = append(ss, byte(len(f.pubC)))
	ss = append(ss, f.pubC...)
	frame := make([]byte, shrincs.StatelessSignatureSize)
	frame[0] = shrincs.StatelessIndicator
	body := make([]byte, 32+pstb.PQKeySize)
	tx := &wire.Tx{Version: 2, LockTime: 100, Vin: []wire.TxIn{
		{PrevHash: [32]byte{0x88, 1}, PrevIdx: 0, Sequence: pstb.LegacySequence, Script: ss},
		{PrevHash: [32]byte{0x88, 2}, PrevIdx: 0, Sequence: 10, Witness: [][]byte{frame, body, {pstb.Control}}},
	}, Vout: []wire.TxOut{{Value: 50_00000000, PkScript: f.pkScript}}}
	if err := pstb.CheckFrame(tx); err != nil {
		t.Fatalf("shape sweep: %v", err)
	}
	return tx
}
