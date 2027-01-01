// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"dogego/chain"
	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/pqcrypto/shrincs"
	"dogego/wire"
)

// vectorFile is the shared wallet vector format (wallet-vectors/*.json).
type vectorFile struct {
	Network      string           `json:"network"`
	Genesis      string           `json:"genesis"`
	DIP          string           `json:"dip"`
	Flags        map[string]int64 `json:"flags"`
	Transactions []struct {
		Name     string `json:"name"`
		Height   int64  `json:"height"`
		Txid     string `json:"txid"`
		Wtxid    string `json:"wtxid"`
		Raw      string `json:"raw"`
		Stripped string `json:"stripped"`
		Fee      *int64 `json:"fee_koinu"`
		Inputs   []struct {
			Txid   string `json:"txid"`
			Vout   uint32 `json:"vout"`
			Birth  int64  `json:"birth"`
			Koinu  int64  `json:"koinu"`
			Script string `json:"prev_script"`
		} `json:"inputs"`
		PSTB *struct {
			C             string `json:"C"`
			P             string `json:"P"`
			R             string `json:"R"`
			Body          string `json:"body"`
			X             string `json:"X"`
			Release       string `json:"release_digest"`
			Refund        string `json:"refund_digest"`
			Delay         int64  `json:"delay"`
			Mode          string `json:"mode"`
			TemplateBytes string `json:"T0"`
		} `json:"pstb"`
	} `json:"transactions"`
}

type vectorView map[[36]byte]consensus.PrevOut

func (v vectorView) Lookup(h [32]byte, i uint32) (consensus.PrevOut, bool) {
	p, ok := v[[36]byte(pstb.Outpoint(h, i))]
	return p, ok
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func displayHash(t *testing.T, s string) [32]byte {
	t.Helper()
	b := unhex(t, s)
	var h [32]byte
	for i := range b {
		h[i] = b[len(b)-1-i]
	}
	return h
}

// TestWalletVectors checks every named transaction of every vector file
// with the DogeGo consensus code: ids, fee, script and PSTB rules, and the
// PSTB digests. New files (such as the shared multi-commitment vectors
// made by Core) are picked up without code changes.
func TestWalletVectors(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "wallet-vectors", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no wallet vectors found: %v", err)
	}
	sort.Strings(files)
	net := chain.Regtest
	hp, hc, hs := consensus.P2MRActivationHeight(net), consensus.PSTBCommitHeight(net), consensus.PSTBActivationHeight(net)
	defer func() {
		consensus.SetRegtestPSTBHeights(consensus.NoActivationHeight, consensus.NoActivationHeight)
		consensus.SetRegtestP2MRHeight(hp)
		consensus.SetRegtestPSTBHeights(hc, hs)
	}()
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var v vectorFile
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Network != "regtest" || len(v.Transactions) == 0 {
				t.Fatalf("unexpected vector file: %s, %d transactions", v.Network, len(v.Transactions))
			}
			consensus.SetRegtestPSTBHeights(consensus.NoActivationHeight, consensus.NoActivationHeight)
			if err := consensus.SetRegtestP2MRHeight(v.Flags["p2mrheight"]); err != nil {
				t.Fatal(err)
			}
			if v.Flags["pstbheight"] != 0 {
				if err := consensus.SetRegtestPSTBHeights(v.Flags["pstbcommitheight"], v.Flags["pstbheight"]); err != nil {
					t.Fatal(err)
				}
			}
			genesis := displayHash(t, v.Genesis)
			if genesis != consensus.GenesisWire(net) {
				t.Fatal("genesis")
			}
			counts := map[string]int{}
			type release struct {
				name  string
				ctx   pstb.Context
				tx    *wire.Tx
				spent []pstb.SpentOutput
				key   string
			}
			var releases []release
			for _, vt := range v.Transactions {
				tx, err := wire.DeserializeTx(unhex(t, vt.Raw))
				if err != nil {
					t.Fatalf("%s: %v", vt.Name, err)
				}
				if wire.TxHashRPCDisplay(tx.TxHash()) != vt.Txid || wire.TxHashRPCDisplay(tx.WTxHash()) != vt.Wtxid || !bytes.Equal(tx.SerializeForHash(), unhex(t, vt.Stripped)) {
					t.Fatalf("%s: ids or stripped bytes", vt.Name)
				}
				view := vectorView{}
				spent := make([]pstb.SpentOutput, len(vt.Inputs))
				var fee int64
				for i, in := range vt.Inputs {
					prev := displayHash(t, in.Txid)
					if tx.Vin[i].PrevHash != prev || tx.Vin[i].PrevIdx != in.Vout {
						t.Fatalf("%s: input %d", vt.Name, i)
					}
					script := unhex(t, in.Script)
					view[[36]byte(pstb.Outpoint(prev, in.Vout))] = consensus.PrevOut{Value: in.Koinu, PkScript: script, Height: in.Birth}
					spent[i] = pstb.SpentOutput{Value: in.Koinu, Height: in.Birth, PkScript: script}
					fee += in.Koinu
				}
				for _, o := range tx.Vout {
					fee -= o.Value
				}
				if vt.Fee != nil && *vt.Fee != fee {
					t.Fatalf("%s: fee %d, vector %d", vt.Name, fee, *vt.Fee)
				}
				flags := consensus.ScriptFlagsForChain(vt.Height, net, nil)
				env := &consensus.PSTBEnv{Height: vt.Height}
				if len(vt.Inputs) > 0 {
					if err := consensus.VerifyScriptFlagsEnv(tx, view, flags, net, env); err != nil {
						t.Fatalf("%s at %d: %v", vt.Name, vt.Height, err)
					}
				}
				if vt.PSTB != nil {
					checkPSTBVector(t, vt.Name, genesis, vt.Height, tx, spent, vt.PSTB.C, vt.PSTB.P, vt.PSTB.R, vt.PSTB.Body, vt.PSTB.Release, vt.PSTB.Refund, vt.PSTB.Delay, vt.PSTB.Mode)
					if vt.PSTB.Release != "" {
						ctx := pstb.Context{Genesis: genesis, Height: vt.Height, CommitHeight: consensus.PSTBCommitHeight(net),
							ActivationHeight: consensus.PSTBActivationHeight(net), Delay: consensus.PSTBDelay(net)}
						releases = append(releases, release{vt.Name, ctx, tx, spent, vt.PSTB.P})
					}
					// Changing the one output breaks the signed bytes.
					bad, _ := wire.DeserializeTx(unhex(t, vt.Raw))
					bad.Vout[0].Value--
					if consensus.VerifyScriptFlagsEnv(bad, view, flags, net, env) == nil {
						t.Fatalf("%s: changed output accepted", vt.Name)
					}
				}
				counts[strings.SplitN(vt.Name, "-", 2)[0]]++
			}
			// One migration key may sign many sweeps, but each release
			// signature fits only its own sweep (DIP-PSTB, "Reusing a
			// migration key").
			shared := 0
			for i, a := range releases {
				for j, b := range releases {
					if i == j {
						continue
					}
					wa, wb := a.tx.Vin[len(a.tx.Vin)-1].Witness[0], b.tx.Vin[len(b.tx.Vin)-1].Witness[0]
					if bytes.Equal(wa, wb) {
						t.Fatalf("%s and %s share a release signature", a.name, b.name)
					}
					if a.key != b.key {
						continue
					}
					shared++
					bad, _ := wire.DeserializeTx(mustSerialize(t, b.tx))
					bad.Vin[len(bad.Vin)-1].Witness[0] = wa
					if pstb.VerifySweep(b.ctx, bad, b.spent) == nil {
						t.Fatalf("release signature of %s accepted for %s", a.name, b.name)
					}
				}
			}
			if v.DIP == "pstb-multi" && shared == 0 {
				t.Fatal("pstb-multi has no sweeps that share a migration key")
			}
			t.Logf("%s: verified %d transactions %v, %d same-key substitutions rejected", v.DIP, len(v.Transactions), counts, shared)
		})
	}
}

func checkPSTBVector(t *testing.T, name string, genesis [32]byte, height int64, tx *wire.Tx, spent []pstb.SpentOutput, c, p, r, body, release, refund string, delay int64, mode string) {
	t.Helper()
	pq := [pstb.PQKeySize]byte(unhex(t, p))
	root, err := pstb.MigrationRoot(pq)
	if err != nil || hex.EncodeToString(root[:]) != r {
		t.Fatalf("%s: R", name)
	}
	cc := [32]byte(unhex(t, c))
	if hex.EncodeToString(pstb.FundingBody(cc, pq)) != body {
		t.Fatalf("%s: body", name)
	}
	last := tx.Vin[len(tx.Vin)-1]
	if !bytes.Equal(last.Witness[1], unhex(t, body)) {
		t.Fatalf("%s: witness body", name)
	}
	if stateful := last.Witness[0][0] != shrincs.StatelessIndicator; stateful != (mode == "stateful") {
		t.Fatalf("%s: mode %s", name, mode)
	}
	ctx := pstb.Context{Genesis: genesis, Height: height, CommitHeight: consensus.PSTBCommitHeight(chain.Regtest),
		ActivationHeight: consensus.PSTBActivationHeight(chain.Regtest), Delay: consensus.PSTBDelay(chain.Regtest)}
	if release != "" {
		if pstb.Record(genesis, pstb.SignedID(pstb.Template(tx))) != cc || int64(last.Sequence) != delay {
			t.Fatalf("%s: C or delay", name)
		}
		d, err := pstb.ReleaseDigest(ctx, tx, spent)
		if err != nil || hex.EncodeToString(d[:]) != release {
			t.Fatalf("%s: release digest %v", name, err)
		}
		if err := pstb.VerifySweep(ctx, tx, spent); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return
	}
	if int64(last.Sequence) != delay {
		t.Fatalf("%s: refund delay", name)
	}
	d, err := pstb.RefundDigest(ctx, tx, spent[0])
	if err != nil || hex.EncodeToString(d[:]) != refund {
		t.Fatalf("%s: refund digest %v", name, err)
	}
	if err := pstb.VerifyRefund(ctx, tx, spent[0]); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func mustSerialize(t *testing.T, tx *wire.Tx) []byte {
	t.Helper()
	b, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
