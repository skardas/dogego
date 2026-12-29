// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/store"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// A group is released together, after the last proof matures. Only the
// original signed bytes are persisted. Never trust a cached release height.
type Group struct {
	Sweeps       []*wire.Tx
	TxIDs        []string
	Raw          []string
	LatestRecord int64
	keys         map[[33]byte]bool
	inputs       map[[36]byte]bool
}

func DecodeGroup(raw []string) (*Group, error) {
	if len(raw) == 0 {
		return nil, errors.New("expected a nonempty array of signed sweeps")
	}
	g := &Group{Raw: raw, keys: make(map[[33]byte]bool), inputs: make(map[[36]byte]bool)}
	for _, s := range raw {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, errors.New("invalid sweep hex")
		}
		tx, err := wire.DeserializeTx(b)
		if err != nil {
			return nil, errors.New("invalid sweep transaction")
		}
		canonical, err := tx.Serialize()
		h, ok := consensus.PSTBRecordHeight(tx)
		if !ok || err != nil || !bytes.Equal(b, canonical) {
			return nil, errors.New("expected a canonical signed PSTB sweep")
		}
		for _, in := range tx.Vin {
			point := [36]byte(pstb.Outpoint(in.PrevHash, in.PrevIdx))
			if g.inputs[point] {
				return nil, errors.New("overlapping scheduled inputs")
			}
			g.inputs[point] = true
			pub, err := consensus.LastScriptPush(in.Script)
			if err != nil {
				return nil, err
			}
			key, err := secp256k1.ParsePubKey(pub)
			if err != nil {
				return nil, err
			}
			g.keys[[33]byte(key.SerializeCompressed())] = true
		}
		g.LatestRecord = max(g.LatestRecord, h)
		g.Sweeps = append(g.Sweeps, tx)
		g.TxIDs = append(g.TxIDs, wire.TxHashRPCDisplay(tx.TxHash()))
	}
	return g, nil
}

type Schedule map[string]*Group

// Add rejects double scheduling, including overlaps within the new group.
func (s Schedule) Add(g *Group) error {
	for _, old := range s {
		for point := range g.inputs {
			if old.inputs[point] {
				return errors.New("overlapping scheduled inputs")
			}
		}
		for k := range g.keys {
			if old.keys[k] {
				return errors.New("schedule all sweeps sharing a legacy key in one group")
			}
		}
	}
	s[g.TxIDs[0]] = g
	return nil
}

const scheduleFile = "pstb_sweeps.json"

func LoadSchedule(dir string) (Schedule, error) {
	s := make(Schedule)
	b, err := os.ReadFile(filepath.Join(dir, scheduleFile))
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var groups [][]string
	if err := json.Unmarshal(b, &groups); err != nil {
		return nil, err
	}
	for _, raw := range groups {
		g, err := DecodeGroup(raw)
		if err != nil {
			return nil, err
		}
		if err := s.Add(g); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s Schedule) Save(dir string) error {
	groups := make([][]string, 0, len(s))
	for _, g := range s {
		groups = append(groups, g.Raw)
	}
	b, err := json.Marshal(groups)
	if err != nil {
		return err
	}
	return store.AtomicWriteFile(filepath.Join(dir, scheduleFile), b, 0600)
}
