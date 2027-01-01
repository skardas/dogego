// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"dogego/consensus"
	"dogego/consensus/pstb"
	"dogego/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// A group is released together, after the last funding coin matures. Only the
// original signed bytes are persisted. Never trust a cached release height.
type Group struct {
	Sweeps []*wire.Tx
	TxIDs  []string
	Raw    []string
	keys   map[[33]byte]bool
	inputs map[[36]byte]bool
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
		if pstb.CheckFrame(tx) != nil || err != nil || !bytes.Equal(b, canonical) {
			return nil, errors.New("expected a canonical signed PSTB sweep")
		}
		for i, in := range tx.Vin {
			point := [36]byte(pstb.Outpoint(in.PrevHash, in.PrevIdx))
			if g.inputs[point] {
				return nil, errors.New("overlapping scheduled inputs")
			}
			g.inputs[point] = true
			if i == len(tx.Vin)-1 {
				continue
			}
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

const scheduleFile = "pstb_wallet_sweeps.json"

// ScheduleFile is owned by the scheduler under its mutex.
type ScheduleFile struct {
	path     string
	diskHash [32]byte
	Groups   Schedule
}

func LoadSchedule(dir string) (*ScheduleFile, error) {
	s := &ScheduleFile{path: filepath.Join(dir, scheduleFile), Groups: make(Schedule)}
	b, err := os.ReadFile(s.path)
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
	if groups == nil {
		return nil, errors.New("invalid schedule: expected an array")
	}
	for _, raw := range groups {
		g, err := DecodeGroup(raw)
		if err != nil {
			return nil, err
		}
		if err := s.Groups.Add(g); err != nil {
			return nil, err
		}
	}
	s.diskHash = sha256.Sum256(b)
	return s, nil
}

func (s *ScheduleFile) Save(next Schedule) error {
	groups := make([][]string, 0, len(next))
	for _, g := range next {
		groups = append(groups, g.Raw)
	}
	b, err := json.Marshal(groups)
	if err != nil {
		return err
	}
	replaced, err := replacePrivateFile(s.path, b, s.diskHash)
	if replaced {
		s.Groups = next
		s.diskHash = sha256.Sum256(b)
	}
	return err
}

// LegacyKeys returns the compressed legacy public keys the group shows.
func (g *Group) LegacyKeys() [][33]byte {
	out := make([][33]byte, 0, len(g.keys))
	for k := range g.keys {
		out = append(out, k)
	}
	return out
}
