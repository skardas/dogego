// SPDX-License-Identifier: MIT

// Package pmkbrecords keeps the DIP-PMKB recovery data a wallet must not
// lose: the exact joint signature S, the message inputs and the migration
// key root for every record it prepared. A seed alone may not reproduce S.
package pmkbrecords

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
)

// FileName is the record file inside the chain data directory.
const FileName = "pmkb_records.json"

// Record is one prepared PMKB commitment.
type Record struct {
	C             string   `json:"record"`          // hex C
	M             string   `json:"message"`         // hex M
	S             string   `json:"joint_signature"` // hex S (64 bytes)
	MigrationRoot string   `json:"migration_root"`  // hex R (policy B root)
	PQKey         string   `json:"pq_key"`          // hex 48-byte SHRINCS key
	FirstTxid     string   `json:"first_txid"`      // RPC txid of coin A
	FirstVout     uint32   `json:"first_vout"`
	Birth         int64    `json:"birth"`
	Keys          []string `json:"keys"` // sorted unique legacy key encodings (hex)
	Label         string   `json:"label,omitempty"`
}

type fileFormat struct {
	Version int       `json:"version"`
	Records []*Record `json:"records"`
}

// Store is a file-backed record store, safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	path    string
	records []*Record
}

var (
	openMu sync.Mutex
	opened = map[string]*Store{}
)

// Open loads (or creates on first write) the store in dir.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("pmkb records: no data directory")
	}
	path := filepath.Join(dir, FileName)
	openMu.Lock()
	defer openMu.Unlock()
	if s, ok := opened[path]; ok {
		return s, nil
	}
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		var f fileFormat
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, err
		}
		s.records = f.Records
	case !os.IsNotExist(err):
		return nil, err
	}
	opened[path] = s
	return s, nil
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(fileFormat{Version: 1, Records: s.records}, "", "  ")
	if err != nil {
		return err
	}
	// S cannot be re-derived: make the new file and the rename durable
	// before Put returns.
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil // directory handles cannot be synced; NTFS journals renames
	}
	d, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Put stores r durably, replacing a record with the same C.
func (s *Store) Put(r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := r
	for i, old := range s.records {
		if old.C == r.C {
			s.records[i] = &cp
			return s.saveLocked()
		}
	}
	s.records = append(s.records, &cp)
	return s.saveLocked()
}

// Get returns the record with commitment c (hex).
func (s *Store) Get(c string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.C == c {
			return *r, true
		}
	}
	return Record{}, false
}

// All returns every record sorted by C.
func (s *Store) All() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].C < out[j].C })
	return out
}
