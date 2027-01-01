// SPDX-License-Identifier: MIT

// Package pstbrecords keeps the DIP-PSTB recovery data a wallet must not
// lose: the exact signed transaction, the message inputs and the migration
// key root for every record it prepared. A seed alone may not reproduce identical bytes.
package pstbrecords

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"sync"

	"github.com/cockroachdb/pebble/vfs"
)

// FileName is the record file inside the chain data directory.
const FileName = "pstb_wallet_records.json"

// Record is one prepared PSTB commitment.
type Record struct {
	C             string `json:"record"`         // hex C, the record hash in the body
	Base          string `json:"signed_base"`    // hex T0 with the legacy signatures
	MigrationRoot string `json:"migration_root"` // hex R (policy B root)
	PQKey         string `json:"pq_key"`         // hex 48-byte SHRINCS key
	Label         string `json:"label,omitempty"`
	// Fundings lists every commitment output seen for C. One template can
	// be funded more than once. Each funding has its own maturity, refund
	// height and release signature. Older files have no fundings.
	Fundings []Funding `json:"fundings,omitempty"`
}

// Funding is one commitment output (outpoint) for a record.
type Funding struct {
	Txid     string `json:"txid"` // display hex
	Vout     uint32 `json:"vout"`
	Amount   int64  `json:"amount"` // koinu
	Height   int64  `json:"height"` // last seen confirmation height
	Coinbase bool   `json:"coinbase,omitempty"`
	// ReleaseSignature is the wallet's SHRINCS signature for the sweep
	// that spends this funding. The release digest does not depend on the
	// height, so the wallet sends this same signature again instead of
	// using a new stateful position.
	ReleaseSignature string `json:"release_signature,omitempty"`
	SweepTxid        string `json:"sweep_txid,omitempty"`
	RefundTxid       string `json:"refund_txid,omitempty"`
}

// Same reports whether f is the outpoint txid:vout.
func (f Funding) Same(txid string, vout uint32) bool { return f.Txid == txid && f.Vout == vout }

func cloneRecord(r *Record) Record {
	c := *r
	c.Fundings = slices.Clone(r.Fundings)
	return c
}

// mergeFundings keeps every known funding of old and adds new ones from next.
// Fields set in next win; empty fields keep the old value.
func mergeFundings(old, next []Funding) []Funding {
	out := slices.Clone(old)
	for _, f := range next {
		i := slices.IndexFunc(out, func(o Funding) bool { return o.Same(f.Txid, f.Vout) })
		if i < 0 {
			out = append(out, f)
			continue
		}
		o := &out[i]
		if f.Amount != 0 {
			o.Amount = f.Amount
		}
		if f.Height != 0 {
			o.Height, o.Coinbase = f.Height, f.Coinbase
		}
		if f.ReleaseSignature != "" {
			o.ReleaseSignature = f.ReleaseSignature
		}
		if f.SweepTxid != "" {
			o.SweepTxid = f.SweepTxid
		}
		if f.RefundTxid != "" {
			o.RefundTxid = f.RefundTxid
		}
	}
	return out
}

type fileFormat struct {
	Version int       `json:"version"`
	Records []*Record `json:"records"`
}

// Store is a file-backed record store, safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	path     string
	records  []*Record
	diskHash [32]byte
}

var (
	openMu sync.Mutex
	opened = map[string]*Store{}
)

// Open loads (or creates on first write) the store in dir.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("pstb records: no data directory")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	dir, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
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
		if f.Version != 1 || slices.Contains(f.Records, nil) {
			return nil, errors.New("pstb records: invalid store")
		}
		s.records = f.Records
		s.diskHash = sha256.Sum256(b)
	case !os.IsNotExist(err):
		return nil, err
	}
	opened[path] = s
	return s, nil
}

func (s *Store) saveLocked(records []*Record) error {
	b, err := json.MarshalIndent(fileFormat{Version: 1, Records: records}, "", "  ")
	if err != nil {
		return err
	}
	replaced, err := replacePrivateFile(s.path, b, s.diskHash)
	if replaced {
		s.records = records
		s.diskHash = sha256.Sum256(b)
	}
	return err
}

// Signed records and scheduled sweeps need the same write guarantees.
// Never delete or truncate an existing wallet file if replacement fails.
// The caller must update its in-memory copy after a successful rename,
// even if the directory sync subsequently fails.
func replacePrivateFile(path string, b []byte, expected [32]byte) (bool, error) {
	lock, err := vfs.Default.Lock(path + ".lock")
	if err != nil {
		return false, err
	}
	defer lock.Close()
	var current [32]byte
	if raw, e := os.ReadFile(path); e == nil {
		current = sha256.Sum256(raw)
	} else if !os.IsNotExist(e) {
		return false, e
	}
	if current != expected {
		return false, errors.New("wallet file changed on disk, restart before writing")
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, err
	}
	if runtime.GOOS == "windows" {
		return true, nil // Go cannot sync a Windows directory handle.
	}
	d, err := os.Open(dir)
	if err != nil {
		return true, err
	}
	defer d.Close()
	return true, d.Sync()
}

// Put stores r durably, replacing a record with the same C. Known
// fundings of the old record are kept: preparing the same template again
// must not forget a commitment that is already funded.
func (s *Store) Put(r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneRecord(&r)
	records := slices.Clone(s.records)
	for i, old := range s.records {
		if old.C == r.C {
			cp.Fundings = mergeFundings(old.Fundings, cp.Fundings)
			records[i] = &cp
			return s.saveLocked(records)
		}
	}
	records = append(records, &cp)
	return s.saveLocked(records)
}

// ErrUnknownRecord is returned for a commitment that is not in the store.
var ErrUnknownRecord = errors.New("pstb records: record is not in this wallet")

// NoteFunding adds or updates the funding f of record c. Empty fields of f
// keep their saved value. The file is written only when something changed.
func (s *Store) NoteFunding(c string, f Funding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, old := range s.records {
		if old.C != c {
			continue
		}
		merged := mergeFundings(old.Fundings, []Funding{f})
		if slices.Equal(merged, old.Fundings) {
			return nil
		}
		cp := cloneRecord(old)
		cp.Fundings = merged
		records := slices.Clone(s.records)
		records[i] = &cp
		return s.saveLocked(records)
	}
	return ErrUnknownRecord
}

// Get returns the record with commitment c (hex).
func (s *Store) Get(c string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.C == c {
			return cloneRecord(r), true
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
		out = append(out, cloneRecord(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].C < out[j].C })
	return out
}
