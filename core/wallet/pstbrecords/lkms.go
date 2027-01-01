// SPDX-License-Identifier: MIT

package pstbrecords

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// LKMSFileName holds Legacy Key Migration Safety state: migration groups,
// the migration lock and the exposure evidence. One file, so a group and
// its locks are always written together. Older wallets have no file.
const LKMSFileName = "pstb_wallet_lkms.json"

// GroupIDForm says how group_id is made.
const GroupIDForm = "sha256(legacy outpoints sorted by (txid hex, vout), each 32-byte wire txid || 4-byte LE vout, then the 32-byte migration root)"

// GroupKey is one legacy key of a group.
type GroupKey struct {
	KeyID          string   `json:"key_id"`
	Addresses      []string `json:"addresses"`
	ExposureStatus string   `json:"exposure_status"`
}

// GroupBatch is one batch (one record/plan) of a group.
type GroupBatch struct {
	BatchID     string   `json:"batch_id"`
	PlanID      string   `json:"plan_id"`
	Outpoints   []string `json:"outpoints"`
	LegacyTotal int64    `json:"legacy_total"`
	OutputValue int64    `json:"output_value"`
	EstFee      int64    `json:"est_fee"`
	ActualFee   int64    `json:"actual_fee"`
	SweepTxid   string   `json:"sweep_txid,omitempty"`
	// SweepHex is the signed sweep, kept so a retry sends the same bytes
	// and never signs again. RPC output never shows it.
	SweepHex string `json:"sweep_hex,omitempty"`
	// Funding is the outpoint the signed sweep spends.
	Funding string `json:"funding,omitempty"`
	// ChosenFunding is a funding the user picked ("txid:vout"). If it is
	// usable the batch waits for it even when another one is mature.
	ChosenFunding string `json:"chosen_funding,omitempty"`
	Status        string `json:"status"`
	Released      bool   `json:"released,omitempty"`
	Error         string `json:"error,omitempty"`
}

// Exclusion is a coin the user chose to leave out, with the reason.
type Exclusion struct {
	Outpoint string `json:"outpoint"`
	Reason   string `json:"reason"`
}

// GroupMeta is the local metadata of one migration group.
type GroupMeta struct {
	GroupID          string       `json:"group_id"`
	GroupIDForm      string       `json:"group_id_form"`
	Keys             []GroupKey   `json:"keys"`
	MigrationAddress string       `json:"migration_address"`
	MigrationRoot    string       `json:"migration_root"`
	Stateful         bool         `json:"stateful"`
	Plans            []string     `json:"plans"`
	Batches          []GroupBatch `json:"batches"`
	Excluded         []Exclusion  `json:"excluded,omitempty"`
	CoverageStatus   string       `json:"coverage_status"`
	GroupStatus      string       `json:"group_status"`
	TotalAmount      int64        `json:"total_amount"`
	EstFeeTotal      int64        `json:"est_fee_total"`
	ActualFeeTotal   int64        `json:"actual_fee_total"`
	CreatedHeight    int64        `json:"created_height"`
	Cancelled        bool         `json:"cancelled,omitempty"`
	UserMaxFee       int64        `json:"user_max_fee,omitempty"`
	ConfirmFee       bool         `json:"confirm_fee,omitempty"`
	// AutoRelease asks the scheduler to release the group when it is
	// ready (releasepstbgroup with auto).
	AutoRelease bool `json:"auto_release,omitempty"`
	// KnownCoins are the coins of the keys the wallet knew when it last
	// checked. A coin that is not listed pauses automatic release.
	KnownCoins []string `json:"known_coins"`
	Paused     string   `json:"paused,omitempty"`
}

// Exposure is stored evidence that a key's public key was shown.
type Exposure struct {
	FirstSeenTxid string `json:"first_seen_txid,omitempty"`
	Source        string `json:"source"`
	Evidence      string `json:"evidence,omitempty"`
	Height        int64  `json:"height,omitempty"`
}

type lkmsFile struct {
	Version  int                 `json:"version"`
	Groups   []*GroupMeta        `json:"groups"`
	Locks    map[string][]string `json:"migration_locks"`
	Exposure map[string]Exposure `json:"exposure"`
	// ScheduleOverrides lists schedule ids registered with an explicit
	// allow_incomplete: the scheduler then does not pause them.
	ScheduleOverrides []string `json:"schedule_overrides,omitempty"`
	// PendingPlans are records that preparepstbgroup signed for a group
	// that is not saved yet. After a crash the next preparepstbgroup with
	// the same keys and migration address takes them back, so a coin
	// never gets a second record.
	PendingPlans []string `json:"pending_plans,omitempty"`
	// WatchPubKeys keeps the public keys given to importpubkey (by the
	// hex HASH160 of each address form). The wallet stores only the
	// script, so without this a watched key would look address-only
	// (pubkey_unknown) although the user gave its public key.
	WatchPubKeys map[string]string `json:"watch_pubkeys,omitempty"`
}

// LKMSStore is the file-backed LKMS state, safe for concurrent use.
type LKMSStore struct {
	mu       sync.Mutex
	path     string
	diskHash [32]byte
	f        lkmsFile
	gen      uint64
}

var (
	lkmsOpenMu sync.Mutex
	lkmsOpened = map[string]*LKMSStore{}
)

// OpenLKMS loads (or creates on first write) the state in dir.
func OpenLKMS(dir string) (*LKMSStore, error) {
	if dir == "" {
		return nil, errors.New("lkms: no data directory")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	if dir, err = filepath.EvalSymlinks(abs); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, LKMSFileName)
	lkmsOpenMu.Lock()
	defer lkmsOpenMu.Unlock()
	if s, ok := lkmsOpened[path]; ok {
		return s, nil
	}
	s := &LKMSStore{path: path, f: lkmsFile{Version: 1, Locks: map[string][]string{}, Exposure: map[string]Exposure{}}}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		var f lkmsFile
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, err
		}
		if f.Version != 1 || slices.Contains(f.Groups, nil) {
			return nil, errors.New("lkms: invalid state file")
		}
		if f.Locks == nil {
			f.Locks = map[string][]string{}
		}
		if f.Exposure == nil {
			f.Exposure = map[string]Exposure{}
		}
		s.f = f
		s.diskHash = sha256.Sum256(b)
	case !os.IsNotExist(err):
		return nil, err
	}
	lkmsOpened[path] = s
	return s, nil
}

func cloneGroup(g *GroupMeta) GroupMeta {
	c := *g
	c.Keys = slices.Clone(g.Keys)
	for i := range c.Keys {
		c.Keys[i].Addresses = slices.Clone(g.Keys[i].Addresses)
	}
	c.Plans = slices.Clone(g.Plans)
	c.Batches = slices.Clone(g.Batches)
	for i := range c.Batches {
		c.Batches[i].Outpoints = slices.Clone(g.Batches[i].Outpoints)
	}
	c.Excluded = slices.Clone(g.Excluded)
	c.KnownCoins = slices.Clone(g.KnownCoins)
	return c
}

func (s *LKMSStore) saveLocked(next lkmsFile) error {
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	replaced, err := replacePrivateFile(s.path, b, s.diskHash)
	if replaced {
		s.f = next
		s.diskHash = sha256.Sum256(b)
		s.gen++
	}
	return err
}

func (s *LKMSStore) copyLocked() lkmsFile {
	n := lkmsFile{Version: 1, Groups: slices.Clone(s.f.Groups), Locks: make(map[string][]string, len(s.f.Locks)), Exposure: make(map[string]Exposure, len(s.f.Exposure)),
		ScheduleOverrides: slices.Clone(s.f.ScheduleOverrides), PendingPlans: slices.Clone(s.f.PendingPlans)}
	if len(s.f.WatchPubKeys) > 0 {
		n.WatchPubKeys = make(map[string]string, len(s.f.WatchPubKeys))
		for k, v := range s.f.WatchPubKeys {
			n.WatchPubKeys[k] = v
		}
	}
	for k, v := range s.f.Locks {
		n.Locks[k] = slices.Clone(v)
	}
	for k, v := range s.f.Exposure {
		n.Exposure[k] = v
	}
	return n
}

// Generation changes after every successful write (for caches).
func (s *LKMSStore) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// GroupID is the deterministic group id of the shared fixture: SHA256 of
// the legacy outpoints sorted by (txid as shown in hex, vout), each as the
// 32-byte txid in wire order and the 4-byte little-endian vout, then the
// 32-byte migration root. Shown as hex.
func GroupID(outpoints []string, migrationRoot string) (string, error) {
	type op struct {
		txid string
		wire []byte
		vout uint32
	}
	ops := make([]op, 0, len(outpoints))
	for _, s := range outpoints {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return "", fmt.Errorf("bad outpoint %q", s)
		}
		txid := strings.ToLower(s[:i])
		b, err := hex.DecodeString(txid)
		if err != nil || len(b) != 32 {
			return "", fmt.Errorf("bad outpoint %q", s)
		}
		n, err := strconv.ParseUint(s[i+1:], 10, 32)
		if err != nil {
			return "", fmt.Errorf("bad outpoint %q", s)
		}
		slices.Reverse(b) // wire order
		ops = append(ops, op{txid, b, uint32(n)})
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].txid != ops[j].txid {
			return ops[i].txid < ops[j].txid
		}
		return ops[i].vout < ops[j].vout
	})
	root, err := hex.DecodeString(migrationRoot)
	if err != nil || len(root) != 32 {
		return "", fmt.Errorf("bad migration root")
	}
	h := sha256.New()
	for _, o := range ops {
		h.Write(o.wire)
		var v [4]byte
		binary.LittleEndian.PutUint32(v[:], o.vout)
		h.Write(v[:])
	}
	h.Write(root)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ErrGroupOverlap is returned when a new group reuses a coin of an active group.
var ErrGroupOverlap = errors.New("lkms: a coin is already in another active group")

// PutGroup saves g. For a new or reactivated group it takes a migration
// lock reference for every plan on its coins, in the same write. A coin
// may be in only one active group.
func (s *LKMSStore) PutGroup(g GroupMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.copyLocked()
	if err := putGroupInto(&next, g); err != nil {
		return err
	}
	return s.saveLocked(next)
}

func putGroupInto(next *lkmsFile, g GroupMeta) error {
	cp := cloneGroup(&g)
	idx := slices.IndexFunc(next.Groups, func(o *GroupMeta) bool { return o.GroupID == g.GroupID })
	if !g.Cancelled {
		mine := map[string]bool{}
		for _, b := range g.Batches {
			for _, o := range b.Outpoints {
				mine[o] = true
			}
		}
		for i, o := range next.Groups {
			if i == idx || o.Cancelled || o.GroupStatus == "completed" {
				continue
			}
			for _, b := range o.Batches {
				for _, op := range b.Outpoints {
					if mine[op] {
						return ErrGroupOverlap
					}
				}
			}
		}
		for _, b := range g.Batches {
			if b.PlanID == "" {
				continue
			}
			for _, op := range b.Outpoints {
				if !slices.Contains(next.Locks[op], b.PlanID) {
					next.Locks[op] = append(next.Locks[op], b.PlanID)
					sort.Strings(next.Locks[op])
				}
			}
		}
	}
	if idx >= 0 {
		next.Groups[idx] = &cp
	} else {
		next.Groups = append(next.Groups, &cp)
	}
	// The group now owns its plans: they are no longer pending.
	next.PendingPlans = slices.DeleteFunc(next.PendingPlans, func(p string) bool { return slices.Contains(g.Plans, p) })
	if len(next.PendingPlans) == 0 {
		next.PendingPlans = nil
	}
	return nil
}

// ReplaceGroup cancels old and saves g in one write (a group that grew a
// batch gets a new id). The plan locks move to g.
func (s *LKMSStore) ReplaceGroup(old string, g GroupMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.copyLocked()
	for i, o := range next.Groups {
		if o.GroupID == old {
			c := cloneGroup(o)
			c.Cancelled, c.AutoRelease, c.GroupStatus = true, false, "cancelled"
			next.Groups[i] = &c
		}
	}
	if err := putGroupInto(&next, g); err != nil {
		return err
	}
	return s.saveLocked(next)
}

// Group returns one group.
func (s *LKMSStore) Group(id string) (GroupMeta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.f.Groups {
		if g.GroupID == id {
			return cloneGroup(g), true
		}
	}
	return GroupMeta{}, false
}

// Groups returns every group sorted by id.
func (s *LKMSStore) Groups() []GroupMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]GroupMeta, 0, len(s.f.Groups))
	for _, g := range s.f.Groups {
		out = append(out, cloneGroup(g))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}

// LockPlan adds a migration lock reference of plan on each outpoint.
func (s *LKMSStore) LockPlan(plan string, outpoints []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.copyLocked()
	changed := false
	for _, op := range outpoints {
		if !slices.Contains(next.Locks[op], plan) {
			next.Locks[op] = append(next.Locks[op], plan)
			sort.Strings(next.Locks[op])
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked(next)
}

// ReleasePlans removes only these plans' references. A coin stays
// locked while another plan still holds it.
func (s *LKMSStore) ReleasePlans(plans []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.copyLocked()
	changed := false
	for op, holders := range next.Locks {
		kept := slices.DeleteFunc(slices.Clone(holders), func(p string) bool { return slices.Contains(plans, p) })
		if len(kept) == len(holders) {
			continue
		}
		changed = true
		if len(kept) == 0 {
			delete(next.Locks, op)
		} else {
			next.Locks[op] = kept
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked(next)
}

// Holders lists the plans that lock the outpoint "txid:vout".
func (s *LKMSStore) Holders(outpoint string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.f.Locks[outpoint])
}

// Locks returns a copy of the whole migration lock.
func (s *LKMSStore) Locks() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]string, len(s.f.Locks))
	for k, v := range s.f.Locks {
		out[k] = slices.Clone(v)
	}
	return out
}

// NoteExposure stores evidence for key once. Existing evidence is never
// replaced or removed: not by reorg, abandon, restart or rescan.
func (s *LKMSStore) NoteExposure(keyID string, e Exposure) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.f.Exposure[keyID]; ok {
		return nil
	}
	next := s.copyLocked()
	next.Exposure[keyID] = e
	return s.saveLocked(next)
}

// NoteExposures stores several keys in one write.
func (s *LKMSStore) NoteExposures(ev map[string]Exposure) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.copyLocked()
	changed := false
	for k, e := range ev {
		if _, ok := next.Exposure[k]; !ok {
			next.Exposure[k] = e
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked(next)
}

// ExposureOf returns the stored evidence for key.
func (s *LKMSStore) ExposureOf(keyID string) (Exposure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.f.Exposure[keyID]
	return e, ok
}

// SetScheduleOverride records (or removes) an explicit allow_incomplete
// for the schedule group id.
func (s *LKMSStore) SetScheduleOverride(id string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.f.ScheduleOverrides, id) == on {
		return nil
	}
	next := s.copyLocked()
	if on {
		next.ScheduleOverrides = append(next.ScheduleOverrides, id)
		sort.Strings(next.ScheduleOverrides)
	} else {
		next.ScheduleOverrides = slices.DeleteFunc(next.ScheduleOverrides, func(x string) bool { return x == id })
	}
	return s.saveLocked(next)
}

// ScheduleOverride reports an explicit allow_incomplete for id.
func (s *LKMSStore) ScheduleOverride(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.f.ScheduleOverrides, id)
}

// AddPendingPlan records a plan signed for a group that is not saved yet.
func (s *LKMSStore) AddPendingPlan(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.f.PendingPlans, id) {
		return nil
	}
	next := s.copyLocked()
	next.PendingPlans = append(next.PendingPlans, id)
	sort.Strings(next.PendingPlans)
	return s.saveLocked(next)
}

// DropPendingPlans forgets pending plans (for example spent ones).
func (s *LKMSStore) DropPendingPlans(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.copyLocked()
	n := len(next.PendingPlans)
	next.PendingPlans = slices.DeleteFunc(next.PendingPlans, func(p string) bool { return slices.Contains(ids, p) })
	if len(next.PendingPlans) == n {
		return nil
	}
	if len(next.PendingPlans) == 0 {
		next.PendingPlans = nil
	}
	return s.saveLocked(next)
}

// PendingPlans lists plans signed for a group that was never saved.
func (s *LKMSStore) PendingPlans() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.f.PendingPlans)
}

// AddWatchPubKey remembers the public key of a watched address, under the
// hex HASH160 of each of its address forms.
func (s *LKMSStore) AddWatchPubKey(hashes []string, pubHex string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, h := range hashes {
		if s.f.WatchPubKeys[h] != pubHex {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	next := s.copyLocked()
	if next.WatchPubKeys == nil {
		next.WatchPubKeys = map[string]string{}
	}
	for _, h := range hashes {
		next.WatchPubKeys[h] = pubHex
	}
	return s.saveLocked(next)
}

// WatchPubKey returns the public key remembered for a HASH160 (hex).
func (s *LKMSStore) WatchPubKey(hash string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.f.WatchPubKeys[hash]
	return v, ok
}
