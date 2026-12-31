// SPDX-License-Identifier: MIT

// Package p2mrkeys is a small keystore for DIP-P2MR outputs. Each entry is one
// single-leaf output under policy A, B, C or D. Secrets are kept as seeds
// (Falcon, SHRINCS) or scalars (P-521) in a 0600 JSON file next to the chain
// data. SHRINCS stateful positions are persisted before each signature.
package p2mrkeys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"dogego/consensus/p2mr"
	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/p521"
	"dogego/pqcrypto/shrincs"

	"github.com/cockroachdb/pebble/vfs"
)

// FileName is the keystore file inside the chain data directory.
const FileName = "p2mr_wallet.json"

// Key is one clause secret.
type Key struct {
	Suite  byte   `json:"suite"`
	Secret string `json:"secret"` // hex: P-521 scalar or 48-byte seed
	// Next is the next SHRINCS stateful position (stateful keys only).
	Next uint64 `json:"next,omitempty"`
}

// Entry is one P2MR output the store can sign for.
type Entry struct {
	Policy   string `json:"policy"`
	Root     string `json:"root"`
	Body     string `json:"body"`
	Stateful bool   `json:"stateful,omitempty"`
	Keys     []Key  `json:"keys"`
	Label    string `json:"label,omitempty"`
	// Purpose and SeedPath are set for keys derived from the seed.
	Purpose  string `json:"purpose,omitempty"`
	SeedPath string `json:"seed_path,omitempty"`
}

// SeedState is the account node of a DogePQ seed (see seed.go) and the next
// index of each "policy/purpose".
type SeedState struct {
	Account   uint32            `json:"account"`
	Key       string            `json:"key"`
	ChainCode string            `json:"chain_code"`
	Next      map[string]uint32 `json:"next"`
}

type fileFormat struct {
	Version int        `json:"version"`
	Entries []*Entry   `json:"entries"`
	Seed    *SeedState `json:"seed,omitempty"`
}

// Store is a file-backed keystore. It is safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	path     string
	entries  []*Entry
	seed     *SeedState
	diskHash [32]byte
	// states holds the one StatefulSigner of each stateful SHRINCS key
	// (keyed by root and key index). shrincs requires a single signer per
	// key: two signers built from the same persisted position would sign
	// two messages at one position.
	states map[string]*shrincs.StatefulSigner
}

var (
	openMu sync.Mutex
	opened = map[string]*Store{}
)

// Open loads (or creates on first write) the keystore in dir. Stores are
// shared per path so concurrent RPCs see one state.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("p2mr wallet: no data directory")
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
			return nil, fmt.Errorf("p2mr wallet: %w", err)
		}
		s.entries = f.Entries
		s.seed = f.Seed
		s.diskHash = sha256.Sum256(b)
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	opened[path] = s
	return s, nil
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(fileFormat{Version: 1, Entries: s.entries, Seed: s.seed}, "", "  ")
	if err != nil {
		return err
	}
	// Refuse stale writers, including other processes using this wallet.
	lock, err := vfs.Default.Lock(s.path + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	var current [32]byte
	if raw, e := os.ReadFile(s.path); e == nil {
		current = sha256.Sum256(raw)
	} else if !os.IsNotExist(e) {
		return e
	}
	if current != s.diskHash {
		return errors.New("p2mr wallet changed on disk, reopen before writing")
	}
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
	s.diskHash = sha256.Sum256(b)
	return syncDir(filepath.Dir(s.path))
}

// syncDir makes a rename in dir durable. Windows cannot sync a directory
// handle (and NTFS renames are journaled), so it is skipped there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

func copyEntry(e *Entry) *Entry {
	c := *e
	c.Keys = append([]Key(nil), e.Keys...)
	return &c
}

func (s *Store) liveLocked(root string) *Entry {
	for _, e := range s.entries {
		if e.Root == root {
			return e
		}
	}
	return nil
}

// New generates keys for policy ("A".."D") and stores the entry. stateful
// selects SHRINCS stateful signing for policies B and D. With a seed the keys
// come from the next receive index of the policy, otherwise from the OS RNG.
func (s *Store) New(policy string, stateful bool, label string) (*Entry, error) {
	s.mu.Lock()
	seeded := s.seed != nil
	var index uint32
	if seeded {
		index = s.seed.Next[policy+"/receive"]
	}
	s.mu.Unlock()
	if seeded {
		return s.newSeeded(policy, "receive", index, stateful, label, true)
	}
	pol, err := p2mr.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	e := &Entry{Policy: policy, Stateful: stateful, Label: label}
	for _, suite := range pol.Suites() {
		var secret []byte
		switch suite {
		case p2mr.SuiteP521:
			k, err := p521.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			secret = p2mr.P521Scalar(k)
		default:
			secret = make([]byte, 48)
			if _, err := rand.Read(secret); err != nil {
				return nil, err
			}
		}
		e.Keys = append(e.Keys, Key{Suite: suite, Secret: hex.EncodeToString(secret)})
	}
	return s.add(e, stateful, nil)
}

// NewAt stores the seed keys of policy/purpose at index (stateless). An
// existing entry for the same keys is returned unchanged.
func (s *Store) NewAt(policy, purpose string, index uint32) (*Entry, error) {
	return s.newSeeded(policy, purpose, index, false, "", false)
}

func (s *Store) newSeeded(policy, purpose string, index uint32, stateful bool, label string, advance bool) (*Entry, error) {
	pol, err := p2mr.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	st := s.seed
	s.mu.Unlock()
	if st == nil {
		return nil, errors.New("p2mr wallet: no seed")
	}
	node, err := st.node()
	if err != nil {
		return nil, err
	}
	e := &Entry{Policy: policy, Stateful: stateful, Label: label, Purpose: purpose,
		SeedPath: SeedPath(st.Account, policy, purpose, index)}
	for i, suite := range pol.Suites() {
		anchor, err := node.Anchor(policy, purpose, index, i)
		if err != nil {
			return nil, err
		}
		secret, err := ClauseSecret(suite, anchor)
		if err != nil {
			return nil, err
		}
		e.Keys = append(e.Keys, Key{Suite: suite, Secret: hex.EncodeToString(secret)})
	}
	var bump func()
	if advance {
		key := policy + "/" + purpose
		bump = func() {
			if s.seed.Next[key] <= index {
				s.seed.Next[key] = index + 1
			}
		}
	}
	return s.add(e, stateful, bump)
}

// add computes the leaf of e, enrols stateful keys and saves e. update runs
// under the lock before the save.
func (s *Store) add(e *Entry, stateful bool, update func()) (*Entry, error) {
	signers, err := s.signersLocked(e, false)
	if err != nil {
		return nil, err
	}
	body, root, err := p2mr.LeafForSigners(signers)
	if err != nil {
		return nil, err
	}
	e.Body = hex.EncodeToString(body)
	e.Root = hex.EncodeToString(root[:])
	s.mu.Lock()
	if old := s.liveLocked(e.Root); old != nil && update == nil {
		s.mu.Unlock()
		return copyEntry(old), nil
	}
	s.mu.Unlock()
	if stateful {
		for _, signer := range signers {
			if sg, ok := signer.(*p2mr.SHRINCSSigner); ok {
				if err := enrol(sg.Key); err != nil {
					return nil, fmt.Errorf("SHRINCS guard enrolment: %w", err)
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var prevNext map[string]uint32
	if update != nil {
		prevNext = make(map[string]uint32, len(s.seed.Next))
		for k, v := range s.seed.Next {
			prevNext[k] = v
		}
		update()
	}
	exists := s.liveLocked(e.Root) != nil
	if !exists {
		s.entries = append(s.entries, e)
	}
	if err := s.saveLocked(); err != nil {
		if !exists {
			s.entries = s.entries[:len(s.entries)-1]
		}
		if prevNext != nil {
			s.seed.Next = prevNext
		}
		return nil, err
	}
	if exists {
		return copyEntry(s.liveLocked(e.Root)), nil
	}
	return copyEntry(e), nil
}

// HasSeed reports whether new keys come from a seed.
func (s *Store) HasSeed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seed != nil
}

// SetSeed stores the account node of a BIP39 seed. A store keeps one seed.
func (s *Store) SetSeed(seed []byte, account uint32) error {
	if account >= hardened {
		return errors.New("p2mr wallet: invalid account")
	}
	node, err := AccountNode(seed, account)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seed != nil {
		return errors.New("p2mr wallet: this wallet already has a P2MR seed")
	}
	s.seed = &SeedState{Account: account, Key: hex.EncodeToString(node.Key[:]),
		ChainCode: hex.EncodeToString(node.ChainCode[:]), Next: map[string]uint32{}}
	if err := s.saveLocked(); err != nil {
		s.seed = nil
		return err
	}
	return nil
}

// SetNext raises the next index of policy/purpose to at least next.
func (s *Store) SetNext(policy, purpose string, next uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seed == nil {
		return errors.New("p2mr wallet: no seed")
	}
	key := policy + "/" + purpose
	if s.seed.Next[key] >= next {
		return nil
	}
	prev := s.seed.Next[key]
	s.seed.Next[key] = next
	if err := s.saveLocked(); err != nil {
		s.seed.Next[key] = prev
		return err
	}
	return nil
}

// Seed returns a copy of the seed state, or nil.
func (s *Store) Seed() *SeedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seed == nil {
		return nil
	}
	c := *s.seed
	c.Next = make(map[string]uint32, len(s.seed.Next))
	for k, v := range s.seed.Next {
		c.Next[k] = v
	}
	return &c
}

func (st *SeedState) node() (SeedNode, error) {
	var n SeedNode
	k, err := hex.DecodeString(st.Key)
	if err != nil || len(k) != 32 {
		return n, errors.New("p2mr wallet: bad seed key")
	}
	c, err := hex.DecodeString(st.ChainCode)
	if err != nil || len(c) != 32 {
		return n, errors.New("p2mr wallet: bad seed chain code")
	}
	copy(n.Key[:], k)
	copy(n.ChainCode[:], c)
	return n, nil
}

// Entries returns a snapshot of all entries.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		out[i] = *e
		out[i].Keys = append([]Key(nil), e.Keys...)
	}
	return out
}

// Lookup returns a copy of the entry committing to root.
func (s *Store) Lookup(root [32]byte) (*Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.liveLocked(hex.EncodeToString(root[:])); e != nil {
		return copyEntry(e), true
	}
	return nil, false
}

// PublicKeys returns the clause public keys of e in order.
func (s *Store) PublicKeys(e *Entry) ([][]byte, error) {
	signers, err := s.signersLocked(e, false)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, len(signers))
	for i, k := range signers {
		out[i] = k.PublicKey()
	}
	return out, nil
}

// Signers returns key signers for e. Stateful SHRINCS signers persist the
// next position in the keystore before each signature.
func (s *Store) Signers(e *Entry) ([]p2mr.KeySigner, error) {
	return s.signersLocked(e, true)
}

// StatelessSigners never touches the position counter or guard.
func (s *Store) StatelessSigners(e *Entry) ([]p2mr.KeySigner, error) {
	return s.signersLocked(e, false)
}

func (s *Store) signersLocked(e *Entry, withState bool) ([]p2mr.KeySigner, error) {
	out := make([]p2mr.KeySigner, 0, len(e.Keys))
	for i := range e.Keys {
		k := &e.Keys[i]
		secret, err := hex.DecodeString(k.Secret)
		if err != nil {
			return nil, err
		}
		switch k.Suite {
		case p2mr.SuiteP521:
			priv, err := p2mr.P521PrivateKeyFromScalar(secret)
			if err != nil {
				return nil, err
			}
			out = append(out, &p2mr.P521Signer{Key: priv, Rand: rand.Reader})
		case p2mr.SuiteFalcon:
			pk, sk, err := falconpadded.GenerateKey(secret)
			if err != nil {
				return nil, err
			}
			out = append(out, &p2mr.FalconSigner{Public: pk, Private: sk, Rand: rand.Reader})
		case p2mr.SuiteSHRINCS:
			_, sk, err := shrincs.GenerateKey(secret)
			if err != nil {
				return nil, err
			}
			sg := &p2mr.SHRINCSSigner{Key: sk, Rand: rand.Reader}
			if withState && e.Stateful {
				st, err := s.statefulSigner(e.Root, i, sk)
				if err != nil {
					return nil, err
				}
				sg.State = st
			}
			out = append(out, sg)
		default:
			return nil, fmt.Errorf("p2mr wallet: unknown suite 0x%02x", k.Suite)
		}
	}
	return out, nil
}

// statefulSigner returns the single shared signer for key idx of the entry
// committing to root, starting from the persisted position.
func (s *Store) statefulSigner(root string, idx int, sk *shrincs.PrivateKey) (*shrincs.StatefulSigner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := fmt.Sprintf("%s:%d", root, idx)
	if st, ok := s.states[id]; ok {
		return st, nil
	}
	live := s.liveLocked(root)
	if live == nil || idx >= len(live.Keys) {
		return nil, errors.New("p2mr wallet: entry not in the keystore")
	}
	st := shrincs.NewStatefulSigner(sk, live.Keys[idx].Next, func(next uint64) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		e := s.liveLocked(root)
		if e == nil {
			return errors.New("p2mr wallet: entry not in the keystore")
		}
		old := e.Keys[idx].Next
		// Positions only move forward; anything else means a second
		// writer and would plant a reuse.
		if next <= old {
			return fmt.Errorf("p2mr wallet: stateful position %d already used (stored %d)", next-1, old)
		}
		e.Keys[idx].Next = next
		if err := s.saveLocked(); err != nil {
			e.Keys[idx].Next = old
			return err
		}
		// A failed reservation consumes a position but never releases a signature.
		return closePosition(sk, next-1)
	})
	if s.states == nil {
		s.states = map[string]*shrincs.StatefulSigner{}
	}
	s.states[id] = st
	return st, nil
}
