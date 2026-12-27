// SPDX-License-Identifier: MIT

package shrincs

import "sync"

// StatefulSigner hands out stateful counters in order and makes sure each one
// is durably recorded before it is used.
//
// For every Sign call it first calls persist(next+1); only if that returns nil
// does it sign with counter next. A crash after persist but before the
// signature is published wastes one leaf but never reuses one. On restart,
// construct the signer with the last persisted value. Once the structure's
// capacity is used up, Sign returns ErrStateExhausted and callers should use
// SignStateless.
//
// A StatefulSigner is safe for concurrent use. Do not create two signers (or
// call PrivateKey.SignStateful directly) for the same key from different state.
type StatefulSigner struct {
	mu      sync.Mutex
	sk      *PrivateKey
	ctx     []byte
	next    uint64
	persist func(next uint64) error
}

// NewStatefulSigner returns a signer that starts at counter next and signs
// under SegwitP2MRContext. persist may be nil only in tests or for keys whose
// state is tracked elsewhere.
func NewStatefulSigner(sk *PrivateKey, next uint64, persist func(next uint64) error) *StatefulSigner {
	return &StatefulSigner{sk: sk, ctx: []byte(SegwitP2MRContext), next: next, persist: persist}
}

// WithContext returns s with a different signing context (at most 255 bytes).
func (s *StatefulSigner) WithContext(ctx []byte) *StatefulSigner {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctx = append([]byte(nil), ctx...)
	return s
}

// Next returns the counter the next Sign call will use.
func (s *StatefulSigner) Next() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// Remaining returns how many stateful signatures are left.
func (s *StatefulSigner) Remaining() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.sk.structure.Capacity(); s.next < c {
		return c - s.next
	}
	return 0
}

// Sign reserves the next counter (persisting it first) and signs msg with it.
// It returns the signature and the counter used.
func (s *StatefulSigner) Sign(msg [32]byte) ([]byte, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ctx) > 255 {
		return nil, 0, ErrContextTooLong
	}
	ctr := s.next
	if _, _, ok := s.sk.structure.Leaf(ctr); !ok {
		return nil, 0, ErrStateExhausted
	}
	if s.persist != nil {
		if err := s.persist(ctr + 1); err != nil {
			return nil, 0, err
		}
	}
	s.next = ctr + 1
	sig, err := s.sk.SignStatefulContext(s.ctx, msg, ctr)
	return sig, ctr, err
}
