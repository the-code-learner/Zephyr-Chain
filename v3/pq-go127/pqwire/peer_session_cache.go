package pqwire

import (
	"crypto/mldsa"
	"crypto/sha256"
	"sync"
	"time"
)

const (
	// A bounded OFFLINE, in-memory-only outstanding-challenge table.
	// This is NOT a durable globally monotonic nonce service.
	MaxExperimentalPeerPending = 32
	maxExperimentalPeerTTL     = 2 * time.Minute
)

type experimentalPeerPending struct {
	request ExperimentalPeerRequest
	expires time.Time
}

// ExperimentalPeerSessionCache is a process-local, single-use, bounded
// challenge issuer. It performs two real FIPS204 identity checks, but
// NEVER becomes an HSM, a global antirollback floor, a network session,
// a durable replay journal or an authenticated TLS channel.
// The caller MUST independently trust its roster and expected peer key.
//
// A bad response burns one challenge rather than permitting an attacker
// unlimited retries with the same signed nonce. A process restart loses
// all state; a production session needs independent nonrollbackable
// issuance/consumption, expiration, session channel binding and custody.
type ExperimentalPeerSessionCache struct {
	mu      sync.Mutex
	pending map[[32]byte]experimentalPeerPending
}

func NewExperimentalPeerSessionCache() *ExperimentalPeerSessionCache {
	return &ExperimentalPeerSessionCache{
		pending: make(map[[32]byte]experimentalPeerPending),
	}
}

// IssueExperimentalPeerChallenge signs a new CSPRNG nonce with the
// locally held requester ML-DSA-65 key and stores the EXACT signed
// request in a bounded temporary memory table BEFORE returning it.
// It never stores or publishes the requester private key.
func (s *ExperimentalPeerSessionCache) IssueExperimentalPeerChallenge(
	requester *mldsa.PrivateKey,
	network [32]byte, epoch uint64,
	expectedRosterRoot [32]byte, roster []Validator,
	expectedResponder []byte, ttl time.Duration,
) (ExperimentalPeerRequest, error) {
	if s == nil || ttl <= 0 || ttl > maxExperimentalPeerTTL {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	req, err := NewExperimentalPeerRequest(
		requester, network, epoch, expectedRosterRoot,
		roster, expectedResponder,
	)
	if err != nil {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	wire, err := req.MarshalBinary()
	if err != nil {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	key := sha256.Sum256(wire)
	stored, err := ParseExperimentalPeerRequest(wire)
	if err != nil {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	for id, entry := range s.pending {
		if !now.Before(entry.expires) {
			delete(s.pending, id)
		}
	}
	if len(s.pending) >= MaxExperimentalPeerPending {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	if _, found := s.pending[key]; found {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	s.pending[key] = experimentalPeerPending{
		request: stored, expires: now.Add(ttl),
	}
	return req, nil
}

// VerifyAndConsumeExperimentalPeerAnswer accepts at most ONE answer per
// issued request even under concurrent replay. It removes the matched
// outstanding signed nonce BEFORE verifying the peer response; on
// authentication failure a new challenge must be issued. This
// process-local policy is NOT a remote antirollback fence.
func (s *ExperimentalPeerSessionCache) VerifyAndConsumeExperimentalPeerAnswer(
	answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64,
	expectedRosterRoot [32]byte, roster []Validator,
	expectedResponder []byte,
) error {
	if s == nil {
		return ErrExperimentalPeerAuth
	}
	wire, err := answer.Request.MarshalBinary()
	if err != nil {
		return ErrExperimentalPeerAuth
	}
	key := sha256.Sum256(wire)
	s.mu.Lock()
	if s.pending == nil {
		s.mu.Unlock()
		return ErrExperimentalPeerAuth
	}
	entry, exists := s.pending[key]
	// Removing BEFORE crypto (whether expired or not) guarantees a
	// concurrent or retried answer never gets a second acceptance.
	delete(s.pending, key)
	s.mu.Unlock()
	if !exists || !time.Now().Before(entry.expires) {
		return ErrExperimentalPeerAuth
	}
	if err := VerifyPinnedExperimentalPeerAnswer(
		answer, entry.request, network, epoch, expectedRosterRoot,
		roster, expectedResponder,
	); err != nil {
		return ErrExperimentalPeerAuth
	}
	return nil
}
