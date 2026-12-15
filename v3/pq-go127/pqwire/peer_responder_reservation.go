package pqwire

import (
	"crypto/mldsa"
	"sync"
)

// MaxExperimentalPeerResponderSeen bounds the lab-only in-process request
// digest journal. At capacity, it fails closed; old digests never expire
// while this process lives. No process restart or VM snapshot is safe.
const MaxExperimentalPeerResponderSeen = 64

const experimentalPeerResponderReserveDomain = "zephyr/v3/peer-responder-request-once/1"

// ExperimentalPeerResponderReservation is a fail-closed adapter contract.
// A production implementation must atomically and durably reserve every
// independently verified signed request digest before any answer signature,
// with globally nonrollbackable state and exclusive key custody. Implementing
// this interface with RAM, local snapshots or a mock does NOT satisfy that.
type ExperimentalPeerResponderReservation interface {
	ReserveExperimentalPeerRequest(digest [32]byte) (bool, error)
}

// ExperimentalPeerResponderMemoryJournal is a bounded test-only implementation
// of one-time reservation; it is deliberately NOT durable or reusable for
// production peer/server authentication.
type ExperimentalPeerResponderMemoryJournal struct {
	mu    sync.Mutex
	seen  map[[32]byte]struct{}
	limit int
}

func NewExperimentalPeerResponderMemoryJournal() *ExperimentalPeerResponderMemoryJournal {
	return newExperimentalPeerResponderMemoryJournal(MaxExperimentalPeerResponderSeen)
}

// Internal research-only explicit budget. No eviction or renewal.
// Keep a hard ceiling even in a larger bounded experiment.
func newExperimentalPeerResponderMemoryJournal(limit int) *ExperimentalPeerResponderMemoryJournal {
	if limit < 1 || limit > 4096 {
		return nil
	}
	return &ExperimentalPeerResponderMemoryJournal{
		seen:  make(map[[32]byte]struct{}),
		limit: limit,
	}
}

// ReserveExperimentalPeerRequest performs one atomic test-only reservation.
// The journal never evicts entries: a repeated signed request is refused for
// this process lifetime, including after other requests have been accepted.
func (m *ExperimentalPeerResponderMemoryJournal) ReserveExperimentalPeerRequest(digest [32]byte) (bool, error) {
	if m == nil || digest == ([32]byte{}) {
		return false, ErrExperimentalPeerAuth
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		return false, ErrExperimentalPeerAuth
	}
	if _, used := m.seen[digest]; used {
		return false, ErrExperimentalPeerAuth
	}
	if len(m.seen) >= m.limit {
		return false, ErrExperimentalPeerAuth
	}
	m.seen[digest] = struct{}{}
	return true, nil
}

// SignExperimentalPeerAnswerReserved authenticates the request against the
// responder's independently provisioned pinned roster BEFORE attempting an
// atomic reserve-before-sign. The digest covers the exact canonical SIGNED
// request and an independent request-replay domain. A failed, duplicate or
// unavailable reservation MUST NOT produce an answer signature.
//
// This is not a network listener or TLS channel binding. No time-based
// eviction is allowed in the memory mock, because ZPH3 has no authenticated
// expiry timestamp and its old signed challenge could otherwise be replayed.
// Only a real globally nonrollbackable reservation provider plus an approved
// peer-session protocol and key custody can be production-eligible.
func SignExperimentalPeerAnswerReserved(
	journal ExperimentalPeerResponderReservation,
	responder *mldsa.PrivateKey,
	request ExperimentalPeerRequest,
	network [32]byte,
	epoch uint64,
	expectedRosterRoot [32]byte,
	roster []Validator,
) (ExperimentalPeerAnswer, error) {
	if journal == nil || responder == nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	if VerifyPinnedExperimentalPeerRequest(
		request, network, epoch, expectedRosterRoot,
		roster, responder.PublicKey().Bytes(),
	) != nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	wire, err := request.MarshalBinary()
	if err != nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	digest := experimentalPeerDigest(experimentalPeerResponderReserveDomain, wire)
	ok, err := journal.ReserveExperimentalPeerRequest(digest)
	if err != nil || !ok {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	// The reservation is intentionally never reversed if signing fails.
	// Treat any uncertain signer outcome as burned and re-challenge.
	return SignExperimentalPeerAnswer(
		responder, request, network, epoch, expectedRosterRoot, roster,
	)
}
