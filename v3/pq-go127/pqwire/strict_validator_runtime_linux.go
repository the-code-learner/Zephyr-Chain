//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"sync"
)

// ExperimentalAnchoredMode selects the explicit, verified consensus
// transition. No fallback from an ordinary vote to an epoch transition.
type ExperimentalAnchoredMode uint8

const (
	ExperimentalAnchoredOrdinary ExperimentalAnchoredMode = iota + 1
	ExperimentalAnchoredHandover
	ExperimentalAnchoredActivation
)

// ExperimentalStrictValidatorRuntime owns one serialized research
// signing session. The exact independently supplied opening record
// and floor must agree with local disk before every operation. This
// runtime never invokes the local-only signing path or accepts a
// caller-selected successor record. Any operation error permanently
// stops the operator-facing Vote/Advance session. VoteAdmitted only
// exempts positively classified pre-reservation evidence refusals.
// This is NOT a public request handler, HSM or live BFT scheduler.
// Raw key aliases and direct lab APIs outside it remain out of scope.
type ExperimentalStrictValidatorRuntime struct {
	mu         sync.Mutex
	dir        string
	key        *mldsa.PrivateKey
	store      ExperimentalAnchoredFloorStore
	current    ExperimentalAnchoredValidatorRecord
	stopped    bool
	roundProof bool
}

func copyStrictValidatorRecord(r ExperimentalAnchoredValidatorRecord) ExperimentalAnchoredValidatorRecord {
	r.Journal.ValidatorPublicKey = append([]byte(nil), r.Journal.ValidatorPublicKey...)
	return r
}

func OpenExperimentalStrictValidatorRuntime(ctx context.Context, dir string, key *mldsa.PrivateKey, expected ExperimentalAnchoredValidatorRecord, store ExperimentalAnchoredFloorStore) (*ExperimentalStrictValidatorRuntime, error) {
	if key == nil || !bytes.Equal(key.PublicKey().Bytes(), expected.Journal.ValidatorPublicKey) {
		return nil, ErrExperimentalFencing
	}
	if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dir, expected, store); err != nil {
		return nil, ErrExperimentalFencing
	}
	return &ExperimentalStrictValidatorRuntime{
		dir: dir, key: key, store: store, current: copyStrictValidatorRecord(expected),
	}, nil
}

// Snapshot returns only the last positively acknowledged record, not
// a recovery instruction. A stopped runtime may have a newer durable
// local or remote reservation. Never reset either to this snapshot.
func (v *ExperimentalStrictValidatorRuntime) Snapshot() (ExperimentalAnchoredValidatorRecord, bool) {
	if v == nil {
		return ExperimentalAnchoredValidatorRecord{}, true
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return copyStrictValidatorRecord(v.current), v.stopped
}

// Vote takes a full verified proposal, never a naked target. The
// operation is serialized with all advances. Inputs are caller-owned
// immutable public evidence for the duration of the call.
func (v *ExperimentalStrictValidatorRuntime) Vote(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, mode ExperimentalAnchoredMode) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.vote(ctx, h, c, phase, qc, mode, false, nil)
}

// ErrExperimentalVoteAdmission means no reservation was attempted and
// no signature released for this refused public vote request. It does
// not assert that a different process could not have advanced the floor.
var ErrExperimentalVoteAdmission = errors.New("experimental vote evidence rejected before reservation")

// VoteAdmitted is the verifier-facing entry point. Its caller must
// authenticate peers, limit inputs/work, and supply an operator-
// controlled context (not a peer-controlled cancellation signal).
// Deterministic evidence failures leave the session usable; uncertain
// local/external state or any failure after reservation stops it.
// Advances remain operator-facing and fail-stop.
func (v *ExperimentalStrictValidatorRuntime) VoteAdmitted(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, mode ExperimentalAnchoredMode) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.vote(ctx, h, c, phase, qc, mode, true, nil)
}

func (v *ExperimentalStrictValidatorRuntime) vote(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, mode ExperimentalAnchoredMode, admission bool, proof []ExperimentalRoundTimeoutCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, Evidence, error) {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalFencing
	}
	if v == nil {
		return fail()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.stopped {
		return fail()
	}
	handle, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, v.dir, v.current, v.store)
	if err != nil {
		v.stopped = true
		return fail()
	}
	if mode < ExperimentalAnchoredOrdinary || mode > ExperimentalAnchoredActivation ||
		!v.admitsRound(ctx, h, c.Proposal.Round, mode, proof) {
		if admission && ctx.Err() == nil {
			return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalVoteAdmission
		}
		v.stopped = true
		return fail()
	}
	next, e, err := handle.signClassified(ctx, v.key, h, c, phase, qc, mode == ExperimentalAnchoredActivation, mode == ExperimentalAnchoredHandover)
	if admission && err == errAnchoredVoteAdmission && ctx.Err() == nil {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalVoteAdmission
	}
	if err != nil {
		v.stopped = true
		return fail()
	}
	v.current = copyStrictValidatorRecord(next)
	return copyStrictValidatorRecord(next), e, nil
}

// Advance never takes a caller-selected journal record. It requires
// the authenticated finalized proof through the appropriate verified
// height/epoch advancement method and exact independent floor CAS.
func (v *ExperimentalStrictValidatorRuntime) Advance(ctx context.Context, h ExperimentalValidatorHistory, tip ExperimentalCheckpoint, root [32]byte, mode ExperimentalAnchoredMode) (ExperimentalAnchoredValidatorRecord, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, error) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	if v == nil {
		return fail()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.stopped {
		return fail()
	}
	handle, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, v.dir, v.current, v.store)
	if err != nil {
		v.stopped = true
		return fail()
	}
	var next ExperimentalAnchoredValidatorRecord
	switch mode {
	case ExperimentalAnchoredOrdinary:
		next, err = handle.Advance(ctx, h, tip, root)
	case ExperimentalAnchoredHandover:
		next, err = handle.AdvanceRetainedEpoch(ctx, h, tip, root)
	case ExperimentalAnchoredActivation:
		next, err = handle.CompleteActivation(ctx, h, tip, root)
	default:
		err = ErrExperimentalFencing
	}
	if err != nil {
		v.stopped = true
		return fail()
	}
	v.current = copyStrictValidatorRecord(next)
	return copyStrictValidatorRecord(next), nil
}
