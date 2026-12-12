package pqwire

import (
	"errors"
	"math"
)

var ErrExperimentalLock = errors.New("unsafe or replayed experimental BFT signing intent")

// ExperimentalConservativeLock is an IN-MEMORY, transport-independent
// authorization STATE, NOT an actual signer, durable WAL or HSM fence.
// Fields are values only; every caller MUST load an authenticated,
// globally nonrollbackable state, atomically persist the authorized NEXT
// state and THEN sign, all under a single exclusive operator identity.
// Never let an untrusted peer provide or reset this state.
type ExperimentalConservativeLock struct {
	Network             [32]byte
	Epoch               uint64
	Height              uint64
	HasPrevote          bool
	LastPrevoteRound    uint64
	LastPrevoteTarget   [32]byte
	HasPrecommit        bool
	LastPrecommitRound  uint64
	LastPrecommitTarget [32]byte
	Locked              bool
	LockedRound         uint64
	LockedTarget        [32]byte
}

// NewExperimentalConservativeLock creates a new in-memory height context.
// A real validator must not call this if a prior signed intent exists for
// the same (network, epoch, height) in its external protected journal.
func NewExperimentalConservativeLock(network [32]byte, epoch, height uint64) (ExperimentalConservativeLock, error) {
	if network == ([32]byte{}) || height == 0 {
		return ExperimentalConservativeLock{}, ErrExperimentalLock
	}
	return ExperimentalConservativeLock{Network: network, Epoch: epoch, Height: height}, nil
}

func (s ExperimentalConservativeLock) validateShape() error {
	if s.Network == ([32]byte{}) || s.Height == 0 ||
		(s.HasPrevote && s.LastPrevoteTarget == ([32]byte{})) ||
		(!s.HasPrevote && (s.LastPrevoteRound != 0 || s.LastPrevoteTarget != ([32]byte{}))) ||
		(s.HasPrecommit && s.LastPrecommitTarget == ([32]byte{})) ||
		(!s.HasPrecommit && (s.LastPrecommitRound != 0 || s.LastPrecommitTarget != ([32]byte{}))) ||
		(s.Locked && (s.LockedTarget == ([32]byte{}) || !s.HasPrecommit)) ||
		(!s.Locked && (s.LockedRound != 0 || s.LockedTarget != ([32]byte{}))) ||
		// A PRECOMMIT lock is never released by the conservative V3
		// signing policy. Even a digest-correct imported journal must not
		// claim that a later PREVOTE switched to a different block, or
		// that PRECOMMIT occurred in a round not yet prevoted.
		(s.HasPrecommit && (!s.HasPrevote || !s.Locked ||
			s.LastPrecommitTarget != s.LockedTarget ||
			s.LastPrevoteTarget != s.LockedTarget ||
			s.LastPrecommitRound < s.LockedRound ||
			s.LastPrecommitRound > s.LastPrevoteRound)) {
		return ErrExperimentalLock
	}
	return nil
}

// AuthorizeExperimentalPrevoteIntent is a FAIL-CLOSED local signing
// precondition. An existing non-nil lock forbids prevoting for any other
// block at the SAME height, even at a later round. That is stricter than
// standard Tendermint-style validRound unlocking: this educational policy
// deliberately sacrifices liveness rather than inventing unlock safety.
// A nil prevote and timely peer timeout transitions are NOT modelled.
func AuthorizeExperimentalPrevoteIntent(
	current ExperimentalConservativeLock, round uint64, target [32]byte,
) (ExperimentalConservativeLock, error) {
	if current.validateShape() != nil || target == ([32]byte{}) ||
		(current.Locked && target != current.LockedTarget) ||
		(current.HasPrevote && (round < current.LastPrevoteRound ||
			(round == current.LastPrevoteRound &&
				target != current.LastPrevoteTarget))) ||
		(current.HasPrecommit && round < current.LastPrecommitRound) {
		return ExperimentalConservativeLock{}, ErrExperimentalLock
	}
	next := current
	if !next.HasPrevote || round > next.LastPrevoteRound {
		next.HasPrevote = true
		next.LastPrevoteRound = round
		next.LastPrevoteTarget = target
	}
	return next, nil
}

// AuthorizeExperimentalPrecommitIntent requires a genuine >=3-of-4
// (>2/3 weighted) PREVOTE quorum for the same target, round and externally
// authorized roster. It refuses to sign a precommit unless THIS local
// signing state previously authorized an exactly matching prevote.
// Once a non-nil lock is acquired, conflicting targets cannot be signed
// at any later round by this intentionally conservative algorithm.
//
// This function returns ONLY the next state; a production caller MUST
// durably reserve it in nonrollbackable remote custody BEFORE generating
// a real ML-DSA PRECOMMIT signature. It never writes a journal or signs.
func AuthorizeExperimentalPrecommitIntent(
	current ExperimentalConservativeLock,
	prevotes ExperimentalPhaseCertificate,
	expectedRoot [32]byte, roster []Validator,
) (ExperimentalConservativeLock, error) {
	if current.validateShape() != nil ||
		!current.HasPrevote ||
		prevotes.Phase != PurposePrevote ||
		prevotes.Network != current.Network ||
		prevotes.Epoch != current.Epoch ||
		prevotes.Height != current.Height ||
		prevotes.Round != current.LastPrevoteRound ||
		prevotes.Target != current.LastPrevoteTarget ||
		(current.Locked && prevotes.Target != current.LockedTarget) ||
		(current.HasPrecommit && (prevotes.Round < current.LastPrecommitRound ||
			(prevotes.Round == current.LastPrecommitRound &&
				prevotes.Target != current.LastPrecommitTarget))) {
		return ExperimentalConservativeLock{}, ErrExperimentalLock
	}
	if err := VerifyPinnedExperimentalPhaseCertificate(
		prevotes, PurposePrevote, current.Network, current.Epoch,
		current.Height, prevotes.Round, prevotes.Target, expectedRoot,
		roster,
	); err != nil {
		return ExperimentalConservativeLock{}, ErrExperimentalLock
	}
	next := current
	if !next.HasPrecommit || prevotes.Round > next.LastPrecommitRound {
		next.HasPrecommit = true
		next.LastPrecommitRound = prevotes.Round
		next.LastPrecommitTarget = prevotes.Target
	}
	if !next.Locked {
		next.Locked = true
		next.LockedRound = prevotes.Round
		next.LockedTarget = prevotes.Target
	}
	return next, nil
}

// AdvanceExperimentalConservativeHeight only accepts the independently
// authenticated NEXT-block checkpoint from an external safe BFT runtime.
// An offline vote QC / peer-supplied checkpoint cannot authorize this
// advance: the caller must first independently prove finalized state.
func AdvanceExperimentalConservativeHeight(
	current ExperimentalConservativeLock,
	finalizedTip ExperimentalCheckpoint,
	nextHeight uint64,
) (ExperimentalConservativeLock, error) {
	if current.validateShape() != nil || !current.HasPrecommit ||
		finalizedTip.Network != current.Network ||
		finalizedTip.Height != current.Height ||
		finalizedTip.BlockHash != current.LockedTarget ||
		finalizedTip.ActiveRosterRoot == ([32]byte{}) ||
		nextHeight != current.Height+1 || current.Height == math.MaxUint64 {
		return ExperimentalConservativeLock{}, ErrExperimentalLock
	}
	// The authenticity and actual multi-phase FINALITY of finalizedTip
	// are external PRECONDITIONS, not proven by this state transition.
	return NewExperimentalConservativeLock(
		current.Network, finalizedTip.ActiveEpoch, nextHeight,
	)
}
