package pqwire

import (
	"bytes"
	"context"
	"errors"
	"math"
)

// ErrExperimentalHeightAdvance means a source-only height transition
// was not independently verified, atomically recorded or read back.
var ErrExperimentalHeightAdvance = errors.New("unverified experimental V3 height-advance fencing")

// ExperimentalFencedHeightEvidence binds ONE height to both distinct
// FIPS204 phase quorums, full deterministic execution, and independently
// established parent/tip checkpoint AND account roots. The caller must
// never obtain expected pins from the candidate block or a hostile peer.
//
// This proof does NOT establish BFT-safe locking, network finality,
// multi-operator custody or independence of the external trust pins.
type ExperimentalFencedHeightEvidence struct {
	Parent          ExperimentalCheckpoint
	ParentStateRoot [32]byte
	ParentAccounts  []ExperimentalAccount
	ActiveRoster    []Validator
	Block           ExperimentalPhaseOnlyExecutedBlock
	Tip             ExperimentalCheckpoint
	TipStateRoot    [32]byte
}

// ExperimentalHeightAdvanceJournal is a HIGH-TRUST extension of the
// monotonic fencing contract. A provider MUST authenticate the local
// validator identity, independently provision and enforce its own
// parent/tip trust pins, cryptographically revalidate the supplied
// complete execution and phase quorums, and durably/linearly CAS
// revision + digest + NEXT HEIGHT before success.
//
// A mock that merely checks a hash, a local WAL, a successful QC from a
// peer, or a backend that copies "independent" pins from this request
// is NOT a production provider. Fail closed if this extension is absent.
type ExperimentalHeightAdvanceJournal interface {
	ExperimentalMonotonicJournal
	CompareAndSwapVerifiedHeight(
		ctx context.Context,
		validatorPublicKey []byte,
		expectedRevision uint64,
		expectedDigest [32]byte,
		next ExperimentalSigningJournalEntry,
		proof ExperimentalFencedHeightEvidence,
	) error
}

// experimentalNextHeightJournal uses the SAME hash-chained ZSJ3 revision
// stream as ordinary per-round voting intents. It NEVER mints a fresh
// revision-one genesis at H+1. The old signed locks remain committed
// cryptographically in PreviousDigest, with antirollback still external.
func experimentalNextHeightJournal(
	current ExperimentalSigningJournalEntry,
	nextState ExperimentalConservativeLock,
) (ExperimentalSigningJournalEntry, error) {
	if current.Validate() != nil ||
		!current.State.HasPrecommit || !current.State.Locked ||
		current.Revision == math.MaxUint64 ||
		current.State.Height == math.MaxUint64 ||
		nextState.Network != current.State.Network ||
		nextState.Epoch != current.State.Epoch ||
		nextState.Height != current.State.Height+1 ||
		nextState.HasPrevote || nextState.HasPrecommit || nextState.Locked ||
		nextState.LastPrevoteRound != 0 ||
		nextState.LastPrecommitRound != 0 ||
		nextState.LockedRound != 0 ||
		nextState.LastPrevoteTarget != ([32]byte{}) ||
		nextState.LastPrecommitTarget != ([32]byte{}) ||
		nextState.LockedTarget != ([32]byte{}) ||
		nextState.validateShape() != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalHeightAdvance
	}
	next := ExperimentalSigningJournalEntry{
		ValidatorPublicKey: append([]byte(nil), current.ValidatorPublicKey...),
		Revision:           current.Revision + 1,
		PreviousDigest:     current.Digest,
		State:              nextState,
	}
	next.Digest = experimentalJournalDigest(next)
	if next.Validate() != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalHeightAdvance
	}
	return next, nil
}

// AdvanceOnVerifiedExecutedPhaseCandidate is an OFFLINE experimental
// lab-only bridge from H to H+1. It refuses to release a lock without
// BOTH actual signed ML-DSA PREVOTE/PRECOMMIT quorums, verified executed
// state and separately provisioned parent/tip pins. Roster changes are
// intentionally refused until a full H+1 new-committee proof and remote
// signer handover can be authenticated and fenced.
//
// The remote provider must independently authenticate the checkpoint
// and validate the proof again before durable CompareAndSwapVerifiedHeight.
// A returned signer is only usable at the NEW height. The old instance
// remains stale and is refused by the remote height mismatch. A lost
// CAS acknowledgement is an error, NOT an invitation to reset state.
func (s *ExperimentalFencedSigner) AdvanceOnVerifiedExecutedPhaseCandidate(
	ctx context.Context,
	proof ExperimentalFencedHeightEvidence,
) (*ExperimentalFencedSigner, error) {
	if s == nil || s.privateKey == nil || s.journal == nil ||
		ctx == nil || ctx.Err() != nil ||
		s.height == math.MaxUint64 {
		return nil, ErrExperimentalHeightAdvance
	}
	remote, ok := s.journal.(ExperimentalHeightAdvanceJournal)
	if !ok {
		return nil, ErrExperimentalHeightAdvance
	}
	if proof.Block.Transition != nil ||
		proof.Block.Header.TransitionDigest != ([32]byte{}) ||
		proof.Parent.Network != s.network ||
		proof.Parent.ActiveEpoch != s.epoch ||
		proof.Parent.ActiveRosterRoot == ([32]byte{}) ||
		proof.Parent.Height == math.MaxUint64 ||
		proof.Parent.Height+1 != s.height ||
		proof.Tip.Network != s.network ||
		proof.Tip.Height != s.height ||
		proof.Tip.ActiveEpoch != s.epoch ||
		proof.Tip.ActiveRosterRoot != proof.Parent.ActiveRosterRoot ||
		proof.Tip.BlockHash == ([32]byte{}) ||
		proof.TipStateRoot == ([32]byte{}) ||
		proof.ParentStateRoot == ([32]byte{}) {
		return nil, ErrExperimentalHeightAdvance
	}
	member := false
	for _, v := range proof.ActiveRoster {
		if bytes.Equal(v.PublicKey, s.publicKey) {
			member = true
			break
		}
	}
	if !member {
		return nil, ErrExperimentalHeightAdvance
	}
	current, err := remote.Load(ctx, append([]byte(nil), s.publicKey...))
	if err != nil || current.Validate() != nil ||
		!bytes.Equal(current.ValidatorPublicKey, s.publicKey) ||
		current.State.Network != s.network ||
		current.State.Epoch != s.epoch ||
		current.State.Height != s.height ||
		!current.State.HasPrecommit || !current.State.Locked ||
		current.State.LockedTarget != proof.Tip.BlockHash {
		return nil, ErrExperimentalHeightAdvance
	}
	// Every expensive FIPS204 signature and full deterministic account
	// execution check happens BEFORE the journal can be advanced.
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		proof.Parent, proof.ParentStateRoot,
		proof.ParentAccounts, proof.ActiveRoster,
		[]ExperimentalPhaseOnlyExecutedBlock{proof.Block},
		proof.Tip, proof.TipStateRoot,
	); err != nil {
		return nil, ErrExperimentalHeightAdvance
	}
	nextState, err := AdvanceExperimentalConservativeHeight(
		current.State, proof.Tip, s.height+1,
	)
	if err != nil {
		return nil, ErrExperimentalHeightAdvance
	}
	next, err := experimentalNextHeightJournal(current, nextState)
	if err != nil {
		return nil, ErrExperimentalHeightAdvance
	}
	if err := remote.CompareAndSwapVerifiedHeight(
		ctx, append([]byte(nil), s.publicKey...),
		current.Revision, current.Digest, next, proof,
	); err != nil || ctx.Err() != nil {
		return nil, ErrExperimentalHeightAdvance
	}
	confirmed, err := remote.Load(ctx, append([]byte(nil), s.publicKey...))
	if err != nil || confirmed.Validate() != nil ||
		!bytes.Equal(confirmed.ValidatorPublicKey, s.publicKey) ||
		confirmed.Revision != next.Revision ||
		confirmed.Digest != next.Digest ||
		confirmed.PreviousDigest != current.Digest ||
		confirmed.State != nextState {
		return nil, ErrExperimentalHeightAdvance
	}
	// Never update the caller's existing signer in place: stale code
	// paths must be rejected by the new remote monotonic height floor.
	return NewExperimentalFencedSigner(
		s.privateKey, remote, s.network, nextState.Epoch, nextState.Height,
	)
}
