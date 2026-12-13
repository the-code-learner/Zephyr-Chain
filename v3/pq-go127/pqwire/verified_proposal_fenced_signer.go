package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"math"
)

// This is an opt-in SOURCE-ONLY candidate-execution admission adapter,
// not a deployed, independently governed production BFT signer.
var ErrExperimentalProposalAdmission = errors.New("unverified experimental V3 proposer or executed voting candidate")

// ExperimentalProposedCandidate contains the complete signed proposal,
// ordered signed transfer body and parent account snapshot. Parent pins
// MUST be independently trusted by the remote signing provider; they are
// NOT made trustworthy by being passed in this structure.
type ExperimentalProposedCandidate struct {
	Parent          ExperimentalCheckpoint
	ParentStateRoot [32]byte
	ParentAccounts  []ExperimentalAccount
	ActiveRoster    []Validator
	Header          ExperimentalBlockHeader
	Transfers       []ExperimentalTransfer
	Proposal        Evidence
}

// VerifyPinnedExperimentalCandidateForPrevote verifies a ONE-height,
// unchanged-roster, non-nil candidate BEFORE a PREVOTE or PRECOMMIT.
// It rejects unscheduled/forged proposers, wrong epoch/height/parent,
// fabricated executed state, changed ordered body and P-256 evidence.
// The authenticity of the parent checkpoint, state root and roster must
// be established OUTSIDE the untrusted candidate by a protected provider.
// Even a valid candidate is not proof of BFT finality or safe unlock.
func VerifyPinnedExperimentalCandidateForPrevote(
	p ExperimentalProposedCandidate,
) ([32]byte, error) {
	h := p.Header
	if p.Parent.Network == ([32]byte{}) ||
		p.Parent.BlockHash == ([32]byte{}) ||
		p.Parent.ActiveRosterRoot == ([32]byte{}) ||
		p.ParentStateRoot == ([32]byte{}) ||
		p.Parent.Height == math.MaxUint64 ||
		h.Network != p.Parent.Network ||
		h.Epoch != p.Parent.ActiveEpoch ||
		h.Height != p.Parent.Height+1 ||
		h.ParentHash != p.Parent.BlockHash ||
		h.RosterRoot != p.Parent.ActiveRosterRoot ||
		h.TransitionDigest != ([32]byte{}) ||
		len(p.ActiveRoster) == 0 {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	rosterRoot, err := RosterCommitment(h.Network, h.Epoch, p.ActiveRoster)
	if err != nil || rosterRoot != p.Parent.ActiveRosterRoot {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	startRoot, err := ExperimentalAccountsRoot(h.Network, p.ParentAccounts)
	if err != nil || startRoot != p.ParentStateRoot {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	bodyRoot, err := ExperimentalTransfersRoot(h.Network, h.Epoch, h.Height, p.Transfers)
	if err != nil || h.TransfersRoot != bodyRoot {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	_, stateRoot, err := ExecuteExperimentalTransfers(
		h.Network, h.Epoch, h.Height, p.ParentAccounts, p.Transfers,
	)
	if err != nil || h.StateRoot != stateRoot {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	target, err := h.Commitment()
	if err != nil {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	expectedProposer, err := ExperimentalScheduledProposer(
		h.Network, h.Epoch, h.Height, p.Proposal.Round, h.RosterRoot, p.ActiveRoster,
	)
	if err != nil ||
		!bytes.Equal(expectedProposer, p.Proposal.PublicKey) ||
		p.Proposal.Purpose != PurposeProposal ||
		p.Proposal.Network != h.Network ||
		p.Proposal.Epoch != h.Epoch ||
		p.Proposal.Height != h.Height ||
		p.Proposal.Target != target ||
		p.Proposal.VerifyCryptographic(h.Network, h.Epoch, PurposeProposal) != nil {
		return [32]byte{}, ErrExperimentalProposalAdmission
	}
	return target, nil
}

// ExperimentalVerifiedCandidateJournal extends the ZSJ3 high-water
// backend with a PROTECTED, ATOMIC proof-aware vote reservation. The
// provider MUST independently authenticate its OWN immutable parent
// checkpoint, parent state root and active roster for the identity
// and height, re-execute the exact signed candidate, verify proposer
// schedule and signature, check prevote QC before PRECOMMIT, and CAS
// (revision, digest, entire next state) with a nonrollbackable floor.
//
// A backend that trusts pins copied from this proof is INSECURE. A
// memory/mock implementation is only useful for adversarial tests.
type ExperimentalVerifiedCandidateJournal interface {
	ExperimentalMonotonicJournal
	CompareAndSwapVerifiedCandidatePhase(
		ctx context.Context,
		validatorPublicKey []byte,
		expectedRevision uint64,
		expectedDigest [32]byte,
		next ExperimentalSigningJournalEntry,
		phase Purpose,
		candidate ExperimentalProposedCandidate,
		prevoteQC *ExperimentalPhaseCertificate,
	) error
}

// ExperimentalVerifiedCandidateSigner intentionally has NO raw
// SignPrevote(round,target) or raw SignPrecommit(qc,roster) API.
// It will only reserve a PREVOTE/PRECOMMIT for a complete, verified
// proposer-signed, execution-checked candidate, under a proof-aware CAS.
//
// The Go software key is STILL copyable and callers can bypass it
// using SignExperimental; exclusive key custody remains P0 NO-GO.
type ExperimentalVerifiedCandidateSigner struct {
	privateKey *mldsa.PrivateKey
	publicKey  []byte
	journal    ExperimentalVerifiedCandidateJournal
	network    [32]byte
	epoch      uint64
	height     uint64
}

func NewExperimentalVerifiedCandidateSigner(
	privateKey *mldsa.PrivateKey,
	journal ExperimentalVerifiedCandidateJournal,
	network [32]byte, epoch, height uint64,
) (*ExperimentalVerifiedCandidateSigner, error) {
	if privateKey == nil || journal == nil || network == ([32]byte{}) || height == 0 {
		return nil, ErrExperimentalProposalAdmission
	}
	key := privateKey.PublicKey().Bytes()
	if len(key) != PublicKeySize {
		return nil, ErrExperimentalProposalAdmission
	}
	return &ExperimentalVerifiedCandidateSigner{
		privateKey: privateKey, publicKey: append([]byte(nil), key...),
		journal: journal, network: network, epoch: epoch, height: height,
	}, nil
}

func (s *ExperimentalVerifiedCandidateSigner) signVerifiedPhase(
	ctx context.Context,
	phase Purpose,
	candidate ExperimentalProposedCandidate,
	prevoteQC *ExperimentalPhaseCertificate,
) (Evidence, error) {
	if s == nil || s.privateKey == nil || s.journal == nil ||
		ctx == nil || ctx.Err() != nil ||
		(phase != PurposePrevote && phase != PurposePrecommit) ||
		candidate.Header.Network != s.network ||
		candidate.Header.Epoch != s.epoch ||
		candidate.Header.Height != s.height {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	target, err := VerifyPinnedExperimentalCandidateForPrevote(candidate)
	if err != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	if phase == PurposePrevote && prevoteQC != nil ||
		phase == PurposePrecommit && prevoteQC == nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	if phase == PurposePrecommit {
		if err := VerifyPinnedExperimentalPhaseCertificate(
			*prevoteQC, PurposePrevote, s.network, s.epoch,
			s.height, candidate.Proposal.Round, target,
			candidate.Header.RosterRoot, candidate.ActiveRoster,
		); err != nil {
			return Evidence{}, ErrExperimentalProposalAdmission
		}
	}
	member := false
	for _, v := range candidate.ActiveRoster {
		if bytes.Equal(s.publicKey, v.PublicKey) {
			member = true
			break
		}
	}
	if !member {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	current, err := s.journal.Load(ctx, append([]byte(nil), s.publicKey...))
	if err != nil || current.Validate() != nil ||
		!bytes.Equal(current.ValidatorPublicKey, s.publicKey) ||
		current.State.Network != s.network ||
		current.State.Epoch != s.epoch ||
		current.State.Height != s.height {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	// A reserved PREVOTE or PRECOMMIT must not mint another genuine
	// signature for the same/older round after restart or concurrent CAS.
	// A later-round PREVOTE remains subject to conservative lock safety.
	// A protected provider must independently enforce this condition too.
	if phase == PurposePrevote && current.State.HasPrevote &&
		current.State.LastPrevoteRound >= candidate.Proposal.Round ||
		phase == PurposePrecommit && current.State.HasPrecommit &&
			current.State.LastPrecommitRound >= candidate.Proposal.Round {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	var nextState ExperimentalConservativeLock
	switch phase {
	case PurposePrevote:
		nextState, err = AuthorizeExperimentalPrevoteIntent(
			current.State, candidate.Proposal.Round, target,
		)
	case PurposePrecommit:
		nextState, err = AuthorizeExperimentalPrecommitIntent(
			current.State, *prevoteQC,
			candidate.Header.RosterRoot, candidate.ActiveRoster,
		)
	}
	if err != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	next, err := experimentalNextJournal(current, nextState)
	if err != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	// The protected provider must validate its OWN external pins and
	// execute the proposal again as part of the very SAME CAS.
	if err := s.journal.CompareAndSwapVerifiedCandidatePhase(
		ctx, append([]byte(nil), s.publicKey...),
		current.Revision, current.Digest, next,
		phase, candidate, prevoteQC,
	); err != nil || ctx.Err() != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	confirmed, err := s.journal.Load(ctx, append([]byte(nil), s.publicKey...))
	if err != nil || confirmed.Validate() != nil ||
		confirmed.Revision != next.Revision ||
		confirmed.Digest != next.Digest ||
		confirmed.PreviousDigest != current.Digest ||
		confirmed.State != nextState ||
		!bytes.Equal(confirmed.ValidatorPublicKey, s.publicKey) ||
		ctx.Err() != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	evidence, err := SignExperimental(
		s.privateKey, phase, s.network, s.epoch,
		s.height, candidate.Proposal.Round, target,
	)
	if err != nil || !bytes.Equal(evidence.PublicKey, s.publicKey) ||
		evidence.VerifyCryptographic(s.network, s.epoch, phase) != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	return evidence, nil
}

func (s *ExperimentalVerifiedCandidateSigner) SignVerifiedPrevote(
	ctx context.Context, candidate ExperimentalProposedCandidate,
) (Evidence, error) {
	return s.signVerifiedPhase(ctx, PurposePrevote, candidate, nil)
}

func (s *ExperimentalVerifiedCandidateSigner) SignVerifiedPrecommit(
	ctx context.Context, candidate ExperimentalProposedCandidate,
	prevoteQC ExperimentalPhaseCertificate,
) (Evidence, error) {
	return s.signVerifiedPhase(ctx, PurposePrecommit, candidate, &prevoteQC)
}

// AdvanceOnVerifiedExecutedPhaseCandidate keeps the verified-only
// signing API across height changes. The backing journal must ALSO
// implement the independent protected height-advance contract.
// This is NOT a durable multi-host signing provider.
func (s *ExperimentalVerifiedCandidateSigner) AdvanceOnVerifiedExecutedPhaseCandidate(
	ctx context.Context, proof ExperimentalFencedHeightEvidence,
) (*ExperimentalVerifiedCandidateSigner, error) {
	if s == nil || s.privateKey == nil || s.journal == nil {
		return nil, ErrExperimentalProposalAdmission
	}
	ordinary, err := NewExperimentalFencedSigner(
		s.privateKey, s.journal, s.network, s.epoch, s.height,
	)
	if err != nil {
		return nil, ErrExperimentalProposalAdmission
	}
	next, err := ordinary.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, proof)
	if err != nil {
		return nil, ErrExperimentalProposalAdmission
	}
	return NewExperimentalVerifiedCandidateSigner(
		s.privateKey, s.journal, next.network, next.epoch, next.height,
	)
}
