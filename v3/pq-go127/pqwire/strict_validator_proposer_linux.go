//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
)

// proposeReserved conservatively consumes the PREVOTE intent for the
// proposal target and round BEFORE signing a proposal. It deliberately
// permits at most one proposal per round and disallows proposing after
// a prevote in that round (including an identical target). The normal
// prevote path may then sign the exact reserved target. This reuses the
// same canonical local and external journal, so no independent proposal
// file can diverge from the voting lock. It is not a full BFT pacemaker.
func (v *ExperimentalAnchoredValidator) proposeReserved(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, round uint64, pending, handover bool) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, Evidence, error) {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalFencing
	}
	if v == nil || v.floor == nil || v.consumed.Load() || ctx == nil || ctx.Err() != nil ||
		key == nil || !bytes.Equal(key.PublicKey().Bytes(), v.expected.Journal.ValidatorPublicKey) {
		return fail()
	}
	var out ExperimentalAnchoredValidatorRecord
	var proposal Evidence
	err := withLocalValidatorLock(v.dir, func() error {
		r, err := readAnchoredValidator(v.dir)
		if err != nil || !equalAnchoredValidator(r, v.expected) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		s := r.Journal.State
		if round < r.RoundFloor || (s.HasPrevote && round <= s.LastPrevoteRound) {
			return errAnchoredVoteAdmission
		}
		target, err := c.Header.Commitment()
		if err != nil || len(c.Proposal.PublicKey) != 0 || len(c.Proposal.Signature) != 0 || c.Proposal.Purpose != 0 ||
			c.Proposal.Network != ([32]byte{}) || c.Proposal.Epoch != 0 || c.Proposal.Height != 0 ||
			c.Proposal.Round != 0 || c.Proposal.Target != ([32]byte{}) {
			return errAnchoredVoteAdmission
		}
		c.Proposal = Evidence{Purpose: PurposeProposal, Network: c.Header.Network, Epoch: c.Header.Epoch,
			Height: c.Header.Height, Round: round, Target: target, PublicKey: bytes.Clone(r.Journal.ValidatorPublicKey)}
		anchor := ExperimentalLocalValidatorProposalAnchor{JournalDigest: r.Journal.Digest, GenesisPin: r.GenesisPin,
			Parent: r.Parent, ParentStateRoot: r.ParentRoot}
		verified, _, err := verifyLocalValidatorProposalEvidence(r.Journal, anchor, h.Genesis, h.Council,
			h.Validators, h.Accounts, h.Blocks, c, pending, handover, true)
		if err != nil || verified != target {
			return errAnchoredVoteAdmission
		}
		state, err := AuthorizeExperimentalPrevoteIntent(s, round, target)
		if err != nil {
			return errAnchoredVoteAdmission
		}
		next := r
		next.Journal, err = experimentalNextJournal(r.Journal, state)
		if err != nil {
			return ErrExperimentalFencing
		}
		next.PreviousDigest = r.Digest
		next.Digest, err = next.commitment()
		if err != nil || ctx.Err() != nil || !v.consumed.CompareAndSwap(false, true) ||
			writeAnchoredValidator(v.dir, next) != nil || ctx.Err() != nil ||
			v.retainSuccessor(ctx, r, next) != nil {
			return ErrExperimentalFencing
		}
		e, err := SignExperimental(key, PurposeProposal, state.Network, state.Epoch, state.Height, round, target)
		if err != nil || e.VerifyCryptographic(state.Network, state.Epoch, PurposeProposal) != nil ||
			!bytes.Equal(e.PublicKey, r.Journal.ValidatorPublicKey) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		out, proposal = next, e
		return nil
	})
	if err == errAnchoredVoteAdmission && ctx.Err() == nil {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalVoteAdmission
	}
	if err != nil {
		return fail()
	}
	return out, proposal, nil
}

// ProposeAdmitted requires the full unsigned candidate, not an arbitrary
// target. It uses the same fail-stop session and mandatory CAS as Vote.
// The proposal reservation counts as a local prevote INTENT (not a
// released prevote signature). An acknowledged or ambiguous reservation
// cannot be retried in that round. Raw lab keys remain outside this fence.
func (v *ExperimentalStrictValidatorRuntime) ProposeAdmitted(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, round uint64, mode ExperimentalAnchoredMode) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.proposeAdmitted(ctx, h, c, round, mode, nil)
}

func (v *ExperimentalStrictValidatorRuntime) proposeAdmitted(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, round uint64, mode ExperimentalAnchoredMode, proof []ExperimentalRoundTimeoutCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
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
		!v.admitsRound(ctx, h, round, mode, proof) {
		if ctx.Err() != nil {
			v.stopped = true
			return fail()
		}
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalVoteAdmission
	}
	next, e, err := handle.proposeReserved(ctx, v.key, h, c, round, mode == ExperimentalAnchoredActivation, mode == ExperimentalAnchoredHandover)
	if err == ErrExperimentalVoteAdmission && ctx.Err() == nil {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, err
	}
	if err != nil {
		v.stopped = true
		return fail()
	}
	v.current = copyStrictValidatorRecord(next)
	return copyStrictValidatorRecord(next), e, nil
}
