//go:build linux

package pqwire

import (
	"bytes"
	"context"
)

// validAnchoredRoundFloorSuccessor is a structural floor constraint,
// not a consensus verifier. Within a height the floor never decreases.
// Only a one-height advancement can reset it.
func validAnchoredRoundFloorSuccessor(prior, next ExperimentalAnchoredValidatorRecord) bool {
	if next.Parent == prior.Parent {
		return next.ParentRoot == prior.ParentRoot && next.RoundFloor >= prior.RoundFloor
	}
	return next.Parent.Height > prior.Parent.Height &&
		next.Parent.Height-prior.Parent.Height == 1 && next.RoundFloor == 0
}

// TimeoutRoundAdmitted durably closes a round before issuing its ML-DSA
// timeout signature. A timeout is not a PRECOMMIT, does not alter any
// lock, and does not prove wall-clock expiry. A trusted local scheduler
// must decide when to call it. Every subsequent vote/proposal, even via
// a legacy anchored handle, must respect the retained round floor.
// The operator must continue to select the certified runtime on reopen.
func (v *ExperimentalStrictValidatorRuntime) TimeoutRoundAdmitted(ctx context.Context, h ExperimentalValidatorHistory, round uint64, mode ExperimentalAnchoredMode, proof []ExperimentalRoundTimeoutCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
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
	r := v.current
	s := r.Journal.State
	if !v.roundProof || round >= MaxExperimentalCertifiedRound ||
		mode < ExperimentalAnchoredOrdinary || mode > ExperimentalAnchoredActivation ||
		!v.admitsRound(ctx, h, round, mode, proof) ||
		(s.HasPrevote && round < s.LastPrevoteRound) ||
		verifyAnchoredValidatorParent(r, h, mode == ExperimentalAnchoredActivation) != nil {
		if ctx.Err() != nil {
			v.stopped = true
			return fail()
		}
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalVoteAdmission
	}
	target, err := ExperimentalRoundTimeoutTarget(r.Parent, r.ParentRoot, round)
	if err != nil {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalVoteAdmission
	}
	var next ExperimentalAnchoredValidatorRecord
	var vote Evidence
	err = withLocalValidatorLock(v.dir, func() error {
		current, err := readAnchoredValidator(v.dir)
		if err != nil || !equalAnchoredValidator(current, r) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		next = current
		next.Journal, err = experimentalNextJournal(current.Journal, current.Journal.State)
		if err != nil {
			return ErrExperimentalFencing
		}
		next.RoundFloor = round + 1
		next.PreviousDigest = current.Digest
		next.Digest, err = next.commitment()
		if err != nil || ctx.Err() != nil || !handle.consumed.CompareAndSwap(false, true) ||
			writeAnchoredValidator(v.dir, next) != nil || ctx.Err() != nil ||
			handle.retainSuccessor(ctx, current, next) != nil {
			return ErrExperimentalFencing
		}
		vote, err = SignExperimental(v.key, PurposeRoundTimeout, s.Network, s.Epoch, s.Height, round, target)
		if err != nil || !bytes.Equal(vote.PublicKey, current.Journal.ValidatorPublicKey) ||
			vote.VerifyCryptographic(s.Network, s.Epoch, PurposeRoundTimeout) != nil || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		return nil
	})
	if err != nil {
		v.stopped = true
		return fail()
	}
	v.current = copyStrictValidatorRecord(next)
	return copyStrictValidatorRecord(next), vote, nil
}
