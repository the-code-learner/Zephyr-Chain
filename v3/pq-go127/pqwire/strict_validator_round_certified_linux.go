//go:build linux

package pqwire

import (
	"context"
	"crypto/mldsa"
)

// MaxExperimentalCertifiedRound bounds the replayable timeout prefix
// admitted by this research policy. No unbounded peer work or gap skip.
const MaxExperimentalCertifiedRound = 64

// OpenExperimentalRoundCertifiedValidatorRuntime selects an opt-in
// research admission policy: every nonzero round needs a complete
// authenticated ZTC3 prefix from round zero. The same constructor must
// be selected on every reopen. This is NOT a durable timeout signer,
// persisted current-round counter, or globally enforced key policy.
func OpenExperimentalRoundCertifiedValidatorRuntime(ctx context.Context, dir string, key *mldsa.PrivateKey, expected ExperimentalAnchoredValidatorRecord, store ExperimentalAnchoredFloorStore) (*ExperimentalStrictValidatorRuntime, error) {
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, expected, store)
	if err != nil {
		return nil, err
	}
	v.roundProof = true
	return v, nil
}

// Caller holds v.mu and has already checked exact local/external floor.
// Mode and candidate execution are still independently checked by the
// existing signing operation. The proof cannot clear a lock or advance
// height. Old non-certified sessions cannot silently consume a proof.
func (v *ExperimentalStrictValidatorRuntime) admitsRound(ctx context.Context, h ExperimentalValidatorHistory, round uint64, mode ExperimentalAnchoredMode, proof []ExperimentalRoundTimeoutCertificate) bool {
	if ctx.Err() != nil || round < v.current.RoundFloor {
		return false
	}
	if !v.roundProof {
		return len(proof) == 0
	}
	if round > MaxExperimentalCertifiedRound || uint64(len(proof)) != round {
		return false
	}
	if round == 0 {
		return true
	}
	r := v.current
	if verifyAnchoredValidatorParent(r, h, mode == ExperimentalAnchoredActivation) != nil {
		return false
	}
	roster := h.Validators
	for _, block := range h.Blocks {
		if block.Executed.Transition != nil {
			roster = block.Executed.Transition.NextRoster
		}
	}
	for i, cert := range proof {
		if ctx.Err() != nil || cert.Round != uint64(i) ||
			VerifyPinnedExperimentalRoundTimeoutCertificate(cert, r.Parent, r.ParentRoot, roster) != nil {
			return false
		}
	}
	return ctx.Err() == nil
}

// ProposeRoundAdmitted checks consecutive timeout certificates before
// any proposal reservation. A round certificate is not an unlock proof.
func (v *ExperimentalStrictValidatorRuntime) ProposeRoundAdmitted(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, round uint64, mode ExperimentalAnchoredMode, proof []ExperimentalRoundTimeoutCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.proposeAdmitted(ctx, h, c, round, mode, proof)
}

// VoteRoundAdmitted uses the same durable intent path and rejects
// missing, wrong-height, gapped or invalid timeout proofs without
// touching the journal. Ordinary VoteAdmitted cannot bypass this policy
// on a round-certified session. Raw lab keys remain outside its scope.
func (v *ExperimentalStrictValidatorRuntime) VoteRoundAdmitted(ctx context.Context, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, mode ExperimentalAnchoredMode, proof []ExperimentalRoundTimeoutCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.vote(ctx, h, c, phase, qc, mode, true, proof)
}
