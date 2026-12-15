//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"math"
)

// AdvanceRetainedEpoch consumes the exact old-height precommit record
// after an authenticated terminal handover. Only a retained validator
// may continue with the same identity and digest chains. The new parent
// is pending, not historically complete; explicit activation votes and
// strict H+1 completion are still required. Removed keys remain fenced
// at the old lock. No fresh provisioning or private key access here.
func (v *ExperimentalAnchoredValidator) AdvanceRetainedEpoch(ctx context.Context, h ExperimentalValidatorHistory, tip ExperimentalCheckpoint, root [32]byte) (ExperimentalAnchoredValidatorRecord, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, error) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	if v == nil || v.consumed.Load() || ctx == nil || ctx.Err() != nil ||
		len(h.Blocks) == 0 || len(h.Blocks) >= MaxExperimentalChainBlocks {
		return fail()
	}
	var out ExperimentalAnchoredValidatorRecord
	err := withLocalValidatorLock(v.dir, func() error {
		r, err := readAnchoredValidator(v.dir)
		if err != nil || !equalAnchoredValidator(r, v.expected) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		j, s := r.Journal, r.Journal.State
		if j.Revision == math.MaxUint64 || s.Height == math.MaxUint64 || s.Epoch == math.MaxUint64 ||
			!s.HasPrecommit || !s.Locked || tip.Height != s.Height || tip.Height != uint64(len(h.Blocks)) ||
			tip.Network != s.Network || tip.ActiveEpoch != s.Epoch+1 ||
			tip.BlockHash != s.LockedTarget || tip.BlockHash != s.LastPrecommitTarget {
			return ErrExperimentalFencing
		}
		last := h.Blocks[len(h.Blocks)-1]
		tr := last.Executed.Transition
		if tr == nil || last.Executed.Phases.PrecommitQC.Round < s.LastPrecommitRound ||
			tr.FromRoot != r.Parent.ActiveRosterRoot || tr.ToRoot != tip.ActiveRosterRoot {
			return ErrExperimentalFencing
		}
		a := ExperimentalLocalValidatorProposalAnchor{JournalDigest: j.Digest, GenesisPin: r.GenesisPin, Parent: r.Parent, ParentStateRoot: r.ParentRoot}
		c := ExperimentalUncommittedV3Proposal{
			Header: last.Executed.Header, Transfers: last.Executed.Transfers,
			Proposal: last.Proposal, Transition: tr,
		}
		target, _, err := verifyLocalValidatorProposalMode(j, a, h.Genesis, h.Council, h.Validators, h.Accounts, h.Blocks[:len(h.Blocks)-1], c, false, true)
		if err != nil || target != tip.BlockHash {
			return ErrExperimentalFencing
		}
		if _, err := VerifyPinnedExperimentalPendingRosterActivation(h.Genesis, r.GenesisPin, h.Council, h.Validators, h.Accounts, h.Blocks, tip, root); err != nil {
			return ErrExperimentalFencing
		}
		member := false
		for _, next := range tr.NextRoster {
			if bytes.Equal(next.PublicKey, j.ValidatorPublicKey) {
				member = true
				break
			}
		}
		if !member {
			return ErrExperimentalFencing
		}
		state, err := NewExperimentalConservativeLock(s.Network, tip.ActiveEpoch, s.Height+1)
		if err != nil {
			return ErrExperimentalFencing
		}
		next := r
		next.Journal = ExperimentalSigningJournalEntry{
			ValidatorPublicKey: append([]byte(nil), j.ValidatorPublicKey...), Revision: j.Revision + 1,
			PreviousDigest: j.Digest, State: state,
		}
		next.Journal.Digest = experimentalJournalDigest(next.Journal)
		next.Parent, next.ParentRoot, next.PreviousDigest = tip, root, r.Digest
		next.RoundFloor = 0
		next.Digest, err = next.commitment()
		if err != nil || ctx.Err() != nil || !v.consumed.CompareAndSwap(false, true) ||
			writeAnchoredValidator(v.dir, next) != nil || ctx.Err() != nil ||
			v.retainSuccessor(ctx, r, next) != nil {
			return ErrExperimentalFencing
		}
		out = next
		return nil
	})
	if err != nil {
		return fail()
	}
	return out, nil
}
