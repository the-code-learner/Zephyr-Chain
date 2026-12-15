//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"math"
)

// AdvanceAfterVerifiedV3OnlyBlock moves a single-host ZSJ3 journal from H
// to H+1 without resetting the identity, revision or digest chain. It
// requires the complete independently pinned V3-only history through H,
// an exact local precommit lock for that very block, and continued roster
// membership. It deliberately refuses a terminal committee handover:
// the existing bounded verifier requires the following committee proof.
// This is NOT a live BFT finalization/unlock algorithm. The caller must
// independently authenticate the genesis and tip, and retain the new
// floor before signing at H+1. No provider or signing key is needed.
func (j *ExperimentalLocalValidatorJournal) AdvanceAfterVerifiedV3OnlyBlock(
	ctx context.Context,
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
) (ExperimentalSigningJournalEntry, error) {
	fail := func() (ExperimentalSigningJournalEntry, error) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	if j == nil || j.consumed.Load() || ctx == nil || ctx.Err() != nil ||
		len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks ||
		expectedTip.Height != uint64(len(blocks)) {
		return fail()
	}
	var out ExperimentalSigningJournalEntry
	err := withLocalValidatorLock(j.dir, func() error {
		current, err := readLocalValidatorJournal(j.dir)
		if err != nil || ctx.Err() != nil || !equalLocalValidatorJournal(current, j.expected) ||
			current.Revision == math.MaxUint64 || current.State.Height == math.MaxUint64 ||
			!current.State.Locked || !current.State.HasPrecommit ||
			current.State.Network != pin.Network ||
			expectedTip.Network != current.State.Network ||
			expectedTip.Height != current.State.Height ||
			expectedTip.ActiveEpoch != current.State.Epoch ||
			expectedTip.BlockHash != current.State.LockedTarget ||
			expectedTip.BlockHash != current.State.LastPrecommitTarget {
			return ErrExperimentalFencing
		}
		last := blocks[len(blocks)-1].Executed
		if last.Transition != nil || last.Header.TransitionDigest != ([32]byte{}) ||
			last.Header.Height != current.State.Height || last.Header.Epoch != current.State.Epoch ||
			last.Phases.PrecommitQC.Round < current.State.LastPrecommitRound {
			return ErrExperimentalFencing
		}
		if err := VerifyPinnedExperimentalV3OnlyChain(
			genesis, pin, council, genesisValidators, genesisAccounts,
			blocks, expectedTip, expectedTipStateRoot,
		); err != nil {
			return ErrExperimentalFencing
		}
		// The full verifier authenticated each transition and the
		// terminal roster root. Reconstruct membership in that roster;
		// a removed validator cannot open the next height.
		roster := genesisValidators
		for _, block := range blocks {
			if block.Executed.Transition != nil {
				roster = block.Executed.Transition.NextRoster
			}
		}
		member := false
		for _, v := range roster {
			if bytes.Equal(v.PublicKey, current.ValidatorPublicKey) {
				member = true
				break
			}
		}
		if !member {
			return ErrExperimentalFencing
		}
		state, err := NewExperimentalConservativeLock(
			current.State.Network, current.State.Epoch, current.State.Height+1,
		)
		if err != nil {
			return ErrExperimentalFencing
		}
		next := ExperimentalSigningJournalEntry{
			ValidatorPublicKey: append([]byte(nil), current.ValidatorPublicKey...),
			Revision:           current.Revision + 1,
			PreviousDigest:     current.Digest,
			State:              state,
		}
		next.Digest = experimentalJournalDigest(next)
		if next.Validate() != nil || ctx.Err() != nil || !j.consumed.CompareAndSwap(false, true) ||
			writeLocalValidatorJournal(j.dir, next) != nil || ctx.Err() != nil {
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
