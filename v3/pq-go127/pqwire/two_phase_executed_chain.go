package pqwire

import (
	"errors"
	"fmt"
)

var ErrExperimentalTwoPhaseChain = errors.New("invalid or unpinned experimental two-phase executed PQ chain")

// ExperimentalTwoPhaseExecutedBlock is an offline transition artifact:
// existing verified generic-vote+roster evidence and executed transfers,
// PLUS two independent real ML-DSA-65 PREVOTE and PRECOMMIT quorums.
// The old generic-vote certificate remains required by the already
// implemented offline ancestry verifier. This is intentionally redundant;
// a real live BFT runtime must replace it with a commit/lock state machine.
type ExperimentalTwoPhaseExecutedBlock struct {
	Executed ExperimentalExecutedBlockEvidence
	Phases   ExperimentalTwoPhaseCommit
}

// VerifyPinnedExperimentalTwoPhaseExecutedChain combines the existing
// execution-verified old-roster -> next-height new-roster signed chain
// with *separately phase-domain-isolated* >=2/3 PREVOTE and PRECOMMIT
// certificates over the exact SAME block hash, round and old/new roster.
//
// All trust pins (parent/tip header checkpoints AND parent/tip executed
// state roots) must be independently authenticated; no peer may supply
// an expected root or approval of its own authority.
//
// IMPORTANT: this is a source-only necessary commit-evidence condition,
// NOT proof of safe BFT finality. Honest validator locked-round vote
// behavior, nil votes, safe unlock, proposer admission, crash recovery,
// signed persistent fencing and independent operators are still missing.
func VerifyPinnedExperimentalTwoPhaseExecutedChain(
	pinnedParent ExperimentalCheckpoint,
	pinnedParentStateRoot [32]byte,
	initialAccounts []ExperimentalAccount,
	initialRoster []Validator,
	blocks []ExperimentalTwoPhaseExecutedBlock,
	pinnedTip ExperimentalCheckpoint,
	pinnedTipStateRoot [32]byte,
) error {
	if len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks {
		return ErrExperimentalTwoPhaseChain
	}
	// Bound *aggregate* signature work (ordinary QC, old-roster-change
	// approvals, PREVOTE QC, PRECOMMIT QC) before doing any crypto work.
	signedCount := 0
	previous := make([]ExperimentalExecutedBlockEvidence, len(blocks))
	for i, block := range blocks {
		previous[i] = block.Executed
		num := len(block.Executed.Signed.VoteQC.Signers)
		pre := len(block.Phases.PrevoteQC.Signers)
		commit := len(block.Phases.PrecommitQC.Signers)
		if num == 0 || pre == 0 || commit == 0 ||
			num > MaxExperimentalChainSignatures-signedCount {
			return ErrExperimentalTwoPhaseChain
		}
		signedCount += num
		if pre > MaxExperimentalChainSignatures-signedCount {
			return ErrExperimentalTwoPhaseChain
		}
		signedCount += pre
		if commit > MaxExperimentalChainSignatures-signedCount {
			return ErrExperimentalTwoPhaseChain
		}
		signedCount += commit
		if block.Executed.Signed.Transition != nil {
			t := block.Executed.Signed.Transition
			if len(t.Approvals) == 0 ||
				len(t.Approvals) > MaxExperimentalChainSignatures-signedCount {
				return ErrExperimentalTwoPhaseChain
			}
			signedCount += len(t.Approvals)
		}
	}
	// Reuse existing real ML-DSA generic-vote/roster ancestry and actual
	// deterministic execution checks, including independent final pin.
	if err := VerifyPinnedExperimentalExecutedBlockChain(
		pinnedParent, pinnedParentStateRoot,
		initialAccounts, initialRoster, previous,
		pinnedTip, pinnedTipStateRoot,
	); err != nil {
		return fmt.Errorf("%w: execution/QC ancestry: %v", ErrExperimentalTwoPhaseChain, err)
	}
	// Each height's previous OLD committee is authoritative. H+1 uses
	// the NEW committee only AFTER its H predecessor's transition.
	roster := initialRoster
	current := pinnedParent
	for i, block := range blocks {
		header := block.Executed.Signed.Header
		if header.Epoch != current.ActiveEpoch ||
			header.RosterRoot != current.ActiveRosterRoot {
			return ErrExperimentalTwoPhaseChain
		}
		if err := VerifyPinnedExperimentalTwoPhaseCommit(
			block.Phases, header, current.ActiveRosterRoot, roster,
		); err != nil {
			return fmt.Errorf("%w: block %d missing phase-specific >2/3 certificates: %v",
				ErrExperimentalTwoPhaseChain, i, err)
		}
		if tr := block.Executed.Signed.Transition; tr != nil {
			current.ActiveEpoch = tr.ToEpoch
			current.ActiveRosterRoot = tr.ToRoot
			roster = tr.NextRoster
		}
	}
	return nil
}
