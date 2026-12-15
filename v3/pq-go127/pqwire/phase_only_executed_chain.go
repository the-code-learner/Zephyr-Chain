package pqwire

import (
	"errors"
	"fmt"
	"math"
)

var ErrExperimentalPhaseOnlyChain = errors.New("invalid or unpinned experimental phase-only executed PQ chain")

// ExperimentalPhaseOnlyExecutedBlock requires actual ML-DSA PREVOTE and
// PRECOMMIT certificates, the complete executed transfer body, and an
// optional OLD-roster-authorized transition. Unlike the older experimental
// proof format, it has NO ordinary PurposeVote / ZQC3 certificate field.
//
// This remains an OFFLINE source-only prerequisite, NOT BFT finality.
type ExperimentalPhaseOnlyExecutedBlock struct {
	Header     ExperimentalBlockHeader
	Transfers  []ExperimentalTransfer
	Transition *RosterTransition
	Phases     ExperimentalTwoPhaseCommit
}

// VerifyPinnedExperimentalPhaseOnlyExecutedChain checks contiguous ancestry,
// genuine phase-specific >2/3 ML-DSA quorums, exact old-to-new committee
// handover at H+1, full deterministic account execution, and independent
// parent/tip block AND state-root pins without relying on generic votes.
//
// A caller MUST authenticate the starting checkpoint, starting account
// state and desired tip independently; copying pins from an untrusted
// peer's own proof voids this check. A real network BFT lock/round protocol,
// proposer authorization, globally nonrollbackable signing custody and
// trusted genesis remain unimplemented.
func VerifyPinnedExperimentalPhaseOnlyExecutedChain(
	pinnedParent ExperimentalCheckpoint,
	pinnedParentStateRoot [32]byte,
	initialAccounts []ExperimentalAccount,
	initialRoster []Validator,
	blocks []ExperimentalPhaseOnlyExecutedBlock,
	pinnedTip ExperimentalCheckpoint,
	pinnedTipStateRoot [32]byte,
) error {
	_, err := verifiedExperimentalPhaseOnlyAccounts(
		pinnedParent, pinnedParentStateRoot, initialAccounts, initialRoster,
		blocks, pinnedTip, pinnedTipStateRoot,
	)
	return err
}

// Internal result is released only after every phase, execution and pin check.
func verifiedExperimentalPhaseOnlyAccounts(
	pinnedParent ExperimentalCheckpoint,
	pinnedParentStateRoot [32]byte,
	initialAccounts []ExperimentalAccount,
	initialRoster []Validator,
	blocks []ExperimentalPhaseOnlyExecutedBlock,
	pinnedTip ExperimentalCheckpoint,
	pinnedTipStateRoot [32]byte,
) ([]ExperimentalAccount, error) {
	return verifiedExperimentalPhaseOnlyAccountsWithTerminalMode(
		pinnedParent, pinnedParentStateRoot, initialAccounts, initialRoster,
		blocks, pinnedTip, pinnedTipStateRoot, false,
	)
}

// Only the separate pending-activation verifier may opt in to a terminal
// transition. Historical/account verification always uses false. The
// terminal mode does NOT provide proof that the next roster voted.
func verifiedExperimentalPhaseOnlyAccountsWithTerminalMode(
	pinnedParent ExperimentalCheckpoint,
	pinnedParentStateRoot [32]byte,
	initialAccounts []ExperimentalAccount,
	initialRoster []Validator,
	blocks []ExperimentalPhaseOnlyExecutedBlock,
	pinnedTip ExperimentalCheckpoint,
	pinnedTipStateRoot [32]byte,
	allowTerminalTransition bool,
) ([]ExperimentalAccount, error) {
	if pinnedParent.Network == ([32]byte{}) ||
		pinnedParent.BlockHash == ([32]byte{}) ||
		pinnedParent.ActiveRosterRoot == ([32]byte{}) ||
		pinnedParentStateRoot == ([32]byte{}) ||
		pinnedTipStateRoot == ([32]byte{}) ||
		pinnedTip.Network != pinnedParent.Network ||
		pinnedTip.BlockHash == ([32]byte{}) ||
		pinnedTip.ActiveRosterRoot == ([32]byte{}) ||
		len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks {
		return nil, ErrExperimentalPhaseOnlyChain
	}
	rosterRoot, err := RosterCommitment(pinnedParent.Network, pinnedParent.ActiveEpoch, initialRoster)
	if err != nil || rosterRoot != pinnedParent.ActiveRosterRoot {
		return nil, ErrExperimentalPhaseOnlyChain
	}
	root, err := ExperimentalAccountsRoot(pinnedParent.Network, initialAccounts)
	if err != nil || root != pinnedParentStateRoot {
		return nil, ErrExperimentalPhaseOnlyChain
	}

	// Bound ALL signature and transfer work across the full proof before
	// any expensive FIPS 204 verification or state execution.
	signatures, transferCount := 0, 0
	for _, block := range blocks {
		pre := len(block.Phases.PrevoteQC.Signers)
		commit := len(block.Phases.PrecommitQC.Signers)
		if pre == 0 || commit == 0 ||
			pre > MaxExperimentalChainSignatures-signatures {
			return nil, ErrExperimentalPhaseOnlyChain
		}
		signatures += pre
		if commit > MaxExperimentalChainSignatures-signatures {
			return nil, ErrExperimentalPhaseOnlyChain
		}
		signatures += commit
		if block.Transition != nil {
			count := len(block.Transition.Approvals)
			if count == 0 || count > MaxExperimentalChainSignatures-signatures {
				return nil, ErrExperimentalPhaseOnlyChain
			}
			signatures += count
		}
		count := len(block.Transfers)
		if count > MaxExperimentalTransfersPerBlock ||
			count > MaxExperimentalChainTransfers-transferCount {
			return nil, ErrExperimentalPhaseOnlyChain
		}
		transferCount += count
	}

	current := pinnedParent
	roster := initialRoster
	accounts := initialAccounts
	for i, block := range blocks {
		h := block.Header
		if current.Height == math.MaxUint64 ||
			h.Network != current.Network ||
			h.Height != current.Height+1 ||
			h.ParentHash != current.BlockHash ||
			h.Epoch != current.ActiveEpoch ||
			h.RosterRoot != current.ActiveRosterRoot {
			return nil, fmt.Errorf("%w: block %d parent/epoch/roster mismatch", ErrExperimentalPhaseOnlyChain, i)
		}
		hash, err := h.Commitment()
		if err != nil {
			return nil, fmt.Errorf("%w: block %d malformed header", ErrExperimentalPhaseOnlyChain, i)
		}
		// BOTH distinct quorum phases must be authentic under the exact
		// committee active at THIS height, before any H+1 transition.
		if err := VerifyPinnedExperimentalTwoPhaseCommit(
			block.Phases, h, current.ActiveRosterRoot, roster,
		); err != nil {
			return nil, fmt.Errorf("%w: block %d missing valid phase quorums: %v", ErrExperimentalPhaseOnlyChain, i, err)
		}
		if block.Transition == nil {
			if h.TransitionDigest != ([32]byte{}) {
				return nil, fmt.Errorf("%w: block %d unaccounted transition", ErrExperimentalPhaseOnlyChain, i)
			}
		} else {
			tr := block.Transition
			if (i+1 == len(blocks) && !allowTerminalTransition) || h.Height == math.MaxUint64 ||
				tr.ActivationHeight != h.Height+1 {
				return nil, fmt.Errorf("%w: block %d has no next-height new-committee proof", ErrExperimentalPhaseOnlyChain, i)
			}
			digest, err := RosterTransitionDigest(
				current.Network, current.ActiveEpoch, tr.ToEpoch,
				tr.ActivationHeight, current.ActiveRosterRoot, tr.ToRoot,
			)
			if err != nil || digest != h.TransitionDigest {
				return nil, fmt.Errorf("%w: block %d unauthorized transition digest", ErrExperimentalPhaseOnlyChain, i)
			}
			if err := VerifyPinnedExperimentalRosterTransition(
				current.Network, current.ActiveEpoch, h.Height,
				current.ActiveRosterRoot, roster, *tr,
			); err != nil {
				return nil, fmt.Errorf("%w: block %d invalid OLD-roster authorization: %v", ErrExperimentalPhaseOnlyChain, i, err)
			}
		}
		body, err := ExperimentalTransfersRoot(h.Network, h.Epoch, h.Height, block.Transfers)
		if err != nil || body != h.TransfersRoot {
			return nil, fmt.Errorf("%w: block %d signed transfer body mismatch", ErrExperimentalPhaseOnlyChain, i)
		}
		nextAccounts, nextRoot, err := ExecuteExperimentalTransfers(
			h.Network, h.Epoch, h.Height, accounts, block.Transfers,
		)
		if err != nil || nextRoot != h.StateRoot {
			return nil, fmt.Errorf("%w: block %d signed state root not executed: %v", ErrExperimentalPhaseOnlyChain, i, err)
		}
		accounts = nextAccounts
		current.Height = h.Height
		current.BlockHash = hash
		if block.Transition != nil {
			current.ActiveEpoch = block.Transition.ToEpoch
			current.ActiveRosterRoot = block.Transition.ToRoot
			roster = block.Transition.NextRoster
		}
	}
	// Reject truncated histories, changed final block, silent committee
	// changes, or a peer-supplied state root substituted for the pin.
	finalRoot, err := ExperimentalAccountsRoot(pinnedParent.Network, accounts)
	if err != nil || current != pinnedTip || finalRoot != pinnedTipStateRoot {
		return nil, ErrExperimentalPhaseOnlyChain
	}
	return accounts, nil
}
