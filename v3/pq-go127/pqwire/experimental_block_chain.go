package pqwire

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

var ErrExperimentalBlockChain = errors.New("invalid or unpinned experimental PQ block/roster chain")

const (
	experimentalHeaderDomain       = "zephyr/v3/experimental/block-header/1"
	MaxExperimentalChainBlocks     = 64
	MaxExperimentalChainSignatures = 4096
)

// ExperimentalBlockHeader is a *source-only* candidate block commitment.
// It does not contain executable transactions or prove that StateRoot was
// actually derived from valid state execution. A nonzero TransitionDigest
// commits to exactly one OLD-quorum-approved roster change effective at
// Height+1, after the OLD committee's signed block evidence is verified.
type ExperimentalBlockHeader struct {
	Network          [32]byte
	Epoch            uint64
	Height           uint64
	ParentHash       [32]byte
	StateRoot        [32]byte
	// TransfersRoot commits the EXACT ordered, signed transaction body.
	// Zero is allowed for historic header-only experimental fixtures;
	// the executed-chain verifier requires a valid nonzero transfer root.
	TransfersRoot    [32]byte
	RosterRoot       [32]byte
	TransitionDigest [32]byte
}

// Commitment binds the complete header, with deterministic fixed-width,
// versioned, domain-separated SHA-256. Round is deliberately NOT part of the
// block hash: votes may certify the same proposed block at different rounds.
// This function does not verify execution, leader selection or BFT locks.
func (h ExperimentalBlockHeader) Commitment() ([32]byte, error) {
	if h.Network == ([32]byte{}) || h.Height == 0 ||
		h.ParentHash == ([32]byte{}) || h.StateRoot == ([32]byte{}) ||
		h.RosterRoot == ([32]byte{}) {
		return [32]byte{}, ErrExperimentalBlockChain
	}
	digest := sha256.New()
	digest.Write([]byte(experimentalHeaderDomain))
	digest.Write([]byte{0})
	digest.Write(h.Network[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], h.Epoch)
	digest.Write(n[:])
	binary.BigEndian.PutUint64(n[:], h.Height)
	digest.Write(n[:])
	digest.Write(h.ParentHash[:])
	digest.Write(h.StateRoot[:])
	digest.Write(h.TransfersRoot[:])
	digest.Write(h.RosterRoot[:])
	digest.Write(h.TransitionDigest[:])
	var out [32]byte
	copy(out[:], digest.Sum(nil))
	return out, nil
}

// ExperimentalCheckpoint is the *NEXT-block* validator trust state after
// a signed header: ActiveEpoch and ActiveRosterRoot authorize height+1.
// A caller must obtain BOTH parent and expected tip through independent,
// authenticated genesis / finalized ancestry. A peer-provided checkpoint
// must NEVER be treated as an external pin.
type ExperimentalCheckpoint struct {
	Network          [32]byte
	Height           uint64
	BlockHash        [32]byte
	ActiveEpoch      uint64
	ActiveRosterRoot [32]byte
}

// ExperimentalBlockEvidence combines a header, an indexed ML-DSA vote
// certificate from the currently authorized roster, and optional separately
// signed old-quorum roster transition. This is NOT a BFT commit certificate:
// a quorum of ordinary votes alone does not establish a safe commit rule.
type ExperimentalBlockEvidence struct {
	Header     ExperimentalBlockHeader
	VoteQC     VoteCertificate
	Transition *RosterTransition
}

// VerifyPinnedExperimentalBlockChain checks contiguous signed block headers,
// parent-hash continuity and OLD-quorum-approved roster changes against a
// separately authenticated starting checkpoint and EXPECTED final checkpoint.
//
// Each change is committed by an old-epoch block and takes effect at the
// NEXT height. Neither trusted pin can be computed from the untrusted proof
// itself. This is an offline cryptographic *precondition*, not finality:
// actual BFT commit/lock, proposer authorization, deterministic state
// execution, rollbackproof signer custody and QC-certified genesis ancestry
// are deliberately NOT implemented here.
func VerifyPinnedExperimentalBlockChain(
	pinnedParent ExperimentalCheckpoint,
	initialRoster []Validator,
	blocks []ExperimentalBlockEvidence,
	pinnedTip ExperimentalCheckpoint,
) error {
	if pinnedParent.Network == ([32]byte{}) ||
		pinnedParent.BlockHash == ([32]byte{}) ||
		pinnedParent.ActiveRosterRoot == ([32]byte{}) ||
		pinnedTip.Network != pinnedParent.Network ||
		pinnedTip.BlockHash == ([32]byte{}) ||
		pinnedTip.ActiveRosterRoot == ([32]byte{}) ||
		len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks {
		return ErrExperimentalBlockChain
	}
	root, err := RosterCommitment(pinnedParent.Network, pinnedParent.ActiveEpoch, initialRoster)
	if err != nil || root != pinnedParent.ActiveRosterRoot {
		return ErrExperimentalBlockChain
	}
	// Bound *aggregate* signature-verification work before any expensive
	// ML-DSA checks. Each proof also has its own max-roster/size limits.
	totalSignatures := 0
	for _, block := range blocks {
		if len(block.VoteQC.Signers) == 0 ||
			len(block.VoteQC.Signers) > MaxExperimentalChainSignatures-totalSignatures {
			return ErrExperimentalBlockChain
		}
		totalSignatures += len(block.VoteQC.Signers)
		if block.Transition != nil {
			if len(block.Transition.Approvals) == 0 ||
				len(block.Transition.Approvals) > MaxExperimentalChainSignatures-totalSignatures {
				return ErrExperimentalBlockChain
			}
			totalSignatures += len(block.Transition.Approvals)
		}
	}
	current := pinnedParent
	roster := initialRoster
	for i, block := range blocks {
		header := block.Header
		if current.Height == math.MaxUint64 ||
			header.Network != current.Network ||
			header.Height != current.Height+1 ||
			header.ParentHash != current.BlockHash ||
			header.Epoch != current.ActiveEpoch ||
			header.RosterRoot != current.ActiveRosterRoot {
			return fmt.Errorf("%w: block %d parent/epoch/root mismatch", ErrExperimentalBlockChain, i)
		}
		if block.Transition == nil {
			if header.TransitionDigest != ([32]byte{}) {
				return fmt.Errorf("%w: block %d has unaccounted transition commitment", ErrExperimentalBlockChain, i)
			}
		} else {
			// A handover proof must include at least one NEXT-height QC from
			// the newly authorized committee; an old-roster certificate
			// alone cannot be presented as a completed cross-epoch proof.
			if i+1 == len(blocks) {
				return fmt.Errorf("%w: final block lacks new-epoch QC handover confirmation", ErrExperimentalBlockChain)
			}
			t := block.Transition
			if header.Height == math.MaxUint64 || t.ActivationHeight != header.Height+1 {
				return fmt.Errorf("%w: block %d cannot activate roster at next height", ErrExperimentalBlockChain, i)
			}
			transitionDigest, err := RosterTransitionDigest(
				current.Network, current.ActiveEpoch, t.ToEpoch,
				t.ActivationHeight, current.ActiveRosterRoot, t.ToRoot,
			)
			if err != nil || transitionDigest != header.TransitionDigest {
				return fmt.Errorf("%w: block %d transition commitment mismatch", ErrExperimentalBlockChain, i)
			}
			if err := VerifyPinnedExperimentalRosterTransition(
				current.Network, current.ActiveEpoch, header.Height,
				current.ActiveRosterRoot, roster, *t,
			); err != nil {
				return fmt.Errorf("%w: block %d unauthorized old-quorum transition: %v", ErrExperimentalBlockChain, i, err)
			}
		}
		blockHash, err := header.Commitment()
		if err != nil {
			return fmt.Errorf("%w: block %d invalid header: %v", ErrExperimentalBlockChain, i, err)
		}
		if err := VerifyPinnedExperimentalVoteCertificate(
			block.VoteQC, current.Network, current.ActiveEpoch, header.Height,
			block.VoteQC.Round, blockHash, current.ActiveRosterRoot, roster,
		); err != nil {
			return fmt.Errorf("%w: block %d invalid ML-DSA voting certificate: %v", ErrExperimentalBlockChain, i, err)
		}
		current.BlockHash = blockHash
		current.Height = header.Height
		if block.Transition != nil {
			current.ActiveEpoch = block.Transition.ToEpoch
			current.ActiveRosterRoot = block.Transition.ToRoot
			roster = block.Transition.NextRoster
		}
	}
	// Independently pin BOTH the terminal block hash and next-block roster:
	// no truncated prefix, unauthorized epoch, alternate tail or stale root.
	if current != pinnedTip {
		return ErrExperimentalBlockChain
	}
	return nil
}
