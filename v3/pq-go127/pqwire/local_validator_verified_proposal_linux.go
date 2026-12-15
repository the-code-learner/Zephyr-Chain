//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"math"
)

// ExperimentalLocalValidatorProposalAnchor is trusted configuration,
// NOT a peer message. The operator retains the exact journal digest,
// genesis policy, parent block and parent state together outside the
// mutable signing directory. ZSJ3 itself does not store the parent pin.
// This research API cannot authenticate the origin/freshness of that
// configuration and must never manufacture it from a received candidate.
type ExperimentalLocalValidatorProposalAnchor struct {
	JournalDigest   [32]byte
	GenesisPin      ExperimentalGenesisPin
	Parent          ExperimentalCheckpoint
	ParentStateRoot [32]byte
}

// ExperimentalUncommittedV3Proposal is deliberately NOT a committed
// block. The validator verifies the proposed transfer execution and
// proposer signature before producing its own vote, without assuming
// a quorum already exists for the candidate. Only explicit handover
// vote methods admit a non-nil transition.
type ExperimentalUncommittedV3Proposal struct {
	Header     ExperimentalBlockHeader
	Transfers  []ExperimentalTransfer
	Proposal   Evidence
	Transition *RosterTransition
}

func verifyLocalValidatorProposal(
	current ExperimentalSigningJournalEntry,
	anchor ExperimentalLocalValidatorProposalAnchor,
	genesis ExperimentalGenesisCertificate,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	history []ExperimentalV3OnlyProposedBlock,
	candidate ExperimentalUncommittedV3Proposal,
) ([32]byte, []Validator, error) {
	return verifyLocalValidatorProposalWithActivation(current, anchor, genesis, council, genesisValidators, genesisAccounts, history, candidate, false)
}

func verifyLocalValidatorProposalWithActivation(
	current ExperimentalSigningJournalEntry,
	anchor ExperimentalLocalValidatorProposalAnchor,
	genesis ExperimentalGenesisCertificate,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	history []ExperimentalV3OnlyProposedBlock,
	candidate ExperimentalUncommittedV3Proposal,
	pending bool,
) ([32]byte, []Validator, error) {
	return verifyLocalValidatorProposalMode(current, anchor, genesis, council, genesisValidators, genesisAccounts, history, candidate, pending, false)
}

func verifyLocalValidatorProposalMode(
	current ExperimentalSigningJournalEntry,
	anchor ExperimentalLocalValidatorProposalAnchor,
	genesis ExperimentalGenesisCertificate,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	history []ExperimentalV3OnlyProposedBlock,
	candidate ExperimentalUncommittedV3Proposal,
	pending, handover bool,
) ([32]byte, []Validator, error) {
	return verifyLocalValidatorProposalEvidence(current, anchor, genesis, council, genesisValidators, genesisAccounts, history, candidate, pending, handover, false)
}

// The unsigned branch is internal to the reserved proposer path. It
// accepts only the current validator as proposer and no signature bytes.
// All public proof and vote verification continues to require signatures.
func verifyLocalValidatorProposalEvidence(
	current ExperimentalSigningJournalEntry,
	anchor ExperimentalLocalValidatorProposalAnchor,
	genesis ExperimentalGenesisCertificate,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	history []ExperimentalV3OnlyProposedBlock,
	candidate ExperimentalUncommittedV3Proposal,
	pending, handover, unsigned bool,
) ([32]byte, []Validator, error) {
	fail := func() ([32]byte, []Validator, error) {
		return [32]byte{}, nil, ErrExperimentalFencing
	}
	parent, pin, h := anchor.Parent, anchor.GenesisPin, candidate.Header
	if current.Validate() != nil || anchor.JournalDigest != current.Digest ||
		anchor.ParentStateRoot == ([32]byte{}) || parent.Network != pin.Network ||
		parent.Network != current.State.Network || parent.Height == math.MaxUint64 ||
		parent.Height+1 != current.State.Height || parent.ActiveEpoch != current.State.Epoch ||
		parent.Height != uint64(len(history)) || len(history) >= MaxExperimentalChainBlocks ||
		h.Network != parent.Network || h.Height != current.State.Height ||
		h.Epoch != parent.ActiveEpoch || h.ParentHash != parent.BlockHash ||
		h.RosterRoot != parent.ActiveRosterRoot ||
		handover != (candidate.Transition != nil) || handover != (h.TransitionDigest != ([32]byte{})) ||
		(pending && handover) ||
		len(candidate.Transfers) > MaxExperimentalTransfersPerBlock ||
		candidate.Proposal.Purpose != PurposeProposal ||
		len(candidate.Proposal.PublicKey) != PublicKeySize ||
		(!unsigned && len(candidate.Proposal.Signature) != SignatureSize) ||
		(unsigned && (len(candidate.Proposal.Signature) != 0 || !bytes.Equal(candidate.Proposal.PublicKey, current.ValidatorPublicKey))) {
		return fail()
	}
	// Bound combined transfer work as well as the candidate's individual
	// body. The existing history verifier bounds all historical QCs.
	total := len(candidate.Transfers)
	for _, b := range history {
		if len(b.Executed.Transfers) > MaxExperimentalChainTransfers-total {
			return fail()
		}
		total += len(b.Executed.Transfers)
	}
	if pending {
		if _, err := VerifyPinnedExperimentalPendingRosterActivation(genesis, pin, council, genesisValidators, genesisAccounts, history, parent, anchor.ParentStateRoot); err != nil {
			return fail()
		}
	}
	roster := genesisValidators
	accounts := genesisAccounts
	if len(history) == 0 {
		start, root, err := VerifyPinnedExperimentalGenesis(genesis, pin, council, genesisValidators, genesisAccounts)
		if err != nil || start != parent || root != anchor.ParentStateRoot {
			return fail()
		}
	} else {
		var err error
		accounts, err = verifiedExperimentalV3OnlyAccountsWithTerminalMode(
			genesis, pin, council, genesisValidators, genesisAccounts,
			history, parent, anchor.ParentStateRoot, pending,
		)
		if err != nil {
			return fail()
		}
		for _, b := range history {
			if b.Executed.Transition != nil {
				roster = b.Executed.Transition.NextRoster
			}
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
		return fail()
	}
	if handover {
		tr := candidate.Transition
		if h.Height == math.MaxUint64 || len(history)+2 > MaxExperimentalChainBlocks ||
			tr.ActivationHeight != h.Height+1 || VerifyPinnedExperimentalRosterTransition(
			h.Network, h.Epoch, h.Height, parent.ActiveRosterRoot, roster, *tr,
		) != nil {
			return fail()
		}
		digest, err := RosterTransitionDigest(h.Network, h.Epoch, tr.ToEpoch, tr.ActivationHeight, tr.FromRoot, tr.ToRoot)
		if err != nil || digest != h.TransitionDigest {
			return fail()
		}
		for _, member := range tr.NextRoster {
			for _, authority := range council {
				if bytes.Equal(member.PublicKey, authority) {
					return fail()
				}
			}
		}
	}
	target, err := h.Commitment()
	if err != nil {
		return fail()
	}
	proposal := candidate.Proposal
	proposer, err := ExperimentalScheduledProposer(h.Network, h.Epoch, h.Height, proposal.Round, parent.ActiveRosterRoot, roster)
	if err != nil || !bytes.Equal(proposer, proposal.PublicKey) ||
		proposal.Network != h.Network || proposal.Epoch != h.Epoch ||
		proposal.Height != h.Height || proposal.Target != target ||
		(!unsigned && proposal.VerifyCryptographic(h.Network, h.Epoch, PurposeProposal) != nil) {
		return fail()
	}
	body, err := ExperimentalTransfersRoot(h.Network, h.Epoch, h.Height, candidate.Transfers)
	if err != nil || body != h.TransfersRoot {
		return fail()
	}
	_, root, err := ExecuteExperimentalTransfers(h.Network, h.Epoch, h.Height, accounts, candidate.Transfers)
	if err != nil || root != h.StateRoot {
		return fail()
	}
	return target, roster, nil
}

// SignVerifiedPrevote verifies the independent anchor, complete parent
// proof and actual uncommitted candidate before entering the existing
// one-revision atomic local signing path. The exact opening record is
// checked again under flock before the write/sign operation. This is not
// a production signer: raw lab signing APIs still exist, caller-owned
// input must not be concurrently mutated, and key custody is external.
func (j *ExperimentalLocalValidatorJournal) SignVerifiedPrevote(
	ctx context.Context, key *mldsa.PrivateKey,
	anchor ExperimentalLocalValidatorProposalAnchor,
	genesis ExperimentalGenesisCertificate,
	council [][]byte, genesisValidators []Validator, genesisAccounts []ExperimentalAccount,
	history []ExperimentalV3OnlyProposedBlock, candidate ExperimentalUncommittedV3Proposal,
) (ExperimentalSigningJournalEntry, Evidence, error) {
	if j == nil || j.consumed.Load() || ctx == nil || ctx.Err() != nil ||
		key == nil || !bytes.Equal(key.PublicKey().Bytes(), j.expected.ValidatorPublicKey) {
		return ExperimentalSigningJournalEntry{}, Evidence{}, ErrExperimentalFencing
	}
	target, _, err := verifyLocalValidatorProposal(j.expected, anchor, genesis, council, genesisValidators, genesisAccounts, history, candidate)
	if err != nil || ctx.Err() != nil {
		return ExperimentalSigningJournalEntry{}, Evidence{}, ErrExperimentalFencing
	}
	return j.SignPrevote(ctx, key, candidate.Proposal.Round, target)
}

// SignVerifiedPrecommit rechecks the SAME candidate and parent evidence,
// then requires a phase-specific matching quorum against the roster
// derived from that evidence, not a caller-selected committee root.
func (j *ExperimentalLocalValidatorJournal) SignVerifiedPrecommit(
	ctx context.Context, key *mldsa.PrivateKey,
	anchor ExperimentalLocalValidatorProposalAnchor,
	genesis ExperimentalGenesisCertificate,
	council [][]byte, genesisValidators []Validator, genesisAccounts []ExperimentalAccount,
	history []ExperimentalV3OnlyProposedBlock, candidate ExperimentalUncommittedV3Proposal,
	prevotes ExperimentalPhaseCertificate,
) (ExperimentalSigningJournalEntry, Evidence, error) {
	if j == nil || j.consumed.Load() || ctx == nil || ctx.Err() != nil ||
		key == nil || !bytes.Equal(key.PublicKey().Bytes(), j.expected.ValidatorPublicKey) {
		return ExperimentalSigningJournalEntry{}, Evidence{}, ErrExperimentalFencing
	}
	target, roster, err := verifyLocalValidatorProposal(j.expected, anchor, genesis, council, genesisValidators, genesisAccounts, history, candidate)
	if err != nil || ctx.Err() != nil || prevotes.Phase != PurposePrevote ||
		prevotes.Target != target || prevotes.Round != candidate.Proposal.Round {
		return ExperimentalSigningJournalEntry{}, Evidence{}, ErrExperimentalFencing
	}
	return j.SignPrecommit(ctx, key, prevotes, anchor.Parent.ActiveRosterRoot, roster)
}
