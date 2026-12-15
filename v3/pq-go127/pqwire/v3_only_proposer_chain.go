package pqwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

var ErrExperimentalV3Only = errors.New("invalid or unpinned V3-only authenticated proposer/executed ancestry")

const (
	// A deterministic lab-only selector, not a vetted VRF/beacon.
	experimentalProposerScheduleDomain = "zephyr/v3/experimental/proposer-schedule/1"
)

// ExperimentalV3OnlyProposedBlock adds independently verifiable,
// purpose-separated ML-DSA-65 PROPOSAL authentication to an executed,
// two-phase PREVOTE/PRECOMMIT chain. There is deliberately no field for
// a V2 ECDSA header/vote, legacy ZQC3 vote, V2 state import, or downgrade.
type ExperimentalV3OnlyProposedBlock struct {
	Executed ExperimentalPhaseOnlyExecutedBlock
	Proposal Evidence
}

// ExperimentalScheduledProposer selects exactly one authenticated validator
// for a round from the canonical power-weighted, independently pinned roster.
// The exact selector is deterministic and bounded; SHA-256 modulo voting
// power has slight selection bias and is NOT a cryptographic VRF/randomness
// beacon, fairness proof, leader rotation/liveness protocol or production
// permission to sign. No V2 consensus key can be selected.
func ExperimentalScheduledProposer(
	network [32]byte, epoch, height, round uint64,
	pinnedRosterRoot [32]byte, roster []Validator,
) ([]byte, error) {
	if network == ([32]byte{}) || height == 0 ||
		pinnedRosterRoot == ([32]byte{}) {
		return nil, ErrExperimentalV3Only
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != pinnedRosterRoot {
		return nil, ErrExperimentalV3Only
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	// RosterCommitment already checked the complete distinct set,
	// every positive power, and total uint64 non-overflow.
	var total uint64
	for _, v := range ordered {
		total += v.Power
	}
	if total == 0 {
		return nil, ErrExperimentalV3Only
	}
	h := sha256.New()
	h.Write([]byte(experimentalProposerScheduleDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	h.Write(pinnedRosterRoot[:])
	var n [8]byte
	for _, value := range []uint64{epoch, height, round} {
		binary.BigEndian.PutUint64(n[:], value)
		h.Write(n[:])
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	position := binary.BigEndian.Uint64(digest[:8]) % total
	for _, v := range ordered {
		if position < v.Power {
			return append([]byte(nil), v.PublicKey...), nil
		}
		position -= v.Power
	}
	return nil, ErrExperimentalV3Only
}

// VerifyPinnedExperimentalV3OnlyChain composes:
//  1. a separately authenticated ZGM3/ZGC3 genuine >2/3 ML-DSA
//     authority-approved genesis (height zero; no V2 legacy import),
//  2. complete, independently pinned phase-only PREVOTE/PRECOMMIT
//     quorum + signed-account execution ancestry, including H+1 roster,
//  3. real ML-DSA PROPOSAL signatures from the deterministic
//     active-roster proposer at each QC-certified round, and
//  4. continued separation of ALL genesis council public keys from
//     dynamically introduced validator keys.
//
// No peer data may supply any expected pin or set an automatic fallback.
// This is still a bounded OFFLINE verifier, NOT a live BFT state machine,
// BFT-safe lock/unlock implementation, remote/HSM signer, WAN network,
// independently-operated genesis ceremony, or production-ready verifier.
func VerifyPinnedExperimentalV3OnlyChain(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
) error {
	_, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedTipStateRoot,
	)
	return err
}

// Verified accounts remain internal until proposer and role separation pass.
func verifiedExperimentalV3OnlyAccounts(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
) ([]ExperimentalAccount, error) {
	return verifiedExperimentalV3OnlyAccountsWithTerminalMode(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedTipStateRoot, false,
	)
}

// Historical verification and all wallet readbacks must retain the
// strict default. Only pending roster activation may opt in.
func verifiedExperimentalV3OnlyAccountsWithTerminalMode(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
	allowTerminalTransition bool,
) ([]ExperimentalAccount, error) {
	if len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks ||
		expectedTipStateRoot == ([32]byte{}) ||
		expectedTip.Network != pin.Network ||
		expectedTip.Height == 0 {
		return nil, ErrExperimentalV3Only
	}
	// Initial authority keys, committee powers and complete snapshot
	// are authenticated from pins instead of copying expected roots
	// from the network-supplied manifest or a candidate block.
	start, startState, err := VerifyPinnedExperimentalGenesis(
		genesis, pin, council, genesisValidators, genesisAccounts,
	)
	if err != nil {
		return nil, ErrExperimentalV3Only
	}
	phaseBlocks := make([]ExperimentalPhaseOnlyExecutedBlock, len(blocks))
	for i, b := range blocks {
		// Shape-check the optional proposer BEFORE doing expensive real
		// signatures: every proof contains at most one fixed-size signer
		// per candidate in addition to the prebounded phase/tx proofs.
		if len(b.Proposal.PublicKey) != PublicKeySize ||
			len(b.Proposal.Signature) != SignatureSize ||
			b.Proposal.Purpose != PurposeProposal {
			return nil, ErrExperimentalV3Only
		}
		phaseBlocks[i] = b.Executed
	}
	accounts, err := verifiedExperimentalPhaseOnlyAccountsWithTerminalMode(
		start, startState, genesisAccounts, genesisValidators,
		phaseBlocks, expectedTip, expectedTipStateRoot, allowTerminalTransition,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: executed BFT-phase ancestry: %v", ErrExperimentalV3Only, err)
	}

	authorityKeys := make(map[string]struct{}, len(council))
	for _, key := range council {
		authorityKeys[string(key)] = struct{}{}
	}
	current := start
	roster := genesisValidators
	for i, b := range blocks {
		header := b.Executed.Header
		if current.Height == math.MaxUint64 ||
			header.Network != current.Network ||
			header.Height != current.Height+1 ||
			header.Epoch != current.ActiveEpoch ||
			header.ParentHash != current.BlockHash ||
			header.RosterRoot != current.ActiveRosterRoot {
			return nil, fmt.Errorf("%w: block %d wrong active committee", ErrExperimentalV3Only, i)
		}
		target, err := header.Commitment()
		if err != nil {
			return nil, ErrExperimentalV3Only
		}
		round := b.Executed.Phases.PrevoteQC.Round
		proposer, err := ExperimentalScheduledProposer(
			header.Network, header.Epoch, header.Height, round,
			current.ActiveRosterRoot, roster,
		)
		if err != nil || !bytes.Equal(b.Proposal.PublicKey, proposer) ||
			b.Proposal.Network != header.Network ||
			b.Proposal.Epoch != header.Epoch ||
			b.Proposal.Height != header.Height ||
			b.Proposal.Round != round ||
			b.Proposal.Target != target ||
			b.Proposal.VerifyCryptographic(header.Network, header.Epoch, PurposeProposal) != nil {
			return nil, fmt.Errorf("%w: block %d unapproved proposer or forged proposal", ErrExperimentalV3Only, i)
		}
		current.Height = header.Height
		current.BlockHash = target
		if b.Executed.Transition != nil {
			transition := b.Executed.Transition
			for _, v := range transition.NextRoster {
				if _, roleAlias := authorityKeys[string(v.PublicKey)]; roleAlias {
					return nil, fmt.Errorf("%w: block %d genesis council reused as new validator", ErrExperimentalV3Only, i)
				}
			}
			current.ActiveEpoch = transition.ToEpoch
			current.ActiveRosterRoot = transition.ToRoot
			roster = transition.NextRoster
		}
	}
	// This is checked above by the executed lineage verifier too; keep
	// the proposer authorization's tip tied to the SAME pinned chain.
	if current != expectedTip {
		return nil, ErrExperimentalV3Only
	}
	return accounts, nil
}

// ExperimentalVerifiedAccount is a historical readback, not a live balance,
// spend authorization or proof of independently operated consensus. Missing
// accounts are distinct from present accounts with zero balance/nonce.
type ExperimentalVerifiedAccount struct {
	Exists  bool
	Balance uint64
	Nonce   uint64
}

// VerifyPinnedExperimentalV3OnlyAccount returns one account only after the
// complete externally pinned V3-only proposer, quorum, genesis and execution
// checks. It does not accept a peer's balance, state root or public-key hash
// as an alternative to the exact ML-DSA-65 public key. No partial state is
// returned on any invalid evidence; callers must separately establish pin
// freshness and independent custody. The complete bounded proof is required.
func VerifyPinnedExperimentalV3OnlyAccount(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
	accountPublicKey []byte,
) (ExperimentalVerifiedAccount, error) {
	// Reuse the exact canonical account-key validation of the state root.
	if _, err := ExperimentalAccountsRoot(pin.Network, []ExperimentalAccount{{PublicKey: accountPublicKey}}); err != nil {
		return ExperimentalVerifiedAccount{}, ErrExperimentalV3Only
	}
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedTipStateRoot,
	)
	if err != nil {
		return ExperimentalVerifiedAccount{}, err
	}
	for _, account := range accounts {
		if bytes.Equal(account.PublicKey, accountPublicKey) {
			return ExperimentalVerifiedAccount{Exists: true, Balance: account.Balance, Nonce: account.Nonce}, nil
		}
	}
	return ExperimentalVerifiedAccount{}, nil
}
