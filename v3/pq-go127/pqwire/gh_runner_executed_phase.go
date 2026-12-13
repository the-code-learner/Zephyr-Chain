package pqwire

import (
	"bytes"
	"crypto/sha256"
	"fmt"
)

// GHRunnerExecutedPhaseBundle is a PUBLIC research-only packet. Unlike the
// historical source-challenge GHRunnerConditionalPhaseBundle, every original
// ML-DSA PREVOTE/PRECOMMIT here signs the commitment of an actually executed,
// scheduled-proposer-signed block containing the full signed transfer body.
// This packet does not contain genesis trust, proof of signing chronology,
// remote key fencing, independent operator custody or production finality.
type GHRunnerExecutedPhaseBundle struct {
	SourceSHA      string
	RunID          string
	Attempt        string
	Boots          []GHRunnerSignedBoot
	Candidate      ExperimentalProposedCandidate
	Prevotes       [][]byte
	PrevoteQC      []byte
	Precommits     [][]byte
	PrecommitQC    []byte
	PolkaWitnesses [][]byte
}

// GHRunnerExecutedPhaseResult contains only public verified commitments.
// All authentication of parent and post-execution state pins is an external
// caller responsibility, never something a peer packet can self-attest.
type GHRunnerExecutedPhaseResult struct {
	ExecutedBlockHash    [32]byte
	ExecutedStateRoot    [32]byte
	OriginalRosterRoot   [32]byte
	PrevoteQCSHA256      [32]byte
	PrecommitQCSHA256    [32]byte
}

// VerifyOriginalGHRunnerExecutedPhases independently re-executes the full
// original GitHub-run candidate, verifies its scheduled original-key
// proposer and all four original boot/phase/polka-witness signatures,
// then verifies exact canonical 3/4 PREVOTE and conditional PRECOMMIT QCs.
//
// The pinned parent, parent state and expected executed state root MUST come
// from separately authenticated operator trust, NOT from the untrusted
// bundle. In CI the parent is synthetic and source-run-bound and the pins
// are NOT independent, so successful verification proves only a necessary
// executed two-phase source-lab prerequisite, never BFT safety or mainnet GO.
// In particular, signed QC witnesses do not prove causal delivery order.
func VerifyOriginalGHRunnerExecutedPhases(
	b GHRunnerExecutedPhaseBundle,
	pinnedParent ExperimentalCheckpoint,
	pinnedParentStateRoot [32]byte,
	expectedExecutedStateRoot [32]byte,
	sourceSHA, runID, attempt string,
) (GHRunnerExecutedPhaseResult, error) {
	fail := func() (GHRunnerExecutedPhaseResult, error) {
		return GHRunnerExecutedPhaseResult{}, ErrGHRunnerPolka
	}
	if !ghRunnerValidSource(sourceSHA, runID, attempt) ||
		b.SourceSHA != sourceSHA || b.RunID != runID || b.Attempt != attempt ||
		len(b.Boots) != ExperimentalWANFourSignerCount ||
		len(b.Prevotes) != ExperimentalWANFourSignerCount ||
		len(b.Precommits) != ExperimentalWANFourSignerCount ||
		len(b.PolkaWitnesses) != ExperimentalWANFourSignerCount ||
		len(b.PrevoteQC) != phaseCertificateHeaderSize+3*certificateEntrySize ||
		len(b.PrecommitQC) != phaseCertificateHeaderSize+3*certificateEntrySize ||
		pinnedParentStateRoot == ([32]byte{}) || expectedExecutedStateRoot == ([32]byte{}) {
		return fail()
	}
	network := ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-network/1", sourceSHA, runID, attempt, "",
	)
	expectedParentHash := ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-executed-parent/1", sourceSHA, runID, attempt, "",
	)
	if pinnedParent.Network != network || pinnedParent.Height != 0 ||
		pinnedParent.ActiveEpoch != 0 ||
		pinnedParent.BlockHash != expectedParentHash ||
		b.Candidate.Parent != pinnedParent ||
		b.Candidate.ParentStateRoot != pinnedParentStateRoot ||
		b.Candidate.Header.StateRoot != expectedExecutedStateRoot ||
		b.Candidate.Header.Height != 1 || b.Candidate.Header.Epoch != 0 ||
		b.Candidate.Header.Network != network ||
		len(b.Candidate.ActiveRoster) != ExperimentalWANFourSignerCount {
		return fail()
	}
	roster := make([]Validator, ExperimentalWANFourSignerCount)
	boots := make(map[string]bool, ExperimentalWANFourSignerCount)
	identities := make(map[string]bool, ExperimentalWANFourSignerCount)
	for i, host := range b.Boots {
		if host.Slot != i || len(host.PublicKey) != PublicKeySize ||
			len(host.HostZPQ) != WireSize ||
			!ghRunnerBootID.MatchString(host.BootID) ||
			host.BootID == "00000000-0000-0000-0000-000000000000" ||
			boots[host.BootID] || identities[string(host.PublicKey)] {
			return fail()
		}
		boots[host.BootID] = true
		identities[string(host.PublicKey)] = true
		bootTarget := ghRunnerSourceTarget(
			"zephyr/v3/ci/gh-runner-boot-receipt/1",
			sourceSHA, runID, attempt, fmt.Sprintf("%d:%s", i, host.BootID),
		)
		original, err := ParseBinary(host.HostZPQ)
		if err != nil || original.Purpose != PurposeWitness ||
			!bytes.Equal(original.PublicKey, host.PublicKey) ||
			original.Network != network || original.Epoch != 0 ||
			original.Height != 1 || original.Round != 0 ||
			original.Target != bootTarget ||
			original.VerifyCryptographic(network, 0, PurposeWitness) != nil {
			return fail()
		}
		roster[i] = Validator{PublicKey: append([]byte(nil), host.PublicKey...), Power: 1}
		if !bytes.Equal(b.Candidate.ActiveRoster[i].PublicKey, host.PublicKey) ||
			b.Candidate.ActiveRoster[i].Power != 1 {
			return fail()
		}
	}
	root, err := RosterCommitment(network, 0, roster)
	if err != nil || pinnedParent.ActiveRosterRoot != root ||
		b.Candidate.Header.RosterRoot != root {
		return fail()
	}
	target, err := VerifyPinnedExperimentalCandidateForPrevote(b.Candidate)
	if err != nil || target == ([32]byte{}) {
		return fail()
	}
	round := b.Candidate.Proposal.Round
	// Verify ALL original signatures, including the fourth actual host
	// which is not one of the selected first-three indexed QC signers.
	parseOriginal := func(raw []byte, key []byte, phase Purpose, want [32]byte) (Evidence, error) {
		if len(raw) != WireSize {
			return Evidence{}, ErrGHRunnerPolka
		}
		e, err := ParseBinary(raw)
		if err != nil || !bytes.Equal(e.PublicKey, key) ||
			e.Purpose != phase || e.Network != network ||
			e.Epoch != 0 || e.Height != 1 || e.Round != round ||
			e.Target != want || e.VerifyCryptographic(network, 0, phase) != nil {
			return Evidence{}, ErrGHRunnerPolka
		}
		return e, nil
	}
	prevotes := make([]Evidence, ExperimentalWANFourSignerCount)
	precommits := make([]Evidence, ExperimentalWANFourSignerCount)
	for i, host := range b.Boots {
		prevotes[i], err = parseOriginal(b.Prevotes[i], host.PublicKey, PurposePrevote, target)
		if err != nil {
			return fail()
		}
		precommits[i], err = parseOriginal(b.Precommits[i], host.PublicKey, PurposePrecommit, target)
		if err != nil {
			return fail()
		}
	}
	// The production-independent coordinator must not choose arbitrary
	// signers or reorder a threshold proof. Every runner signs a real
	// vote; the first three original slots form the canonical indexed QC.
	validateQC := func(raw []byte, phase Purpose, votes []Evidence) error {
		qc, err := BuildExperimentalPhaseCertificate(
			phase, network, 0, 1, round, target, root, roster, votes[:3],
		)
		if err != nil {
			return ErrGHRunnerPolka
		}
		want, err := qc.MarshalBinary()
		if err != nil || !bytes.Equal(raw, want) {
			return ErrGHRunnerPolka
		}
		parsed, err := ParseExperimentalPhaseCertificate(raw)
		if err != nil || VerifyPinnedExperimentalPhaseCertificate(
			parsed, phase, network, 0, 1, round, target, root, roster,
		) != nil {
			return ErrGHRunnerPolka
		}
		return nil
	}
	if validateQC(b.PrevoteQC, PurposePrevote, prevotes) != nil ||
		validateQC(b.PrecommitQC, PurposePrecommit, precommits) != nil {
		return fail()
	}
	prevoteDigest := sha256.Sum256(b.PrevoteQC)
	for i, host := range b.Boots {
		if _, err := parseOriginal(
			b.PolkaWitnesses[i], host.PublicKey, PurposeWitness, prevoteDigest,
		); err != nil {
			return fail()
		}
	}
	return GHRunnerExecutedPhaseResult{
		ExecutedBlockHash: target,
		ExecutedStateRoot: expectedExecutedStateRoot,
		OriginalRosterRoot: root,
		PrevoteQCSHA256: prevoteDigest,
		PrecommitQCSHA256: sha256.Sum256(b.PrecommitQC),
	}, nil
}
