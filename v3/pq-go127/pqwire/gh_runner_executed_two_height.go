package pqwire

import (
	"bytes"
	"crypto/sha256"
)

// GHRunnerExecutedTwoHeightBundle is a PUBLIC, source-only proof for H1->H2.
// All private original ML-DSA keys remain on the originating GitHub runners.
// This packet proves neither cross-host live network finality nor signing
// chronology, remotely nonrollbackable custody or trusted public genesis.
type GHRunnerExecutedTwoHeightBundle struct {
	H1                 GHRunnerExecutedPhaseBundle
	H2                 ExperimentalProposedCandidate
	H2Prevotes         [][]byte
	H2PrevoteQC        []byte
	H2Precommits       [][]byte
	H2PrecommitQC      []byte
	H2PolkaWitnesses   [][]byte
}

// GHRunnerExecutedTwoHeightResult contains only independently reverified
// canonical public commitments. It conveys NO production safety claim.
type GHRunnerExecutedTwoHeightResult struct {
	H1                    GHRunnerExecutedPhaseResult
	H2BlockHash           [32]byte
	H2StateRoot           [32]byte
	H2PrevoteQCSHA256     [32]byte
	H2PrecommitQCSHA256   [32]byte
}

// VerifyPinnedOriginalGHRunnerExecutedTwoHeight rechecks both heights from
// source-scoped ORIGINAL validator signatures, independently reexecutes H1
// signed wallet transfers and verifies exact H2 ancestry, scheduled original
// proposer and both real >2/3 original-key phase QCs.
//
// CRITICAL TRUST BOUNDARY: all six pin inputs must come from an independently
// authenticated and immutable operator authority; NEVER derive them from b.
// In GH Actions the parent/pins are synthetic and therefore do NOT represent
// independent public genesis or production BFT finality. H2 intentionally has
// an EMPTY body to prove consecutive-height state continuity only.
func VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
	b GHRunnerExecutedTwoHeightBundle,
	pinnedH0 ExperimentalCheckpoint,
	pinnedH0StateRoot, expectedH1BlockHash, expectedH1StateRoot,
	expectedH2BlockHash, expectedH2StateRoot [32]byte,
	sha, runID, attempt string,
) (GHRunnerExecutedTwoHeightResult, error) {
	fail := func() (GHRunnerExecutedTwoHeightResult, error) {
		return GHRunnerExecutedTwoHeightResult{}, ErrGHRunnerPolka
	}
	if expectedH1BlockHash == ([32]byte{}) || expectedH1StateRoot == ([32]byte{}) ||
		expectedH2BlockHash == ([32]byte{}) || expectedH2StateRoot == ([32]byte{}) ||
		len(b.H2Prevotes) != ExperimentalWANFourSignerCount ||
		len(b.H2Precommits) != ExperimentalWANFourSignerCount ||
		len(b.H2PolkaWitnesses) != ExperimentalWANFourSignerCount ||
		len(b.H2PrevoteQC) != phaseCertificateHeaderSize+3*certificateEntrySize ||
		len(b.H2PrecommitQC) != phaseCertificateHeaderSize+3*certificateEntrySize {
		return fail()
	}
	h1, err := VerifyOriginalGHRunnerExecutedPhases(
		b.H1, pinnedH0, pinnedH0StateRoot, expectedH1StateRoot, sha, runID, attempt,
	)
	if err != nil || h1.ExecutedBlockHash != expectedH1BlockHash {
		return fail()
	}
	p := b.H2
	network := pinnedH0.Network
	if p.Parent.Network != network || p.Parent.Height != 1 ||
		p.Parent.ActiveEpoch != 0 || p.Parent.ActiveRosterRoot != h1.OriginalRosterRoot ||
		p.Parent.BlockHash != h1.ExecutedBlockHash ||
		p.ParentStateRoot != h1.ExecutedStateRoot ||
		p.Header.Network != network || p.Header.Height != 2 || p.Header.Epoch != 0 ||
		p.Header.ParentHash != h1.ExecutedBlockHash ||
		p.Header.StateRoot != expectedH2StateRoot ||
		p.Header.RosterRoot != h1.OriginalRosterRoot ||
		p.Header.TransitionDigest != ([32]byte{}) ||
		len(p.Transfers) != 0 || len(p.ActiveRoster) != ExperimentalWANFourSignerCount ||
		len(p.ParentAccounts) != len(b.H1.Candidate.ParentAccounts) ||
		p.Proposal.Round != 0 || expectedH2StateRoot != expectedH1StateRoot {
		return fail()
	}
	post, postRoot, err := ExecuteExperimentalTransfers(
		network, 0, 1, b.H1.Candidate.ParentAccounts, b.H1.Candidate.Transfers,
	)
	if err != nil || postRoot != h1.ExecutedStateRoot || len(post) != len(p.ParentAccounts) {
		return fail()
	}
	for i, a := range post {
		other := p.ParentAccounts[i]
		if !bytes.Equal(a.PublicKey, other.PublicKey) ||
			a.Balance != other.Balance || a.Nonce != other.Nonce {
			return fail()
		}
	}
	roster := make([]Validator, ExperimentalWANFourSignerCount)
	for i, boot := range b.H1.Boots {
		if !bytes.Equal(p.ActiveRoster[i].PublicKey, boot.PublicKey) ||
			p.ActiveRoster[i].Power != 1 {
			return fail()
		}
		roster[i] = Validator{PublicKey: append([]byte(nil), boot.PublicKey...), Power: 1}
	}
	body, err := ExperimentalTransfersRoot(network, 0, 2, nil)
	if err != nil || p.Header.TransfersRoot != body {
		return fail()
	}
	target, err := VerifyPinnedExperimentalCandidateForPrevote(p)
	if err != nil || target != expectedH2BlockHash {
		return fail()
	}
	proposer, err := ExperimentalScheduledProposer(network, 0, 2, 0, h1.OriginalRosterRoot, roster)
	if err != nil || !bytes.Equal(p.Proposal.PublicKey, proposer) {
		return fail()
	}
	// All four original key signatures must match exactly the H2 candidate
	// and their own H1-signed boot identities; no proxy or coordinator key.
	parse := func(raw, key []byte, phase Purpose, want [32]byte) (Evidence, error) {
		if len(raw) != WireSize {
			return Evidence{}, ErrGHRunnerPolka
		}
		v, err := ParseBinary(raw)
		if err != nil || v.Purpose != phase || v.Network != network ||
			v.Epoch != 0 || v.Height != 2 || v.Round != 0 ||
			v.Target != want || !bytes.Equal(v.PublicKey, key) ||
			v.VerifyCryptographic(network, 0, phase) != nil {
			return Evidence{}, ErrGHRunnerPolka
		}
		return v, nil
	}
	prevotes := make([]Evidence, ExperimentalWANFourSignerCount)
	precommits := make([]Evidence, ExperimentalWANFourSignerCount)
	for i, boot := range b.H1.Boots {
		prevotes[i], err = parse(b.H2Prevotes[i], boot.PublicKey, PurposePrevote, target)
		if err != nil {
			return fail()
		}
		precommits[i], err = parse(b.H2Precommits[i], boot.PublicKey, PurposePrecommit, target)
		if err != nil {
			return fail()
		}
	}
	verifyQC := func(raw []byte, purpose Purpose, original []Evidence) error {
		qc, err := BuildExperimentalPhaseCertificate(
			purpose, network, 0, 2, 0, target, h1.OriginalRosterRoot, roster, original[:3],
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
			parsed, purpose, network, 0, 2, 0, target, h1.OriginalRosterRoot, roster,
		) != nil {
			return ErrGHRunnerPolka
		}
		return nil
	}
	if verifyQC(b.H2PrevoteQC, PurposePrevote, prevotes) != nil ||
		verifyQC(b.H2PrecommitQC, PurposePrecommit, precommits) != nil {
		return fail()
	}
	polkaDigest := sha256.Sum256(b.H2PrevoteQC)
	for i, boot := range b.H1.Boots {
		if _, err := parse(b.H2PolkaWitnesses[i], boot.PublicKey, PurposeWitness, polkaDigest); err != nil {
			return fail()
		}
	}
	return GHRunnerExecutedTwoHeightResult{
		H1: h1, H2BlockHash: target, H2StateRoot: expectedH2StateRoot,
		H2PrevoteQCSHA256: polkaDigest,
		H2PrecommitQCSHA256: sha256.Sum256(b.H2PrecommitQC),
	}, nil
}
