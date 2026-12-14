package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// A seventh original GitHub Actions VM independently replays the *public*
// same-run H1/H2 packet with real FIPS204 ML-DSA-65 signatures. Its parent
// and state pins remain SOURCE-SYNTHETIC, not independent governance. This
// is a stronger source-only test than checking the JSON shape alone.
type seventhOriginalGHSourceReport struct {
	Protocol                             string `json:"protocol"`
	Commit                               string `json:"commit_sha"`
	RunID                                string `json:"github_run_id"`
	Attempt                              string `json:"github_attempt"`
	PublicPacketSHA256                   string `json:"public_packet_sha256"`
	H1ExecutedBlockSHA256                string `json:"h1_executed_block_sha256"`
	H2ExecutedBlockSHA256                string `json:"h2_executed_block_sha256"`
	H2ExecutedStateRoot                  string `json:"h2_executed_state_root"`
	H1PrevoteQCSHA256                    string `json:"h1_prevote_qc_sha256"`
	H1PrecommitQCSHA256                  string `json:"h1_precommit_qc_sha256"`
	H2PrevoteQCSHA256                    string `json:"h2_prevote_qc_sha256"`
	H2PrecommitQCSHA256                  string `json:"h2_precommit_qc_sha256"`
	OriginalFourKeyTwoHeightQCVerified   bool   `json:"original_four_key_two_height_qc_verified"`
	OriginalH1SignedTransferReexecuted   bool   `json:"original_h1_signed_transfer_reexecuted"`
	OriginalH2EmptyStateChainVerified    bool   `json:"original_h2_empty_state_chain_verified"`
	GitHubArtifactRelayOnly              bool   `json:"github_artifact_relay_only"`
	IndependentGenesisTrustVerified      bool   `json:"independent_genesis_trust_verified"`
	IndependentProviderOperatorsVerified bool   `json:"independent_provider_operators_verified"`
	DirectPeerHybridTLSVerified          bool   `json:"direct_peer_hybrid_tls_verified"`
	ExecutedBFTFinalityVerified          bool   `json:"executed_bft_finality_verified"`
	MainnetAuthorized                    bool   `json:"mainnet_authorized"`
}

// reverifySourceOnlyOriginalGHFlyH1H2 is NOT an external pin-enrollment API.
// It replays every original H1/H2 proposer, boot, vote, polka witness and
// full wallet state transition after pinning the expected *source synthetic*
// H0 hash and source-run network. All expected execution values are again
// CHECKED by PQ verifiers, but input account state itself is CI-originated.
// A real Fly receiver must instead use separately enrolled operator pins.
func reverifySourceOnlyOriginalGHFlyH1H2(
	c challenge, b pqwire.GHRunnerExecutedTwoHeightBundle,
) (seventhOriginalGHSourceReport, error) {
	fail := func() (seventhOriginalGHSourceReport, error) {
		return seventhOriginalGHSourceReport{}, errRunnerEvidence
	}
	h1 := b.H1.Candidate
	if c.validate() != nil ||
		b.H1.SourceSHA != c.Commit || b.H1.RunID != c.RunID ||
		b.H1.Attempt != c.Attempt ||
		h1.Parent.Network != c.network() ||
		h1.Parent.BlockHash != c.scopedDigest("zephyr/v3/ci/gh-runner-executed-parent/1", "") ||
		len(h1.Transfers) != 1 || len(b.H2.Transfers) != 0 {
		return fail()
	}
	// The separate source-lab manifest verifier also enforces exact
	// synthetic initial funding, signed transfer amount/nonce, four
	// ordered original boots and scheduled H1 proposer identity.
	proposerSlot := -1
	for i, boot := range b.H1.Boots {
		if bytes.Equal(boot.PublicKey, h1.Proposal.PublicKey) {
			proposerSlot = i
		}
	}
	m := executedManifest{
		SourceSHA: c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		Boots: b.H1.Boots, ProposerSlot: proposerSlot, Candidate: h1,
	}
	if _, err := checkExecutedManifest(c, m, true); err != nil {
		return fail()
	}
	result, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		b, h1.Parent, h1.ParentStateRoot,
		h1.Proposal.Target, h1.Header.StateRoot,
		b.H2.Proposal.Target, b.H2.Header.StateRoot,
		c.Commit, c.RunID, c.Attempt,
	)
	if err != nil ||
		result.H1.ExecutedBlockHash != h1.Proposal.Target ||
		result.H2BlockHash != b.H2.Proposal.Target ||
		result.H2StateRoot != h1.Header.StateRoot ||
		result.H2StateRoot != b.H2.Header.StateRoot {
		return fail()
	}
	raw, err := json.Marshal(b)
	if err != nil || len(raw) == 0 || len(raw) > maxExecutedFlyH1H2BundleBytes {
		return fail()
	}
	digest := sha256.Sum256(raw)
	return seventhOriginalGHSourceReport{
		Protocol: "zephyr/v3/original-gh-seven-vm-source-only-cryptographic-replay/1",
		Commit:   c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		PublicPacketSHA256:                 hex.EncodeToString(digest[:]),
		H1ExecutedBlockSHA256:              hex.EncodeToString(result.H1.ExecutedBlockHash[:]),
		H2ExecutedBlockSHA256:              hex.EncodeToString(result.H2BlockHash[:]),
		H2ExecutedStateRoot:                hex.EncodeToString(result.H2StateRoot[:]),
		H1PrevoteQCSHA256:                  hex.EncodeToString(result.H1.PrevoteQCSHA256[:]),
		H1PrecommitQCSHA256:                hex.EncodeToString(result.H1.PrecommitQCSHA256[:]),
		H2PrevoteQCSHA256:                  hex.EncodeToString(result.H2PrevoteQCSHA256[:]),
		H2PrecommitQCSHA256:                hex.EncodeToString(result.H2PrecommitQCSHA256[:]),
		OriginalFourKeyTwoHeightQCVerified: true,
		OriginalH1SignedTransferReexecuted: true,
		OriginalH2EmptyStateChainVerified:  true,
		GitHubArtifactRelayOnly:            true,
	}, nil
}

func verifyOriginalGHFlyH1H2PublicFromSeventhVM(c challenge, input, output string) error {
	var b pqwire.GHRunnerExecutedTwoHeightBundle
	if readExecutedJSON(input, maxExecutedFlyH1H2BundleBytes, &b) != nil {
		return errRunnerEvidence
	}
	report, err := reverifySourceOnlyOriginalGHFlyH1H2(c, b)
	if err != nil {
		return errRunnerEvidence
	}
	return writeJSON(output, report)
}
