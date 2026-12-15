package main

import (
	"encoding/hex"
	"path/filepath"
	"strconv"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Separate source-candidate artifacts are earlier same-run CI inputs,
// NOT out-of-band operator approval. Never infer them from the final packet.
type seventhWalletReadback struct {
	Protocol                      string `json:"protocol"`
	Commit                        string `json:"commit_sha"`
	RunID                         string `json:"github_run_id"`
	Attempt                       string `json:"github_attempt"`
	TransferCommitment            string `json:"transfer_commitment_hex"`
	SenderKeySHA256               string `json:"sender_key_sha256"`
	RecipientKeySHA256            string `json:"recipient_key_sha256"`
	Amount                        string `json:"amount_atomic_units"`
	TransferNonce                 string `json:"transfer_nonce"`
	SenderBalance                 string `json:"sender_balance_atomic_units"`
	SenderNonce                   string `json:"sender_nonce"`
	RecipientBalance              string `json:"recipient_balance_atomic_units"`
	RecipientNonce                string `json:"recipient_nonce"`
	H1BlockHash                   string `json:"h1_block_hash_hex"`
	H2BlockHash                   string `json:"h2_block_hash_hex"`
	H2StateRoot                   string `json:"h2_state_root_hex"`
	SeparateSourceCandidates      bool   `json:"separate_source_candidate_pins_verified"`
	OriginalPhaseQuorums          bool   `json:"original_two_height_phase_quorums_verified"`
	GitHubArtifactRelayOnly       bool   `json:"github_artifact_relay_only"`
	IndependentGenesisTrust       bool   `json:"independent_genesis_trust_verified"`
	IndependentOperatorCustody    bool   `json:"independent_operator_custody_verified"`
	PhysicalCrossProviderVerified bool   `json:"physical_cross_provider_transport_verified"`
	ExecutedBFTFinality           bool   `json:"executed_bft_finality_verified"`
	MainnetAuthorized             bool   `json:"mainnet_authorized"`
}

func verifySeventhWalletReadback(c challenge, input, pinsDir, output string) error {
	// H1 and H2 candidates come from separate earlier fifth-VM artifacts;
	// H2 includes the already signed H1. Validate their entire contents,
	// not their file names or caller-reported hashes.
	h1, h1Hash, err := readExecutedManifest(c, filepath.Join(pinsDir, "unsigned-candidate.json"), false)
	if err != nil {
		return errRunnerEvidence
	}
	h2, h2Hash, err := readExecutedH2(c, filepath.Join(pinsDir, "h2-unsigned-candidate.json"), false)
	if err != nil || len(h1.Candidate.Transfers) != 1 ||
		h2.H1.Candidate.Parent != h1.Candidate.Parent ||
		h2.H1.Candidate.ParentStateRoot != h1.Candidate.ParentStateRoot ||
		h2.H1.Candidate.Proposal.Target != h1Hash ||
		h2.H1.Candidate.Header.StateRoot != h1.Candidate.Header.StateRoot {
		return errRunnerEvidence
	}
	expectedTransfer, err := h1.Candidate.Transfers[0].Commitment()
	if err != nil {
		return errRunnerEvidence
	}
	var b pqwire.GHRunnerExecutedTwoHeightBundle
	if readExecutedJSON(input, maxExecutedFlyH1H2BundleBytes, &b) != nil {
		return errRunnerEvidence
	}
	receipt, err := pqwire.VerifyPinnedOriginalGHRunnerWalletReceipt(
		b, h1.Candidate.Parent, h1.Candidate.ParentStateRoot,
		h1Hash, h1.Candidate.Header.StateRoot, h2Hash, h2.H2.Candidate.Header.StateRoot,
		expectedTransfer, c.Commit, c.RunID, c.Attempt,
	)
	if err != nil || receipt.Amount != 7 || receipt.Nonce != 1 ||
		receipt.Sender.Balance != 16 || receipt.Sender.Nonce != 1 ||
		receipt.Recipient.Balance != 7 || receipt.Recipient.Nonce != 0 ||
		receipt.SenderKeySHA256 == receipt.RecipientKeySHA256 {
		return errRunnerEvidence
	}
	report := seventhWalletReadback{
		Protocol:                      "zephyr/v3/original-gh-seven-vm-wallet-readback/source-lab/1",
		Commit:                        c.Commit,
		RunID:                         c.RunID,
		Attempt:                       c.Attempt,
		TransferCommitment:            hex.EncodeToString(receipt.TransferCommitment[:]),
		SenderKeySHA256:               hex.EncodeToString(receipt.SenderKeySHA256[:]),
		RecipientKeySHA256:            hex.EncodeToString(receipt.RecipientKeySHA256[:]),
		Amount:                        strconv.FormatUint(receipt.Amount, 10),
		TransferNonce:                 strconv.FormatUint(receipt.Nonce, 10),
		SenderBalance:                 strconv.FormatUint(receipt.Sender.Balance, 10),
		SenderNonce:                   strconv.FormatUint(receipt.Sender.Nonce, 10),
		RecipientBalance:              strconv.FormatUint(receipt.Recipient.Balance, 10),
		RecipientNonce:                strconv.FormatUint(receipt.Recipient.Nonce, 10),
		H1BlockHash:                   hex.EncodeToString(receipt.Tip.H1.ExecutedBlockHash[:]),
		H2BlockHash:                   hex.EncodeToString(receipt.Tip.H2BlockHash[:]),
		H2StateRoot:                   hex.EncodeToString(receipt.Tip.H2StateRoot[:]),
		SeparateSourceCandidates:      true,
		OriginalPhaseQuorums:          true,
		GitHubArtifactRelayOnly:       true,
	}
	return writeJSON(output, report)
}
