package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// The two trust pins never come from the peer's executed-chain evidence.
// Separately provisioned operator-authenticated parent genesis and final
// checkpoint files are preconditions; file ownership alone is NOT
// production attestation or antirollback.
const maxExecutedChainJSONBytes = 32 << 20

type executedTipDocument struct {
	Network          string `json:"network_hex"`
	Height           uint64 `json:"height"`
	BlockHash        string `json:"block_hash_hex"`
	ActiveEpoch      uint64 `json:"active_epoch"`
	ActiveRosterRoot string `json:"active_roster_root_hex"`
	AccountRoot      string `json:"account_root_hex"`
}

type executedBlocksDocument struct {
	Blocks []pqwire.ExperimentalV3OnlyProposedBlock `json:"blocks"`
}

// These flags certify only read-only verification against operator-supplied
// trust pins. A PRECOMMIT QC without a live, safely locked BFT runtime is
// NOT real network finality, and neither pin file authenticates itself.
type executedChainSuccessDocument struct {
	successDocument
	VerifiedTipHeight                     uint64 `json:"verified_tip_height"`
	VerifiedTipBlockHash                  string `json:"verified_tip_block_hash_hex"`
	VerifiedTipRosterRoot                 string `json:"verified_tip_roster_root_hex"`
	VerifiedTipStateRoot                  string `json:"verified_tip_state_root_hex"`
	VerifiedBlockCount                    int    `json:"verified_executed_block_count"`
	ExecutedTransfersVerified             bool   `json:"deterministic_transfer_execution_verified"`
	PrevotePrecommitQCsVerified           bool   `json:"prevote_precommit_quorums_verified"`
	AuthorizedProposersVerified           bool   `json:"scheduled_proposer_signatures_verified"`
	GenesisCouncilSignaturesVerified      bool   `json:"genesis_council_signatures_verified"`
	ExternalTipPinMatched                 bool   `json:"external_tip_pin_matched"`
	ExecutedBFTFinalityVerified           bool   `json:"executed_bft_finality_verified"`
	IndependentOperatorCustodyVerified    bool   `json:"independent_operator_custody_verified"`
	ProductionPostQuantumHTTPSVerified    bool   `json:"production_post_quantum_https_verified"`
}

// This command cannot create transactions, keys, validators, ledger state,
// execution checkpoints or QC signatures. A positive result is purely
// verifiable historical evidence and cannot authorize a live chain.
func runExecutedChain(
	out, stderr io.Writer,
	trustedTipPath, proofPath string,
	tipInfo, proofInfo os.FileInfo,
	genesisPin pqwire.ExperimentalGenesisPin,
	genesisCert pqwire.ExperimentalGenesisCertificate,
	council [][]byte,
	genesisRoster []pqwire.Validator,
	genesisAccounts []pqwire.ExperimentalAccount,
	genesisReport successDocument,
) int {
	refuse := func(reason string) int {
		fmt.Fprintln(stderr, "refused: "+reason)
		return 2
	}
	// The caller already Lstat'ed ALL files, refused symlink/hardlink
	// aliasing with genesis and each other, and rejected writable pins.
	// Recheck after opening to close replacement between Lstat and read.
	tipRaw, err := readBoundedFile(trustedTipPath, maxTrustedPinBytes, tipInfo)
	if err != nil {
		return refuse("operator-pinned final checkpoint unavailable or mutable")
	}
	proofRaw, err := readBoundedFile(proofPath, maxExecutedChainJSONBytes, proofInfo)
	if err != nil {
		return refuse("missing or oversized executed chain evidence")
	}
	var tip executedTipDocument
	var proof executedBlocksDocument
	if decodeStrictJSON(tipRaw, &tip) != nil ||
		decodeStrictJSON(proofRaw, &proof) != nil {
		return refuse("ambiguous, unknown, duplicated or invalid executed chain JSON")
	}
	if len(proof.Blocks) == 0 || len(proof.Blocks) > pqwire.MaxExperimentalChainBlocks ||
		tip.Height != uint64(len(proof.Blocks)) {
		// This CLI starts at the signed height-zero genesis, not a peer
		// selected checkpoint. For historical segments the operator must
		// first independently authenticate and pin their exact parent.
		return refuse("noncontiguous or unbounded V3-only heights")
	}
	network, err := parseHexDigest(tip.Network)
	if err != nil || network != genesisPin.Network {
		return refuse("terminal network differs from trusted genesis")
	}
	blockHash, err := parseHexDigest(tip.BlockHash)
	if err != nil || blockHash == ([32]byte{}) {
		return refuse("invalid independent final block hash")
	}
	rosterRoot, err := parseHexDigest(tip.ActiveRosterRoot)
	if err != nil || rosterRoot == ([32]byte{}) {
		return refuse("invalid independent final roster root")
	}
	stateRoot, err := parseHexDigest(tip.AccountRoot)
	if err != nil || stateRoot == ([32]byte{}) {
		return refuse("invalid independent executed state root")
	}
	expectedTip := pqwire.ExperimentalCheckpoint{
		Network: network, Height: tip.Height, BlockHash: blockHash,
		ActiveEpoch: tip.ActiveEpoch, ActiveRosterRoot: rosterRoot,
	}
	if err := pqwire.VerifyPinnedExperimentalV3OnlyChain(
		genesisCert, genesisPin, council, genesisRoster, genesisAccounts,
		proof.Blocks, expectedTip, stateRoot,
	); err != nil {
		// No partial success document, secret, peer-supplied root or
		// signature data appears on failure.
		return refuse("signed proposer, two-phase quorum, execution, roster or independent final pin mismatch")
	}
	report := executedChainSuccessDocument{
		successDocument:                   genesisReport,
		VerifiedTipHeight:                 expectedTip.Height,
		VerifiedTipBlockHash:              hex.EncodeToString(expectedTip.BlockHash[:]),
		VerifiedTipRosterRoot:             hex.EncodeToString(expectedTip.ActiveRosterRoot[:]),
		VerifiedTipStateRoot:              hex.EncodeToString(stateRoot[:]),
		VerifiedBlockCount:                len(proof.Blocks),
		ExecutedTransfersVerified:         true,
		PrevotePrecommitQCsVerified:       true,
		AuthorizedProposersVerified:       true,
		GenesisCouncilSignaturesVerified:  true,
		ExternalTipPinMatched:             true,
		ExecutedBFTFinalityVerified:       false,
		IndependentOperatorCustodyVerified:false,
		ProductionPostQuantumHTTPSVerified:false,
	}
	report.Protocol = "zephyr/v3/ML-DSA-65/experimental/verify-executed-chain-only"
	report.MainnetAuthorized = false
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if encoder.Encode(report) != nil {
		return refuse("executed chain report output failed")
	}
	return 0
}
