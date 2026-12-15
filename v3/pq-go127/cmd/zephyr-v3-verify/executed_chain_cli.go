package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"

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

// Decimal strings preserve all uint64 values in browser/JS wallet clients.
// A missing account has no balance or nonce fields, not an implied zero.
type verifiedAccountDocument struct {
	PublicKeySHA256 string `json:"public_key_sha256"`
	Exists          bool   `json:"exists"`
	Balance         string `json:"balance_atomic_units,omitempty"`
	Nonce           string `json:"nonce,omitempty"`
}

// These flags certify only read-only verification against operator-supplied
// trust pins. A PRECOMMIT QC without a live, safely locked BFT runtime is
// NOT real network finality, and neither pin file authenticates itself.
type executedChainSuccessDocument struct {
	successDocument
	VerifiedTipHeight                  uint64 `json:"verified_tip_height"`
	VerifiedTipBlockHash               string `json:"verified_tip_block_hash_hex"`
	VerifiedTipRosterRoot              string `json:"verified_tip_roster_root_hex"`
	VerifiedTipStateRoot               string `json:"verified_tip_state_root_hex"`
	VerifiedBlockCount                 int    `json:"verified_executed_block_count"`
	ExecutedTransfersVerified          bool   `json:"deterministic_transfer_execution_verified"`
	PrevotePrecommitQCsVerified        bool   `json:"prevote_precommit_quorums_verified"`
	AuthorizedProposersVerified        bool   `json:"scheduled_proposer_signatures_verified"`
	GenesisCouncilSignaturesVerified   bool   `json:"genesis_council_signatures_verified"`
	ExternalTipPinMatched              bool   `json:"external_tip_pin_matched"`
	ExecutedBFTFinalityVerified        bool   `json:"executed_bft_finality_verified"`
	IndependentOperatorCustodyVerified bool   `json:"independent_operator_custody_verified"`
	ProductionPostQuantumHTTPSVerified bool   `json:"production_post_quantum_https_verified"`

	VerifiedAccount  *verifiedAccountDocument  `json:"verified_account,omitempty"`
	VerifiedTransfer *verifiedTransferDocument `json:"verified_transfer,omitempty"`
	CompactAccount   *compactAccountDocument   `json:"derived_compact_account,omitempty"`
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
	accountKeyB64, transferHex, compactKeyB64 string,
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
	var account *verifiedAccountDocument
	var transfer *verifiedTransferDocument
	var compact *compactAccountDocument
	if compactKeyB64 != "" {
		key, err := decodePublicKey(compactKeyB64)
		if err != nil || base64.StdEncoding.EncodeToString(key) != compactKeyB64 {
			return refuse("noncanonical compact account key")
		}
		d, path, err := pqwire.DerivePinnedExperimentalV3OnlyCompactAccount(
			genesisCert, genesisPin, council, genesisRoster, genesisAccounts,
			proof.Blocks, expectedTip, stateRoot, key,
		)
		if err != nil {
			return refuse("cannot derive compact proof from complete independently pinned history")
		}
		compact, err = compactAccountReport(d, path, key)
		if err != nil {
			return refuse("invalid derived compact checkpoint")
		}
	} else if transferHex != "" {
		commitment, err := parseHexDigest(transferHex)
		if err != nil || commitment == ([32]byte{}) {
			return refuse("invalid independent transfer message commitment")
		}
		verified, err := pqwire.VerifyPinnedExperimentalV3OnlyTransfer(
			genesisCert, genesisPin, council, genesisRoster, genesisAccounts,
			proof.Blocks, expectedTip, stateRoot, commitment,
		)
		if err != nil {
			return refuse("complete independently pinned transfer history mismatch")
		}
		transfer = verifiedTransferReport(verified)
	} else if accountKeyB64 != "" {
		key, err := decodePublicKey(accountKeyB64)
		if err != nil || base64.StdEncoding.EncodeToString(key) != accountKeyB64 {
			return refuse("noncanonical ML-DSA-65 account key")
		}
		verified, err := pqwire.VerifyPinnedExperimentalV3OnlyAccount(
			genesisCert, genesisPin, council, genesisRoster, genesisAccounts,
			proof.Blocks, expectedTip, stateRoot, key,
		)
		if err != nil {
			return refuse("account key or complete independently pinned executed proof mismatch")
		}
		digest := sha256.Sum256(key)
		account = &verifiedAccountDocument{PublicKeySHA256: hex.EncodeToString(digest[:]), Exists: verified.Exists}
		if verified.Exists {
			account.Balance = strconv.FormatUint(verified.Balance, 10)
			account.Nonce = strconv.FormatUint(verified.Nonce, 10)
		}
	} else if err := pqwire.VerifyPinnedExperimentalV3OnlyChain(
		genesisCert, genesisPin, council, genesisRoster, genesisAccounts,
		proof.Blocks, expectedTip, stateRoot,
	); err != nil {
		// No partial success document, secret, peer-supplied root or
		// signature data appears on failure.
		return refuse("signed proposer, two-phase quorum, execution, roster or independent final pin mismatch")
	}
	report := executedChainSuccessDocument{
		successDocument:                    genesisReport,
		VerifiedTipHeight:                  expectedTip.Height,
		VerifiedTipBlockHash:               hex.EncodeToString(expectedTip.BlockHash[:]),
		VerifiedTipRosterRoot:              hex.EncodeToString(expectedTip.ActiveRosterRoot[:]),
		VerifiedTipStateRoot:               hex.EncodeToString(stateRoot[:]),
		VerifiedBlockCount:                 len(proof.Blocks),
		ExecutedTransfersVerified:          true,
		PrevotePrecommitQCsVerified:        true,
		AuthorizedProposersVerified:        true,
		GenesisCouncilSignaturesVerified:   true,
		ExternalTipPinMatched:              true,
		ExecutedBFTFinalityVerified:        false,
		IndependentOperatorCustodyVerified: false,
		ProductionPostQuantumHTTPSVerified: false,
	}
	report.VerifiedAccount = account
	report.VerifiedTransfer = transfer
	report.CompactAccount = compact
	report.Protocol = "zephyr/v3/ML-DSA-65/experimental/verify-executed-chain-only"
	report.MainnetAuthorized = false
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if encoder.Encode(report) != nil {
		return refuse("executed chain report output failed")
	}
	return 0
}
