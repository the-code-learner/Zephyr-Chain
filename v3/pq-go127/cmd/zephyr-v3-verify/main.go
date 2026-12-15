// zephyr-v3-verify is a deliberately READ-ONLY, offline FIPS204 genesis
// verifier. It never signs, serves peers, mints, imports V2 state or starts
// a blockchain. Successful verification DOES NOT authorize mainnet.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const (
	maxTrustedPinBytes       = 4096
	maxGenesisInventoryBytes = 16 << 20
	maxJSONNesting           = 32
)

var errV3OnlyPreflight = errors.New("V3-only read-only genesis verification refused")

type pinDocument struct {
	ChainID              string `json:"chain_id_hex"`
	Network              string `json:"network_hex"`
	ManifestCommitment   string `json:"manifest_commitment_hex"`
	AuthorityCouncilRoot string `json:"authority_council_root_hex"`
	ReleaseDigest        string `json:"release_digest_hex"`
	ProtocolPolicyDigest string `json:"protocol_policy_digest_hex"`
}

type accountDocument struct {
	PublicKey string `json:"public_key_b64"`
	Balance   uint64 `json:"balance"`
	Nonce     uint64 `json:"nonce"`
}

type validatorDocument struct {
	PublicKey string `json:"public_key_b64"`
	Power     uint64 `json:"power"`
}

type inventoryDocument struct {
	Authorities []string            `json:"authorities_b64"`
	Validators  []validatorDocument `json:"validators"`
	Accounts    []accountDocument   `json:"accounts"`
}

type successDocument struct {
	Protocol          string `json:"protocol"`
	GenesisHeight     uint64 `json:"genesis_height"`
	ChainID           string `json:"chain_id_hex"`
	Network           string `json:"network_hex"`
	GenesisBlockHash  string `json:"genesis_block_hash_hex"`
	ValidatorRoot     string `json:"validator_root_hex"`
	AccountRoot       string `json:"account_root_hex"`
	MainnetAuthorized bool   `json:"mainnet_authorized"`
}

// Equivocation output carries NO slashing, finality or activation authority.
// A valid pair implicates the software key in one signature slot only.
type equivocationSuccessDocument struct {
	successDocument
	EquivocationVerified bool   `json:"equivocation_evidence_verified"`
	EquivocationPurpose  string `json:"equivocation_purpose"`
	EquivocationRound    uint64 `json:"equivocation_round"`
	ValidatorPublicKey   string `json:"validator_public_key_b64"`
	SlashingAuthorized   bool   `json:"slashing_authorized"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// This CLI has no network listener, no signer private-key ingestion, no
// V2 compatibility flag, no activation command and no authenticated pin
// distribution. Pin trust is wholly an external operator precondition.
func run(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("zephyr-v3-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pinPath := flags.String("trusted-pin", "", "operator-provisioned separately authenticated V3 pin JSON")
	inventoryPath := flags.String("inventory", "", "untrusted V3 public account, validator and council JSON")
	proofPath := flags.String("certificate", "", "untrusted canonical binary ZGC3 authority certificate")
	equivocationPath := flags.String("equivocation-proof", "", "optional untrusted binary ZEV3 same-round proof for first V3 genesis height")
	trustedTipPath := flags.String("trusted-tip", "", "optional separately authenticated immutable terminal checkpoint and executed state root JSON")
	executedProofPath := flags.String("executed-chain", "", "optional untrusted full signed proposer/PREVOTE/PRECOMMIT multi-height executed transfer JSON")
	accountKeyArg := flags.String("account-key-b64", "", "optional exact canonical ML-DSA-65 public account key; requires executed chain and independent tip")
	transferArg := flags.String("transfer-commitment-hex", "", "optional exact signed-transfer message commitment; requires executed chain and independent tip")
	compactArg := flags.String("compact-account-key-b64", "", "research-only derived compact checkpoint and inclusion path; requires full executed chain and independent tip")
	purposeArg := flags.String("equivocation-purpose", "", "expected exact proposal, prevote or precommit role")
	roundArg := flags.String("equivocation-round", "", "expected canonical decimal signing round, required with ZEV3")
	parseErr := flags.Parse(args)
	accountKeySpecified, transferSpecified, compactSpecified := false, false, false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "account-key-b64" {
			accountKeySpecified = true
		}
		if f.Name == "transfer-commitment-hex" {
			transferSpecified = true
		}
		if f.Name == "compact-account-key-b64" {
			compactSpecified = true
		}
	})
	if parseErr != nil || flags.NArg() != 0 ||
		*pinPath == "" || *inventoryPath == "" || *proofPath == "" ||
		(*equivocationPath == "" && (*purposeArg != "" || *roundArg != "")) ||
		(*equivocationPath != "" && (*purposeArg == "" || *roundArg == "")) ||
		(*trustedTipPath == "") != (*executedProofPath == "") ||
		(*executedProofPath != "" && *equivocationPath != "") ||
		(accountKeySpecified && (*accountKeyArg == "" || *executedProofPath == "")) ||
		(transferSpecified && (*transferArg == "" || *executedProofPath == "" || accountKeySpecified)) ||
		(compactSpecified && (*compactArg == "" || *executedProofPath == "" || accountKeySpecified || transferSpecified)) {
		fmt.Fprintln(stderr, "refused: trusted genesis files and complete optional ZEV3 pin arguments required")
		return 2
	}
	// In particular no single peer-supplied artifact can supply both the
	// expected commitment and its own authority proof.
	paths := []string{*pinPath, *inventoryPath, *proofPath}
	if *equivocationPath != "" {
		paths = append(paths, *equivocationPath)
	}
	if *executedProofPath != "" {
		paths = append(paths, *trustedTipPath, *executedProofPath)
	}
	infos := make([]os.FileInfo, 0, len(paths))
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			fmt.Fprintln(stderr, "refused: missing, symlinked or nonregular proof/pin file")
			return 2
		}
		infos = append(infos, info)
	}
	for i := range infos {
		for j := i + 1; j < len(infos); j++ {
			if os.SameFile(infos[i], infos[j]) {
				fmt.Fprintln(stderr, "refused: trusted pin must not alias an untrusted proof or inventory")
				return 2
			}
		}
	}
	// The separate trusted pin is not automatically trusted because it is a
	// local file. At least refuse obvious group/world-writable pin files.
	if infos[0].Mode().Perm()&0o022 != 0 ||
		(*executedProofPath != "" && infos[3].Mode().Perm()&0o022 != 0) {
		fmt.Fprintln(stderr, "refused: trusted pin file is writable by other users")
		return 2
	}
	pinRaw, err := readBoundedFile(*pinPath, maxTrustedPinBytes, infos[0])
	if err != nil {
		fmt.Fprintln(stderr, "refused: untrusted or oversized pin")
		return 2
	}
	inventoryRaw, err := readBoundedFile(*inventoryPath, maxGenesisInventoryBytes, infos[1])
	if err != nil {
		fmt.Fprintln(stderr, "refused: oversized or missing genesis inventory")
		return 2
	}
	certRaw, err := readBoundedFile(*proofPath, pqwire.MaxExperimentalGenesisCertificateBytes, infos[2])
	if err != nil {
		fmt.Fprintln(stderr, "refused: oversized or missing signed genesis certificate")
		return 2
	}
	var pinDoc pinDocument
	var inventory inventoryDocument
	if decodeStrictJSON(pinRaw, &pinDoc) != nil ||
		decodeStrictJSON(inventoryRaw, &inventory) != nil {
		fmt.Fprintln(stderr, "refused: ambiguous, unknown or invalid JSON")
		return 2
	}
	pin, err := parsePin(pinDoc)
	if err != nil {
		fmt.Fprintln(stderr, "refused: malformed or unpinned V3-only trust root")
		return 2
	}
	if len(inventory.Authorities) < pqwire.MinExperimentalGenesisAuthorities ||
		len(inventory.Authorities) > pqwire.MaxExperimentalGenesisAuthorities ||
		len(inventory.Validators) == 0 || len(inventory.Validators) > pqwire.MaxQuorumValidators ||
		len(inventory.Accounts) == 0 || len(inventory.Accounts) > pqwire.MaxExperimentalAccounts {
		fmt.Fprintln(stderr, "refused: invalid or unbounded V3 genesis inventory")
		return 2
	}
	council := make([][]byte, len(inventory.Authorities))
	validators := make([]pqwire.Validator, len(inventory.Validators))
	accounts := make([]pqwire.ExperimentalAccount, len(inventory.Accounts))
	for i, raw := range inventory.Authorities {
		council[i], err = decodePublicKey(raw)
		if err != nil {
			fmt.Fprintln(stderr, "refused: invalid authority key")
			return 2
		}
	}
	for i, entry := range inventory.Validators {
		validators[i].PublicKey, err = decodePublicKey(entry.PublicKey)
		if err != nil {
			fmt.Fprintln(stderr, "refused: invalid ML-DSA validator identity")
			return 2
		}
		validators[i].Power = entry.Power
	}
	for i, entry := range inventory.Accounts {
		accounts[i].PublicKey, err = decodePublicKey(entry.PublicKey)
		if err != nil {
			fmt.Fprintln(stderr, "refused: invalid ML-DSA account identity")
			return 2
		}
		accounts[i].Balance = entry.Balance
		accounts[i].Nonce = entry.Nonce
	}
	cert, err := pqwire.ParseExperimentalGenesisCertificate(certRaw)
	if err != nil {
		fmt.Fprintln(stderr, "refused: noncanonical ZGC3; V2 and other suites are not accepted")
		return 2
	}
	genesis, root, err := pqwire.VerifyPinnedExperimentalGenesis(
		cert, pin, council, validators, accounts,
	)
	if err != nil {
		fmt.Fprintln(stderr, "refused: V3 genesis council, signed state or independent pin verification failed")
		return 2
	}
	report := successDocument{
		Protocol:          "zephyr/v3/ML-DSA-65/experimental/verify-only",
		GenesisHeight:     genesis.Height,
		ChainID:           hex.EncodeToString(pin.ChainID[:]),
		Network:           hex.EncodeToString(genesis.Network[:]),
		GenesisBlockHash:  hex.EncodeToString(genesis.BlockHash[:]),
		ValidatorRoot:     hex.EncodeToString(genesis.ActiveRosterRoot[:]),
		AccountRoot:       hex.EncodeToString(root[:]),
		MainnetAuthorized: false,
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if *executedProofPath != "" {
		return runExecutedChain(
			out, stderr, *trustedTipPath, *executedProofPath,
			infos[3], infos[4], pin, cert, council, validators, accounts, report, *accountKeyArg, *transferArg, *compactArg,
		)
	}
	if *equivocationPath != "" {
		// Reuse the ALREADY independently authenticated genesis council,
		// exact first-height roster and state. No peer can provide its own
		// trust anchor for a hostile ZEV3 evidence file.
		var expectedPurpose pqwire.Purpose
		switch *purposeArg {
		case "proposal":
			expectedPurpose = pqwire.PurposeProposal
		case "prevote":
			expectedPurpose = pqwire.PurposePrevote
		case "precommit":
			expectedPurpose = pqwire.PurposePrecommit
		default:
			fmt.Fprintln(stderr, "refused: unrecognized V3 same-slot equivocation purpose")
			return 2
		}
		round, err := strconv.ParseUint(*roundArg, 10, 64)
		if err != nil || strconv.FormatUint(round, 10) != *roundArg || genesis.Height != 0 {
			fmt.Fprintln(stderr, "refused: noncanonical round or non-genesis parent")
			return 2
		}
		evidenceRaw, err := readBoundedFile(*equivocationPath, pqwire.ExperimentalEquivocationWireSize, infos[3])
		if err != nil {
			fmt.Fprintln(stderr, "refused: missing, swapped or oversized ZEV3 file")
			return 2
		}
		evidence, err := pqwire.ParseExperimentalEquivocationProof(evidenceRaw)
		if err != nil || pqwire.VerifyPinnedExperimentalEquivocationProof(
			evidence, expectedPurpose, genesis.Network, genesis.ActiveEpoch,
			genesis.Height+1, round, genesis.ActiveRosterRoot, validators,
		) != nil {
			fmt.Fprintln(stderr, "refused: forged or non-genesis-roster equivocation evidence")
			return 2
		}
		// The operator's independent root authorizes committee membership,
		// NOT that either signed target is executable or slashable.
		reportEvidence := equivocationSuccessDocument{
			successDocument:      report,
			EquivocationVerified: true,
			EquivocationPurpose:  *purposeArg,
			EquivocationRound:    round,
			ValidatorPublicKey:   base64.StdEncoding.EncodeToString(evidence.First.PublicKey),
			SlashingAuthorized:   false,
		}
		if encoder.Encode(reportEvidence) != nil {
			fmt.Fprintln(stderr, "refused: ZEV3 report output failed")
			return 2
		}
		return 0
	}
	if encoder.Encode(report) != nil {
		fmt.Fprintln(stderr, "refused: genesis report output failed")
		return 2
	}
	return 0
}

func readBoundedFile(path string, limit int, expected os.FileInfo) ([]byte, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, errV3OnlyPreflight
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		!os.SameFile(info, expected) || info.Size() < 0 ||
		info.Size() > int64(limit) {
		return nil, errV3OnlyPreflight
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit || len(raw) == 0 {
		return nil, errV3OnlyPreflight
	}
	// Fail closed if a path was swapped while reading a differently
	// provisioned pin or proof; this is NOT an antirollback trust store.
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) {
		return nil, errV3OnlyPreflight
	}
	return raw, nil
}

func decodePublicKey(value string) ([]byte, error) {
	// Exact length avoids large allocations in base64.DecodeString
	// before verifying FIPS204 public-key integrity.
	if len(value) != base64.StdEncoding.EncodedLen(pqwire.PublicKeySize) {
		return nil, errV3OnlyPreflight
	}
	bytes, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(bytes) != pqwire.PublicKeySize {
		return nil, errV3OnlyPreflight
	}
	return bytes, nil
}

func parseHexDigest(value string) ([32]byte, error) {
	var result [32]byte
	if len(value) != 64 || strings.ToLower(value) != value {
		return result, errV3OnlyPreflight
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return result, errV3OnlyPreflight
	}
	copy(result[:], decoded)
	return result, nil
}

func parsePin(input pinDocument) (pqwire.ExperimentalGenesisPin, error) {
	var pin pqwire.ExperimentalGenesisPin
	parts := []struct {
		raw    string
		target *[32]byte
	}{
		{input.ChainID, &pin.ChainID},
		{input.Network, &pin.Network},
		{input.ManifestCommitment, &pin.ManifestCommitment},
		{input.AuthorityCouncilRoot, &pin.AuthorityCouncilRoot},
		{input.ReleaseDigest, &pin.ReleaseDigest},
		{input.ProtocolPolicyDigest, &pin.ProtocolPolicyDigest},
	}
	for _, part := range parts {
		hash, err := parseHexDigest(part.raw)
		if err != nil || hash == ([32]byte{}) {
			return pqwire.ExperimentalGenesisPin{}, errV3OnlyPreflight
		}
		*part.target = hash
	}
	return pin, nil
}

// decodeStrictJSON refuses unknown and duplicate object names at ALL
// depths, malformed UTF-8/JSON and trailing values. A maliciously
// ambiguous inventory must not be interpreted differently by operators
// and protocol-verifying code.
func decodeStrictJSON(raw []byte, target any) error {
	if !utf8.Valid(raw) || !json.Valid(raw) || rejectDuplicateJSONKeys(raw) != nil {
		return errV3OnlyPreflight
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errV3OnlyPreflight
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errV3OnlyPreflight
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > maxJSONNesting {
			return errV3OnlyPreflight
		}
		token, err := decoder.Token()
		if err != nil {
			return errV3OnlyPreflight
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := make(map[string]struct{})
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return errV3OnlyPreflight
				}
				name, ok := token.(string)
				if !ok {
					return errV3OnlyPreflight
				}
				if _, exists := keys[name]; exists {
					return errV3OnlyPreflight
				}
				keys[name] = struct{}{}
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return errV3OnlyPreflight
			}
		case '[':
			for decoder.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return errV3OnlyPreflight
			}
		default:
			return errV3OnlyPreflight
		}
		return nil
	}
	if walk(0) != nil {
		return errV3OnlyPreflight
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errV3OnlyPreflight
	}
	return nil
}
