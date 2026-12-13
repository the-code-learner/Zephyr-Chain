// zephyr-v3-runner-evidence is a non-production GitHub Actions experiment.
// Four separate runner VM jobs mint their OWN throwaway ML-DSA-65 private
// keys, sign one common PREVOTE challenge and a machine-boot receipt, then
// publish ONLY signatures and public data through GitHub Actions artifacts.
//
// No live WAN peers, hybrid TLS handshake, BFT runtime, authenticated
// genesis/roster, multi-provider operators, custody or mainnet activation.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

var errRunnerEvidence = errors.New("V3 distinct-runner source-only evidence refused")
var bootPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

const maxReceiptSize = 32 << 10

type challenge struct {
	Commit  string
	RunID   string
	Attempt string
}

type runnerReceipt struct {
	Slot       int    `json:"slot"`
	Commit     string `json:"commit_sha"`
	RunID      string `json:"github_run_id"`
	Attempt    string `json:"github_attempt"`
	BootID     string `json:"linux_boot_id"`
	PrevoteZPQ []byte `json:"prevote_zpq3_b64"`
	HostZPQ    []byte `json:"host_witness_zpq3_b64"`
	Production bool   `json:"production"`
}

type checkedRunner struct {
	boot string
	key  []byte
	vote pqwire.Evidence
}

type runnerReport struct {
	Protocol                    string   `json:"protocol"`
	Commit                      string   `json:"commit_sha"`
	RunID                       string   `json:"github_run_id"`
	Attempt                     string   `json:"github_attempt"`
	GitHubRunnerJobs            int      `json:"github_runner_jobs"`
	DistinctReportedBootIDs     int      `json:"distinct_reported_linux_boot_ids"`
	DistinctEphemeralMLDSAKeys  int      `json:"distinct_ephemeral_ml_dsa_keys"`
	QuorumRosterRoot            string   `json:"self_assembled_roster_root_hex"`
	PrevoteQCDigest             string   `json:"three_of_four_prevote_qc_sha256_hex"`
	PrecommitQCDigest           string   `json:"three_of_four_precommit_qc_sha256_hex,omitempty"`
	ThreeOfFourTwoPhaseVerified bool     `json:"three_of_four_two_phase_signatures_verified,omitempty"`
	TwoOfFourPrecommitRejected  bool     `json:"two_of_four_precommit_signatures_rejected,omitempty"`
	ReportedBootIDs             []string `json:"reported_boot_ids"`
	ThreeOfFourVerified         bool     `json:"three_of_four_real_prevote_signatures_verified"`
	TwoOfFourRejected           bool     `json:"two_of_four_prevote_signatures_rejected"`
	DirectPeerTLSVerified       bool     `json:"direct_peer_hybrid_tls_verified"`
	IndependentOperators        bool     `json:"independent_provider_operators_verified"`
	ExternalRosterPinned        bool     `json:"externally_authenticated_roster_pinned"`
	ExecutedBFTFinality         bool     `json:"executed_bft_finality_verified"`
	MainnetAuthorized           bool     `json:"mainnet_authorized"`
}

func (c challenge) validate() error {
	if len(c.Commit) != 40 || strings.ToLower(c.Commit) != c.Commit {
		return errRunnerEvidence
	}
	raw, err := hex.DecodeString(c.Commit)
	if err != nil || len(raw) != 20 {
		return errRunnerEvidence
	}
	for _, s := range []string{c.RunID, c.Attempt} {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
			return errRunnerEvidence
		}
	}
	return nil
}

func (c challenge) scopedDigest(domain string, suffix string) [32]byte {
	// All components have fixed or canonical numeric width. Delimiters
	// are explicit and domain-separated, never a peer-provided root pin.
	var raw bytes.Buffer
	raw.WriteString(domain)
	raw.WriteByte(0)
	for _, field := range []string{c.Commit, c.RunID, c.Attempt, suffix} {
		fmt.Fprintf(&raw, "%d:%s;", len(field), field)
	}
	return sha256.Sum256(raw.Bytes())
}

func (c challenge) network() [32]byte {
	return c.scopedDigest("zephyr/v3/ci/gh-runner-network/1", "")
}

func (c challenge) target() [32]byte {
	return c.scopedDigest("zephyr/v3/ci/gh-runner-prevote/1", "")
}

func (c challenge) hostTarget(slot int, boot string) [32]byte {
	return c.scopedDigest("zephyr/v3/ci/gh-runner-boot-receipt/1",
		fmt.Sprintf("%d:%s", slot, boot))
}

func bootValid(s string) bool {
	return bootPattern.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

func newReceipt(key *mldsa.PrivateKey, c challenge, slot int, bootID string) (runnerReceipt, error) {
	if key == nil || c.validate() != nil || slot < 0 || slot >= 4 || !bootValid(bootID) {
		return runnerReceipt{}, errRunnerEvidence
	}
	prevote, err := pqwire.SignExperimental(
		key, pqwire.PurposePrevote, c.network(), 0, 1, 0, c.target(),
	)
	if err != nil {
		return runnerReceipt{}, errRunnerEvidence
	}
	host, err := pqwire.SignExperimental(
		key, pqwire.PurposeWitness, c.network(), 0, 1, 0, c.hostTarget(slot, bootID),
	)
	if err != nil {
		return runnerReceipt{}, errRunnerEvidence
	}
	a, err := prevote.MarshalBinary()
	if err != nil {
		return runnerReceipt{}, errRunnerEvidence
	}
	b, err := host.MarshalBinary()
	if err != nil {
		return runnerReceipt{}, errRunnerEvidence
	}
	return runnerReceipt{
		Slot: slot, Commit: c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		BootID: bootID, PrevoteZPQ: a, HostZPQ: b, Production: false,
	}, nil
}

func verifyEvidence(e pqwire.Evidence, purpose pqwire.Purpose, c challenge, target [32]byte) error {
	if e.Purpose != purpose || e.Network != c.network() ||
		e.Epoch != 0 || e.Height != 1 || e.Round != 0 ||
		e.Target != target || e.VerifyCryptographic(c.network(), 0, purpose) != nil {
		return errRunnerEvidence
	}
	return nil
}

func verifyReceipts(c challenge, receipts []runnerReceipt) (runnerReport, error) {
	if c.validate() != nil || len(receipts) != 4 {
		return runnerReport{}, errRunnerEvidence
	}
	bootIDs := make(map[string]bool, 4)
	publicKeys := make(map[string]bool, 4)
	checked := make([]checkedRunner, 4)
	roster := make([]pqwire.Validator, 4)
	for _, r := range receipts {
		if r.Production || r.Slot < 0 || r.Slot >= 4 ||
			r.Commit != c.Commit || r.RunID != c.RunID ||
			r.Attempt != c.Attempt || !bootValid(r.BootID) ||
			bootIDs[r.BootID] || len(checked[r.Slot].key) != 0 {
			return runnerReport{}, errRunnerEvidence
		}
		if len(r.PrevoteZPQ) != pqwire.WireSize ||
			len(r.HostZPQ) != pqwire.WireSize {
			return runnerReport{}, errRunnerEvidence
		}
		prevote, err := pqwire.ParseBinary(r.PrevoteZPQ)
		if err != nil || verifyEvidence(prevote, pqwire.PurposePrevote, c, c.target()) != nil {
			return runnerReport{}, errRunnerEvidence
		}
		host, err := pqwire.ParseBinary(r.HostZPQ)
		if err != nil ||
			verifyEvidence(host, pqwire.PurposeWitness, c, c.hostTarget(r.Slot, r.BootID)) != nil ||
			!bytes.Equal(prevote.PublicKey, host.PublicKey) ||
			publicKeys[string(prevote.PublicKey)] {
			return runnerReport{}, errRunnerEvidence
		}
		bootIDs[r.BootID] = true
		publicKeys[string(prevote.PublicKey)] = true
		roster[r.Slot] = pqwire.Validator{
			PublicKey: append([]byte(nil), prevote.PublicKey...), Power: 1,
		}
		checked[r.Slot] = checkedRunner{
			boot: r.BootID, key: append([]byte(nil), prevote.PublicKey...), vote: prevote,
		}
	}
	root, err := pqwire.RosterCommitment(c.network(), 0, roster)
	if err != nil {
		return runnerReport{}, errRunnerEvidence
	}
	// Three independently emitted signed votes can form a real ZPC3
	// PREVOTE quorum, and no subset of only two can form a quorum.
	// This is *not* PRECOMMIT, protected signing, a QC-finalized block
	// or a safe full BFT runtime. Root is assembled from CI artifacts,
	// NOT independent trusted genesis.
	votes := []pqwire.Evidence{checked[0].vote, checked[1].vote, checked[2].vote}
	cert, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0, c.target(),
		root, roster, votes,
	)
	if err != nil {
		return runnerReport{}, errRunnerEvidence
	}
	wire, err := cert.MarshalBinary()
	if err != nil {
		return runnerReport{}, errRunnerEvidence
	}
	parsed, err := pqwire.ParseExperimentalPhaseCertificate(wire)
	if err != nil || pqwire.VerifyPinnedExperimentalPhaseCertificate(
		parsed, pqwire.PurposePrevote, c.network(), 0, 1, 0,
		c.target(), root, roster,
	) != nil {
		return runnerReport{}, errRunnerEvidence
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0, c.target(),
		root, roster, votes[:2],
	); err == nil {
		return runnerReport{}, errRunnerEvidence
	}
	qcHash := sha256.Sum256(wire)
	report := runnerReport{
		Protocol: "zephyr/v3/ML-DSA-65/source-only/github-multi-runner-prevote",
		Commit:   c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		GitHubRunnerJobs: 4, DistinctReportedBootIDs: len(bootIDs),
		DistinctEphemeralMLDSAKeys: len(publicKeys),
		QuorumRosterRoot:           hex.EncodeToString(root[:]),
		PrevoteQCDigest:            hex.EncodeToString(qcHash[:]),
		ReportedBootIDs:            []string{checked[0].boot, checked[1].boot, checked[2].boot, checked[3].boot},
		ThreeOfFourVerified:        true, TwoOfFourRejected: true,
		DirectPeerTLSVerified: false, IndependentOperators: false,
		ExternalRosterPinned: false, ExecutedBFTFinality: false,
		MainnetAuthorized: false,
	}
	return report, nil
}

func decodeReceipt(raw []byte) (runnerReceipt, error) {
	// Strict, bounded, flat JSON: no duplicate keys or unknown fields.
	if len(raw) == 0 || len(raw) > maxReceiptSize || !json.Valid(raw) {
		return runnerReceipt{}, errRunnerEvidence
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 8 {
		return runnerReceipt{}, errRunnerEvidence
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	token, err := scan.Token()
	if err != nil || token != json.Delim('{') {
		return runnerReceipt{}, errRunnerEvidence
	}
	seen := make(map[string]bool, len(fields))
	for scan.More() {
		t, err := scan.Token()
		if err != nil {
			return runnerReceipt{}, errRunnerEvidence
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return runnerReceipt{}, errRunnerEvidence
		}
		seen[k] = true
		var discard json.RawMessage
		if scan.Decode(&discard) != nil {
			return runnerReceipt{}, errRunnerEvidence
		}
	}
	if t, err := scan.Token(); err != nil || t != json.Delim('}') {
		return runnerReceipt{}, errRunnerEvidence
	}
	if _, err := scan.Token(); err != io.EOF {
		return runnerReceipt{}, errRunnerEvidence
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r runnerReceipt
	if err := dec.Decode(&r); err != nil {
		return runnerReceipt{}, errRunnerEvidence
	}
	return r, nil
}

func run(args []string, out, stderr io.Writer) int {
	if len(args) > 0 && strings.HasPrefix(args[0], "exec-") {
		return runExecutedLive(args, out, stderr)
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "live-") {
		return runLive(args, out, stderr)
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, "refused: specify emit or verify; no V3 activation")
		return 2
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	sha := flags.String("sha", "", "actual checkout/source SHA")
	runID := flags.String("run", "", "GitHub Actions run ID")
	attempt := flags.String("attempt", "", "GitHub Actions run attempt")
	slot := flags.Int("slot", -1, "unique GitHub matrix slot, emit only")
	path := flags.String("out", "", "output public-only JSON receipt or report")
	dir := flags.String("dir", "", "input directory of four public JSON receipts, verify only")
	phaseOut := flags.String("phase-out", "", "additional public-only signed PRECOMMIT ZPQ3 file, emit only")
	phaseDir := flags.String("phase-dir", "", "directory of four public PRECOMMIT files, verify only")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" {
		fmt.Fprintln(stderr, "refused: invalid explicit source/run/evidence arguments")
		return 2
	}
	c := challenge{Commit: *sha, RunID: *runID, Attempt: *attempt}
	if c.validate() != nil {
		fmt.Fprintln(stderr, "refused: invalid source SHA or noncanonical run identity")
		return 2
	}
	switch mode {
	case "emit":
		// Trust only GitHub-hosted CI env as a test precondition. None of
		// these env values constitutes independent hardware attestation.
		if *dir != "" || *phaseDir != "" || *slot < 0 || *slot > 3 ||
			os.Getenv("GITHUB_ACTIONS") != "true" ||
			os.Getenv("RUNNER_OS") != "Linux" ||
			os.Getenv("GITHUB_SHA") != c.Commit ||
			os.Getenv("GITHUB_RUN_ID") != c.RunID ||
			os.Getenv("GITHUB_RUN_ATTEMPT") != c.Attempt {
			fmt.Fprintln(stderr, "refused: not a matching Linux GitHub Actions runner")
			return 2
		}
		raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		boot := strings.TrimSpace(string(raw))
		if err != nil || len(raw) > 80 || !bootValid(boot) {
			fmt.Fprintln(stderr, "refused: no real Linux VM boot provenance")
			return 2
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			fmt.Fprintln(stderr, "refused: cannot create local ML-DSA key")
			return 2
		}
		receipt, err := newReceipt(key, c, *slot, boot)
		if err != nil || writeJSON(*path, receipt) != nil {
			fmt.Fprintln(stderr, "refused: cannot emit public-only signed CI receipt")
			return 2
		}
		if *phaseOut != "" && writeIndependentPrecommit(*phaseOut, key, c) != nil {
			fmt.Fprintln(stderr, "refused: cannot emit public-only signed PRECOMMIT phase")
			return 2
		}
		fmt.Fprintf(out, "V3 disposable GH runner slot %d signed public phase evidence; not finality\n", *slot)
		return 0
	case "verify":
		if *dir == "" || *slot != -1 || *phaseOut != "" {
			fmt.Fprintln(stderr, "refused: expected four separate public runner receipt paths")
			return 2
		}
		receipts := make([]runnerReceipt, 4)
		for i := 0; i < 4; i++ {
			// Fixed filenames only: refuse nested/caller-chosen paths,
			// symlinks, oversized files or duplicate matrix slots.
			file := filepath.Join(*dir, fmt.Sprintf("validator-%d.json", i))
			info, err := os.Lstat(file)
			if err != nil || !info.Mode().IsRegular() || info.Size() > maxReceiptSize {
				fmt.Fprintln(stderr, "refused: missing, symlinked or oversized GH runner receipt")
				return 2
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				fmt.Fprintln(stderr, "refused: unreadable independent runner receipt")
				return 2
			}
			receipts[i], err = decodeReceipt(raw)
			if err != nil || receipts[i].Slot != i {
				fmt.Fprintln(stderr, "refused: forged or ambiguous independent runner receipt")
				return 2
			}
		}
		report, err := verifyReceipts(c, receipts)
		if err == nil && *phaseDir != "" {
			var precommit [][]byte
			precommit, err = readIndependentPrecommit(*phaseDir)
			if err == nil {
				report, err = verifyIndependentTwoPhaseRunnerProof(c, receipts, precommit)
			}
		}
		if err != nil || writeJSON(*path, report) != nil {
			fmt.Fprintln(stderr, "refused: unproven host uniqueness, signed challenge or quorum")
			return 2
		}
		if json.NewEncoder(out).Encode(report) != nil {
			return 2
		}
		return 0
	default:
		fmt.Fprintln(stderr, "refused: no production/start/signer-server mode")
		return 2
	}
}

func writeJSON(path string, value any) error {
	if path == "" {
		return errRunnerEvidence
	}
	// No private-key serialization. GitHub artifacts contain public
	// receipts only. Keep file permissions restrictive on the runner.
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := json.NewEncoder(f).Encode(value); err != nil {
		return err
	}
	return f.Sync()
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
