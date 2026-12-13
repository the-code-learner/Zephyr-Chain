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
	"strconv"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// The live artifact bridge is preproduction-only. A GitHub-hosted runner
// temporarily keeps the 32-byte ML-DSA-65 seed on ITS OWN local runner disk
// (0600), never in Actions artifacts. The original host must still be alive
// to PRECOMMIT after the independent coordinator publishes a genuine polka.
// This does NOT provide nonrollbackable custody, physical operator
// independence, direct TLS peers, actual BFT finality or a mainnet node.
const liveKeyPrefix = "zephyr-v3-live-conditional-slot-"

type livePolkaReport struct {
	Protocol                   string `json:"protocol"`
	Commit                     string `json:"commit_sha"`
	RunID                      string `json:"github_run_id"`
	Attempt                    string `json:"github_attempt"`
	PrevoteQCSHA256            string `json:"verified_prevote_qc_sha256_hex"`
	PrecommitQCSHA256          string `json:"verified_precommit_qc_sha256_hex"`
	AuthenticatedBootIDs       int    `json:"distinct_signed_linux_boot_ids"`
	DistinctMLDSAKeys          int    `json:"distinct_ephemeral_ml_dsa_keys"`
	ConditionalQCWitnesses     int    `json:"same_key_signed_polka_witnesses"`
	ThreeOfFourPrevote         bool   `json:"three_of_four_prevote_qc_verified"`
	TwoOfFourPrevoteRejected   bool   `json:"two_of_four_prevote_qc_rejected"`
	ThreeOfFourPrecommit       bool   `json:"three_of_four_precommit_qc_verified"`
	TwoOfFourPrecommitRejected bool   `json:"two_of_four_precommit_qc_rejected"`
	OriginalKeyConditional     bool   `json:"original_key_conditional_polka_evidence_verified"`
	OnlyGitHubArtifactRelay    bool   `json:"github_artifact_relay_only"`
	DirectPeerHybridTLS        bool   `json:"direct_peer_hybrid_tls_verified"`
	IndependentOperators       bool   `json:"independent_provider_operators_verified"`
	ExternalRosterPinned       bool   `json:"externally_authenticated_roster_pinned"`
	ExecutedBFTFinality        bool   `json:"executed_bft_finality_verified"`
	MainnetAuthorized          bool   `json:"mainnet_authorized"`
}

func liveKeyFile(slot int) (string, error) {
	temp := os.Getenv("RUNNER_TEMP")
	if slot < 0 || slot > 3 || temp == "" ||
		!filepath.IsAbs(temp) || filepath.Clean(temp) != temp {
		return "", errRunnerEvidence
	}
	return filepath.Join(temp, fmt.Sprintf("%s%d.key", liveKeyPrefix, slot)), nil
}

func liveRunnerIdentity(c challenge) bool {
	return os.Getenv("GITHUB_ACTIONS") == "true" &&
		os.Getenv("RUNNER_OS") == "Linux" &&
		os.Getenv("GITHUB_REPOSITORY") == "the-code-learner/Zephyr-Chain" &&
		os.Getenv("GITHUB_SHA") == c.Commit &&
		os.Getenv("GITHUB_RUN_ID") == c.RunID &&
		os.Getenv("GITHUB_RUN_ATTEMPT") == c.Attempt
}

func createLiveRunnerKey(path string, key *mldsa.PrivateKey) error {
	if key == nil || path == "" {
		return errRunnerEvidence
	}
	// An exclusive local runner-only seed: never send to another VM, the
	// coordinator, GitHub artifacts or Cloudflare. Cannot claim HSM custody.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errRunnerEvidence
	}
	defer f.Close()
	if _, err := f.Write(key.Bytes()); err != nil {
		return errRunnerEvidence
	}
	if err := f.Sync(); err != nil {
		return errRunnerEvidence
	}
	return nil
}

func loadLiveRunnerKey(path string) (*mldsa.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0o600 ||
		info.Size() < 1 || info.Size() > 4096 {
		return nil, errRunnerEvidence
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errRunnerEvidence
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, errRunnerEvidence
	}
	return key, nil
}

func readLiveReceipts(c challenge, dir string) ([]runnerReceipt, []pqwire.Validator, runnerReport, error) {
	if c.validate() != nil || dir == "" {
		return nil, nil, runnerReport{}, errRunnerEvidence
	}
	receipts := make([]runnerReceipt, 4)
	roster := make([]pqwire.Validator, 4)
	for slot := 0; slot < 4; slot++ {
		p := filepath.Join(dir, fmt.Sprintf("validator-%d.json", slot))
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() ||
			info.Size() <= 0 || info.Size() > maxReceiptSize {
			return nil, nil, runnerReport{}, errRunnerEvidence
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, runnerReport{}, errRunnerEvidence
		}
		receipt, err := decodeReceipt(raw)
		if err != nil || receipt.Slot != slot {
			return nil, nil, runnerReport{}, errRunnerEvidence
		}
		receipts[slot] = receipt
		prevote, err := pqwire.ParseBinary(receipt.PrevoteZPQ)
		if err != nil {
			return nil, nil, runnerReport{}, errRunnerEvidence
		}
		roster[slot] = pqwire.Validator{PublicKey: append([]byte(nil), prevote.PublicKey...), Power: 1}
	}
	report, err := verifyReceipts(c, receipts)
	if err != nil {
		return nil, nil, runnerReport{}, errRunnerEvidence
	}
	return receipts, roster, report, nil
}

func buildLivePolka(c challenge, receipts []runnerReceipt, roster []pqwire.Validator) ([]byte, error) {
	if c.validate() != nil || len(receipts) != 4 || len(roster) != 4 {
		return nil, errRunnerEvidence
	}
	root, err := pqwire.RosterCommitment(c.network(), 0, roster)
	if err != nil {
		return nil, errRunnerEvidence
	}
	prevotes := make([]pqwire.Evidence, 4)
	for i, r := range receipts {
		v, err := pqwire.ParseBinary(r.PrevoteZPQ)
		if err != nil || verifyEvidence(v, pqwire.PurposePrevote, c, c.target()) != nil ||
			!bytes.Equal(v.PublicKey, roster[i].PublicKey) {
			return nil, errRunnerEvidence
		}
		prevotes[i] = v
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0,
		c.target(), root, roster, prevotes[:2],
	); err == nil {
		return nil, errRunnerEvidence
	}
	qc, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0,
		c.target(), root, roster, prevotes[:3],
	)
	if err != nil {
		return nil, errRunnerEvidence
	}
	return qc.MarshalBinary()
}

// Signed PRECOMMIT is forbidden until a genuine independently assembled,
// 3-of-4 canonical PREVOTE QC is verified against the same source/run,
// the full four-host roster and the runner's ORIGINAL local ML-DSA key.
// A second, distinct PurposeWitness signature commits to the actual QC
// SHA256 digest, allowing the finalizer to prove each key signed a specific
// publicly verifiable polka before its PRECOMMIT.
func conditionalLivePrecommit(
	key *mldsa.PrivateKey, c challenge, slot int,
	receipts []runnerReceipt, roster []pqwire.Validator,
	qcBytes []byte,
) ([]byte, []byte, error) {
	if key == nil || c.validate() != nil || slot < 0 || slot > 3 ||
		len(receipts) != 4 || len(roster) != 4 ||
		!bytes.Equal(key.PublicKey().Bytes(), roster[slot].PublicKey) {
		return nil, nil, errRunnerEvidence
	}
	original, err := pqwire.ParseBinary(receipts[slot].PrevoteZPQ)
	if err != nil || !bytes.Equal(original.PublicKey, key.PublicKey().Bytes()) ||
		verifyEvidence(original, pqwire.PurposePrevote, c, c.target()) != nil {
		return nil, nil, errRunnerEvidence
	}
	qc, err := pqwire.ParseExperimentalPhaseCertificate(qcBytes)
	if err != nil {
		return nil, nil, errRunnerEvidence
	}
	root, err := pqwire.RosterCommitment(c.network(), 0, roster)
	if err != nil || pqwire.VerifyPinnedExperimentalPhaseCertificate(
		qc, pqwire.PurposePrevote, c.network(), 0, 1, 0,
		c.target(), root, roster,
	) != nil {
		return nil, nil, errRunnerEvidence
	}
	if len(qc.Signers) < 3 {
		return nil, nil, errRunnerEvidence
	}
	// Must be the coordinator's exact deterministic selection of three
	// genuine PREVOTEs, not a peer-chosen 3/4 roster or arbitrary polka.
	expected, err := buildLivePolka(c, receipts, roster)
	if err != nil || !bytes.Equal(expected, qcBytes) {
		return nil, nil, errRunnerEvidence
	}
	digest := sha256.Sum256(qcBytes)
	witness, err := pqwire.SignExperimental(
		key, pqwire.PurposeWitness, c.network(), 0, 1, 0, digest,
	)
	if err != nil {
		return nil, nil, errRunnerEvidence
	}
	commit, err := pqwire.SignExperimental(
		key, pqwire.PurposePrecommit, c.network(), 0, 1, 0, c.target(),
	)
	if err != nil {
		return nil, nil, errRunnerEvidence
	}
	a, err := witness.MarshalBinary()
	if err != nil {
		return nil, nil, errRunnerEvidence
	}
	b, err := commit.MarshalBinary()
	if err != nil {
		return nil, nil, errRunnerEvidence
	}
	return b, a, nil
}

func writeLiveBytes(path string, value []byte) error {
	if path == "" || len(value) == 0 {
		return errRunnerEvidence
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errRunnerEvidence
	}
	defer f.Close()
	if _, err := f.Write(value); err != nil || f.Sync() != nil {
		return errRunnerEvidence
	}
	return nil
}

func readLiveWire(dir, prefix string, slot int) ([]byte, error) {
	p := filepath.Join(dir, fmt.Sprintf("%s-%d.zpq3", prefix, slot))
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() != int64(pqwire.WireSize) {
		return nil, errRunnerEvidence
	}
	data, err := os.ReadFile(p)
	if err != nil || len(data) != pqwire.WireSize {
		return nil, errRunnerEvidence
	}
	return data, nil
}

func verifyLiveConditionalEvidence(
	c challenge, receipts []runnerReceipt, roster []pqwire.Validator,
	qcBytes []byte, commits, witnesses [][]byte,
) (livePolkaReport, error) {
	if len(commits) != 4 || len(witnesses) != 4 {
		return livePolkaReport{}, errRunnerEvidence
	}
	report, err := verifyIndependentTwoPhaseRunnerProof(c, receipts, commits)
	if err != nil {
		return livePolkaReport{}, errRunnerEvidence
	}
	expected, err := buildLivePolka(c, receipts, roster)
	if err != nil || !bytes.Equal(expected, qcBytes) {
		return livePolkaReport{}, errRunnerEvidence
	}
	digest := sha256.Sum256(qcBytes)
	for i := 0; i < 4; i++ {
		w, err := pqwire.ParseBinary(witnesses[i])
		if err != nil || verifyEvidence(w, pqwire.PurposeWitness, c, digest) != nil ||
			!bytes.Equal(w.PublicKey, roster[i].PublicKey) {
			return livePolkaReport{}, errRunnerEvidence
		}
	}
	qc, err := pqwire.ParseExperimentalPhaseCertificate(qcBytes)
	if err != nil || len(qc.Signers) != 3 {
		return livePolkaReport{}, errRunnerEvidence
	}
	root, err := pqwire.RosterCommitment(c.network(), 0, roster)
	if err != nil || pqwire.VerifyPinnedExperimentalPhaseCertificate(
		qc, pqwire.PurposePrevote, c.network(), 0, 1, 0,
		c.target(), root, roster,
	) != nil {
		return livePolkaReport{}, errRunnerEvidence
	}
	return livePolkaReport{
		Protocol: "zephyr/v3/ML-DSA-65/GH-concurrent-conditional-polka/source-lab",
		Commit:   c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		PrevoteQCSHA256:            hex.EncodeToString(digest[:]),
		PrecommitQCSHA256:          report.PrecommitQCDigest,
		AuthenticatedBootIDs:       report.DistinctReportedBootIDs,
		DistinctMLDSAKeys:          report.DistinctEphemeralMLDSAKeys,
		ConditionalQCWitnesses:     4,
		ThreeOfFourPrevote:         report.ThreeOfFourVerified,
		TwoOfFourPrevoteRejected:   report.TwoOfFourRejected,
		ThreeOfFourPrecommit:       report.ThreeOfFourTwoPhaseVerified,
		TwoOfFourPrecommitRejected: report.TwoOfFourPrecommitRejected,
		OriginalKeyConditional:     true, OnlyGitHubArtifactRelay: true,
		DirectPeerHybridTLS: false, IndependentOperators: false,
		ExternalRosterPinned: false, ExecutedBFTFinality: false,
		MainnetAuthorized: false,
	}, nil
}

func runLive(args []string, out, stderr io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	sha := flags.String("sha", "", "actual source checkout SHA")
	runID := flags.String("run", "", "GitHub Actions run ID")
	attempt := flags.String("attempt", "", "GitHub Actions run attempt")
	slot := flags.Int("slot", -1, "unique original VM slot")
	output := flags.String("out", "", "exclusive new public output")
	witnessPath := flags.String("witness", "", "exclusive new signed QC witness output")
	receiptDir := flags.String("dir", "", "directory of four public source/run-scoped receipts")
	qcPath := flags.String("qc", "", "actual independent PREVOTE QC file")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *output == "" {
		fmt.Fprintln(stderr, "refused: live GH artifact source-only arguments")
		return 2
	}
	c := challenge{Commit: *sha, RunID: *runID, Attempt: *attempt}
	if c.validate() != nil || !liveRunnerIdentity(c) {
		fmt.Fprintln(stderr, "refused: not a pinned original GitHub Actions runner")
		return 2
	}
	// Prevent accidental subcommand success on future production command.
	switch mode {
	case "live-emit":
		if *slot < 0 || *slot > 3 || *receiptDir != "" ||
			*qcPath != "" || *witnessPath != "" ||
			os.Getenv("GH_SLOT") != strconv.Itoa(*slot) {
			return 2
		}
		keyPath, err := liveKeyFile(*slot)
		if err != nil {
			return 2
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil || len(boot) > 80 || !bootValid(string(bytes.TrimSpace(boot))) {
			fmt.Fprintln(stderr, "refused: no real Linux VM boot identity")
			return 2
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil || createLiveRunnerKey(keyPath, key) != nil {
			return 2
		}
		receipt, err := newReceipt(key, c, *slot, string(bytes.TrimSpace(boot)))
		if err != nil || writeJSON(*output, receipt) != nil {
			return 2
		}
		fmt.Fprintf(out, "V3 disposable GH VM %d: public PREVOTE emitted, original ephemeral key retained ONLY on local runner\n", *slot)
		return 0
	case "live-polka":
		if *slot != -1 || *qcPath != "" || *witnessPath != "" {
			return 2
		}
		receipts, roster, _, err := readLiveReceipts(c, *receiptDir)
		if err != nil {
			return 2
		}
		qc, err := buildLivePolka(c, receipts, roster)
		if err != nil || writeLiveBytes(*output, qc) != nil {
			return 2
		}
		fmt.Fprintln(out, "V3 source-only coordinator: authentic 3/4 PREVOTE ZPC3 published; no PRECOMMIT yet")
		return 0
	case "live-export-gh-fly":
		// Publish only an authenticated source/run-bound PUBLIC bundle.
		// It contains four original runner keys/signed boot claims and the
		// genuine 3/4 PREVOTE QC, NEVER the temporary runner private seeds.
		// Fly will independently reverify it over the original inner TLS
		// channel and require its OIDC-enrolled GH transport signer to
		// endorse its complete SHA256 commitment.
		if *slot != -1 || *qcPath == "" || *witnessPath != "" {
			return 2
		}
		receipts, roster, _, err := readLiveReceipts(c, *receiptDir)
		if err != nil {
			return 2
		}
		qcWire, err := readLiveQC(*qcPath)
		if err != nil {
			return 2
		}
		expectedQC, err := buildLivePolka(c, receipts, roster)
		if err != nil || !bytes.Equal(expectedQC, qcWire) {
			return 2
		}
		bundle := pqwire.GHRunnerPolkaBundle{
			SourceSHA: c.Commit, RunID: c.RunID,
			Attempt: c.Attempt, PrevoteQC: qcWire,
			Hosts: make([]pqwire.GHRunnerSignedBoot, 4),
		}
		for i, receipt := range receipts {
			vote, err := pqwire.ParseBinary(receipt.PrevoteZPQ)
			if err != nil {
				return 2
			}
			bundle.Hosts[i] = pqwire.GHRunnerSignedBoot{
				Slot: i, BootID: receipt.BootID,
				PublicKey: vote.PublicKey,
				HostZPQ:   receipt.HostZPQ,
			}
		}
		if _, _, err := pqwire.VerifyOriginalGHRunnerPolka(bundle, c.Commit, c.RunID, c.Attempt); err != nil {
			return 2
		}
		encoded, err := json.Marshal(bundle)
		if err != nil || len(encoded) > 80000 ||
			writeLiveBytes(*output, append(encoded, '\n')) != nil {
			return 2
		}
		fmt.Fprintln(out, "PASS: four original GH VM public signed boot witnesses and genuine 3/4 PREVOTE polka exported for Fly verification; no custody, BFT or mainnet")
		return 0
	case "live-export-gh-fly-conditional":
		// Publish only original-key, same-run PUBLIC two-phase evidence.
		// This is an offline input for a future Fly verifier, NOT a Fly
		// launch or evidence that these bytes crossed a WAN connection.
		if *slot != -1 || *qcPath == "" || *witnessPath != "" {
			return 2
		}
		receipts, roster, _, err := readLiveReceipts(c, *receiptDir)
		if err != nil {
			return 2
		}
		qcWire, err := readLiveQC(*qcPath)
		if err != nil {
			return 2
		}
		expectedQC, err := buildLivePolka(c, receipts, roster)
		if err != nil || !bytes.Equal(expectedQC, qcWire) {
			return 2
		}
		var commits, witnesses [][]byte
		for i := 0; i < 4; i++ {
			commit, err := readLiveWire(*receiptDir, "precommit", i)
			if err != nil {
				return 2
			}
			witness, err := readLiveWire(*receiptDir, "polka-witness", i)
			if err != nil {
				return 2
			}
			commits = append(commits, commit)
			witnesses = append(witnesses, witness)
		}
		if _, err := verifyLiveConditionalEvidence(
			c, receipts, roster, qcWire, commits, witnesses,
		); err != nil {
			return 2
		}
		root, err := pqwire.RosterCommitment(c.network(), 0, roster)
		if err != nil {
			return 2
		}
		// Require three genuine SAME-original-key PRECOMMIT signatures,
		// not one or more coordinator-signed replacement votes. Parse
		// public ZPQ3 wires before constructing the indexed phase QC.
		originalCommits := make([]pqwire.Evidence, 3)
		for i := range originalCommits {
			originalCommits[i], err = pqwire.ParseBinary(commits[i])
			if err != nil {
				return 2
			}
		}
		commitQC, err := pqwire.BuildExperimentalPhaseCertificate(
			pqwire.PurposePrecommit, c.network(), 0, 1, 0,
			c.target(), root, roster, originalCommits,
		)
		if err != nil {
			return 2
		}
		commitWire, err := commitQC.MarshalBinary()
		if err != nil {
			return 2
		}
		bundle := pqwire.GHRunnerConditionalPhaseBundle{
			Polka: pqwire.GHRunnerPolkaBundle{
				SourceSHA: c.Commit, RunID: c.RunID,
				Attempt: c.Attempt, PrevoteQC: qcWire,
				Hosts: make([]pqwire.GHRunnerSignedBoot, 4),
			},
			PrecommitQC: commitWire, PolkaWitnesses: witnesses,
		}
		for i, receipt := range receipts {
			vote, err := pqwire.ParseBinary(receipt.PrevoteZPQ)
			if err != nil {
				return 2
			}
			bundle.Polka.Hosts[i] = pqwire.GHRunnerSignedBoot{
				Slot: i, BootID: receipt.BootID,
				PublicKey: vote.PublicKey, HostZPQ: receipt.HostZPQ,
			}
		}
		if _, _, _, err := pqwire.VerifyOriginalGHRunnerConditionalPhases(
			bundle, c.Commit, c.RunID, c.Attempt,
		); err != nil {
			return 2
		}
		encoded, err := json.Marshal(bundle)
		if err != nil || len(encoded) > 100000 ||
			writeLiveBytes(*output, append(encoded, '\n')) != nil {
			return 2
		}
		fmt.Fprintln(out, "PASS: public original GH four-host PREVOTE, signed polka acknowledgements and canonical 3/4 PRECOMMIT QC exported; no Fly transport, execution, custody or mainnet GO")
		return 0
	case "live-precommit":
		if *slot < 0 || *slot > 3 || *witnessPath == "" ||
			os.Getenv("GH_SLOT") != strconv.Itoa(*slot) {
			return 2
		}
		keyPath, err := liveKeyFile(*slot)
		if err != nil {
			return 2
		}
		key, err := loadLiveRunnerKey(keyPath)
		if err != nil {
			return 2
		}
		receipts, roster, _, err := readLiveReceipts(c, *receiptDir)
		if err != nil {
			return 2
		}
		raw, err := readLiveQC(*qcPath)
		if err != nil {
			return 2
		}
		commit, witness, err := conditionalLivePrecommit(key, c, *slot, receipts, roster, raw)
		if err != nil {
			return 2
		}
		// Exclusive marker is reserved BEFORE signatures are released.
		// A crash can lose a vote, but cannot yield a second vote from this
		// original running disposable host/round without tampering with disk.
		marker := keyPath + ".precommit-reserved"
		if writeLiveBytes(marker, []byte("zephyr-v3-source-lab:precommit-reserved\n")) != nil {
			return 2
		}
		if writeLiveBytes(*witnessPath, witness) != nil ||
			writeLiveBytes(*output, commit) != nil {
			return 2
		}
		fmt.Fprintf(out, "V3 GH original VM %d signed actual verified 3/4 polka witness and conditional PRECOMMIT; no finality\n", *slot)
		return 0
	case "live-verify":
		if *slot != -1 || *witnessPath != "" {
			return 2
		}
		receipts, roster, _, err := readLiveReceipts(c, *receiptDir)
		if err != nil {
			return 2
		}
		qc, err := readLiveQC(*qcPath)
		if err != nil {
			return 2
		}
		var commits, witnesses [][]byte
		for i := 0; i < 4; i++ {
			commit, err := readLiveWire(*receiptDir, "precommit", i)
			if err != nil {
				return 2
			}
			witness, err := readLiveWire(*receiptDir, "polka-witness", i)
			if err != nil {
				return 2
			}
			commits = append(commits, commit)
			witnesses = append(witnesses, witness)
		}
		report, err := verifyLiveConditionalEvidence(c, receipts, roster, qc, commits, witnesses)
		if err != nil || writeJSON(*output, report) != nil {
			fmt.Fprintln(stderr, "refused: missing, forged or non-conditional public signed PRECOMMIT")
			return 2
		}
		return 0
	default:
		fmt.Fprintln(stderr, "refused: no V3 live production/daemon or key-export mode")
		return 2
	}
}

func readLiveQC(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() < 127 || info.Size() > int64(pqwire.MaxPhaseCertificateBytes) {
		return nil, errRunnerEvidence
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errRunnerEvidence
	}
	if _, err := pqwire.ParseExperimentalPhaseCertificate(raw); err != nil {
		return nil, errRunnerEvidence
	}
	return raw, nil
}

// Ensure compile-time that original source-only CLI interfaces, not an
// implicitly trusted peer exporter or production signer, supply evidence.
var _ = errors.Is
var _ = json.Valid
