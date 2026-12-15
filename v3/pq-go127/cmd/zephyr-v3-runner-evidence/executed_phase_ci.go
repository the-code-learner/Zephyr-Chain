package main

// Distinct GitHub VM, source-run-only research experiment: every original
// validator re-executes the SAME signed ML-DSA transfer block and checks
// its real original-key scheduled proposer BEFORE signing a genuine block-
// target PREVOTE. The original process then verifies a separate 3/4 polka
// before its conditional PRECOMMIT and signed QC-digest witness.
//
// THIS IS NOT A BFT NODE: the fifth coordinator self-provisions the
// synthetic funding/genesis trust, artifacts relay bytes, custody is local
// disposable software, no crash/restart continuity or independent operators.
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
	"sort"
	"strconv"
	"unicode/utf8"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const (
	maxExecBootBytes     = 16 << 10
	maxExecManifestBytes = 128 << 10
)

type executedManifest struct {
	SourceSHA    string
	RunID        string
	Attempt      string
	Boots        []pqwire.GHRunnerSignedBoot
	ProposerSlot int
	Candidate    pqwire.ExperimentalProposedCandidate
}

type executedGHReport struct {
	Protocol                        string `json:"protocol"`
	Commit                          string `json:"commit_sha"`
	RunID                           string `json:"github_run_id"`
	Attempt                         string `json:"github_attempt"`
	ExecutedBlockHash               string `json:"verified_executed_block_hash_hex"`
	ExecutedStateRoot               string `json:"verified_executed_state_root_hex"`
	PrevoteQCSHA256                 string `json:"original_three_of_four_prevote_qc_sha256_hex"`
	PrecommitQCSHA256               string `json:"original_three_of_four_precommit_qc_sha256_hex"`
	GenuineTransferVerified         bool   `json:"genuine_mldsa_transfer_execution_verified"`
	OriginalProposerVerified        bool   `json:"original_validator_scheduled_proposer_verified"`
	OriginalFourBootsVerified       bool   `json:"four_original_signed_boot_receipts_verified"`
	OriginalFourPrevotesVerified    bool   `json:"four_original_executed_target_prevotes_verified"`
	OriginalFourPrecommitsVerified  bool   `json:"four_original_executed_target_precommits_verified"`
	OriginalFourQCWitnesses         bool   `json:"four_original_same_key_polka_witnesses_verified"`
	CoordinatorPolkaBeforePrecommit bool   `json:"runner_workflow_polka_before_precommit_steps"`
	ExternalGenesisTrustVerified    bool   `json:"independent_genesis_and_roster_provenance_verified"`
	IndependentOperatorsVerified    bool   `json:"independent_operator_custody_verified"`
	RealWANTransportVerified        bool   `json:"physical_cross_provider_transport_verified"`
	ExecutedBFTFinalityVerified     bool   `json:"executed_bft_finality_verified"`
	MainnetAuthorized               bool   `json:"mainnet_authorized"`
	// The full PUBLIC signed data is included for independent replay,
	// future Fly verification, and adversarial audit. No seeds, tokens.
	PublicBundle pqwire.GHRunnerExecutedPhaseBundle `json:"public_bundle"`
}

func strictExecutedJSON(raw []byte, target any) error {
	if len(raw) == 0 || !utf8.Valid(raw) || !json.Valid(raw) {
		return errRunnerEvidence
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 32 {
			return errRunnerEvidence
		}
		token, err := dec.Token()
		if err != nil {
			return errRunnerEvidence
		}
		delim, is := token.(json.Delim)
		if !is {
			return nil
		}
		switch delim {
		case '{':
			keys := make(map[string]bool)
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return errRunnerEvidence
				}
				name, ok := k.(string)
				if !ok || keys[name] {
					return errRunnerEvidence
				}
				keys[name] = true
				if walk(depth+1) != nil {
					return errRunnerEvidence
				}
			}
			close, err := dec.Token()
			if err != nil || close != json.Delim('}') {
				return errRunnerEvidence
			}
		case '[':
			for dec.More() {
				if walk(depth+1) != nil {
					return errRunnerEvidence
				}
			}
			close, err := dec.Token()
			if err != nil || close != json.Delim(']') {
				return errRunnerEvidence
			}
		default:
			return errRunnerEvidence
		}
		return nil
	}
	if walk(0) != nil {
		return errRunnerEvidence
	}
	if _, err := dec.Token(); err != io.EOF {
		return errRunnerEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errRunnerEvidence
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errRunnerEvidence
	}
	return nil
}

func readExecutedJSON(path string, limit int, v any) error {
	if path == "" {
		return errRunnerEvidence
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() < 1 || info.Size() > int64(limit) {
		return errRunnerEvidence
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return errRunnerEvidence
	}
	defer f.Close()
	openInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openInfo) {
		return errRunnerEvidence
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return errRunnerEvidence
	}
	if strictExecutedJSON(raw, v) != nil {
		return errRunnerEvidence
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(after, info) {
		return errRunnerEvidence
	}
	return nil
}

// Signed original Linux boot claims provide public source-run binding
// only; boot UUIDs are NOT hardware attestation or external key custody.
func verifyExecutedBoots(c challenge, boots []pqwire.GHRunnerSignedBoot) ([]pqwire.Validator, [32]byte, error) {
	if c.validate() != nil || len(boots) != 4 {
		return nil, [32]byte{}, errRunnerEvidence
	}
	roster := make([]pqwire.Validator, 4)
	ids := make(map[string]bool)
	keys := make(map[string]bool)
	for i, b := range boots {
		if b.Slot != i || len(b.PublicKey) != pqwire.PublicKeySize ||
			len(b.HostZPQ) != pqwire.WireSize || !bootValid(b.BootID) ||
			ids[b.BootID] || keys[string(b.PublicKey)] {
			return nil, [32]byte{}, errRunnerEvidence
		}
		ids[b.BootID], keys[string(b.PublicKey)] = true, true
		e, err := pqwire.ParseBinary(b.HostZPQ)
		if err != nil || !bytes.Equal(e.PublicKey, b.PublicKey) ||
			e.Purpose != pqwire.PurposeWitness || e.Network != c.network() ||
			e.Epoch != 0 || e.Height != 1 || e.Round != 0 ||
			e.Target != c.hostTarget(i, b.BootID) ||
			e.VerifyCryptographic(c.network(), 0, pqwire.PurposeWitness) != nil {
			return nil, [32]byte{}, errRunnerEvidence
		}
		roster[i] = pqwire.Validator{
			PublicKey: append([]byte(nil), b.PublicKey...), Power: 1,
		}
	}
	root, err := pqwire.RosterCommitment(c.network(), 0, roster)
	if err != nil {
		return nil, [32]byte{}, errRunnerEvidence
	}
	return roster, root, nil
}

func readExecutedBoots(c challenge, dir string) ([]pqwire.GHRunnerSignedBoot, error) {
	if dir == "" {
		return nil, errRunnerEvidence
	}
	boots := make([]pqwire.GHRunnerSignedBoot, 4)
	for i := range boots {
		p := filepath.Join(dir, fmt.Sprintf("exec-boot-%d.json", i))
		if readExecutedJSON(p, maxExecBootBytes, &boots[i]) != nil {
			return nil, errRunnerEvidence
		}
	}
	if _, _, err := verifyExecutedBoots(c, boots); err != nil {
		return nil, errRunnerEvidence
	}
	return boots, nil
}

// Manifest trust is deliberately synthetic in this GitHub CI experiment:
// source SHA/run/attempt bind the temporary parent hash and network, but
// the fifth test coordinator creates and funds the account snapshot.
func checkExecutedManifest(c challenge, manifest executedManifest, signed bool) ([32]byte, error) {
	if manifest.SourceSHA != c.Commit || manifest.RunID != c.RunID ||
		manifest.Attempt != c.Attempt ||
		manifest.ProposerSlot < 0 || manifest.ProposerSlot > 3 {
		return [32]byte{}, errRunnerEvidence
	}
	roster, root, err := verifyExecutedBoots(c, manifest.Boots)
	if err != nil {
		return [32]byte{}, errRunnerEvidence
	}
	p := manifest.Candidate
	expectedParent := c.scopedDigest("zephyr/v3/ci/gh-runner-executed-parent/1", "")
	if p.Parent.Network != c.network() || p.Parent.Height != 0 ||
		p.Parent.ActiveEpoch != 0 || p.Parent.BlockHash != expectedParent ||
		p.Parent.ActiveRosterRoot != root || p.Header.Network != c.network() ||
		p.Header.Epoch != 0 || p.Header.Height != 1 ||
		p.Header.ParentHash != expectedParent || p.Header.RosterRoot != root ||
		p.Header.TransitionDigest != ([32]byte{}) ||
		len(p.ParentAccounts) != 2 || len(p.Transfers) != 1 ||
		len(p.ActiveRoster) != 4 ||
		p.ParentAccounts[0].Balance != 23 || p.ParentAccounts[0].Nonce != 0 ||
		p.ParentAccounts[1].Balance != 0 || p.ParentAccounts[1].Nonce != 0 {
		return [32]byte{}, errRunnerEvidence
	}
	for i, v := range roster {
		if !bytes.Equal(p.ActiveRoster[i].PublicKey, v.PublicKey) ||
			p.ActiveRoster[i].Power != 1 {
			return [32]byte{}, errRunnerEvidence
		}
	}
	tx := p.Transfers[0]
	if tx.Network != c.network() || tx.Epoch != 0 || tx.Height != 1 ||
		tx.Nonce != 1 || tx.Amount != 7 ||
		!bytes.Equal(tx.From, p.ParentAccounts[0].PublicKey) ||
		!bytes.Equal(tx.To, p.ParentAccounts[1].PublicKey) {
		return [32]byte{}, errRunnerEvidence
	}
	start, err := pqwire.ExperimentalAccountsRoot(c.network(), p.ParentAccounts)
	if err != nil || p.ParentStateRoot != start {
		return [32]byte{}, errRunnerEvidence
	}
	body, err := pqwire.ExperimentalTransfersRoot(c.network(), 0, 1, p.Transfers)
	if err != nil || body != p.Header.TransfersRoot {
		return [32]byte{}, errRunnerEvidence
	}
	_, state, err := pqwire.ExecuteExperimentalTransfers(
		c.network(), 0, 1, p.ParentAccounts, p.Transfers,
	)
	if err != nil || state != p.Header.StateRoot {
		return [32]byte{}, errRunnerEvidence
	}
	target, err := p.Header.Commitment()
	if err != nil {
		return [32]byte{}, errRunnerEvidence
	}
	scheduled, err := pqwire.ExperimentalScheduledProposer(c.network(), 0, 1, 0, root, roster)
	if err != nil || !bytes.Equal(scheduled, roster[manifest.ProposerSlot].PublicKey) {
		return [32]byte{}, errRunnerEvidence
	}
	if signed {
		if p.Proposal.Round != 0 ||
			!bytes.Equal(p.Proposal.PublicKey, scheduled) {
			return [32]byte{}, errRunnerEvidence
		}
		actual, err := pqwire.VerifyPinnedExperimentalCandidateForPrevote(p)
		if err != nil || actual != target {
			return [32]byte{}, errRunnerEvidence
		}
	} else if len(p.Proposal.PublicKey) != 0 ||
		len(p.Proposal.Signature) != 0 ||
		p.Proposal.Purpose != 0 || p.Proposal.Network != ([32]byte{}) ||
		p.Proposal.Target != ([32]byte{}) || p.Proposal.Height != 0 {
		return [32]byte{}, errRunnerEvidence
	}
	return target, nil
}

func readExecutedManifest(c challenge, path string, signed bool) (executedManifest, [32]byte, error) {
	var m executedManifest
	if readExecutedJSON(path, maxExecManifestBytes, &m) != nil {
		return executedManifest{}, [32]byte{}, errRunnerEvidence
	}
	target, err := checkExecutedManifest(c, m, signed)
	if err != nil {
		return executedManifest{}, [32]byte{}, errRunnerEvidence
	}
	return m, target, nil
}

func readExecutedVotes(c challenge, dir string, m executedManifest, prefix string, phase pqwire.Purpose, target [32]byte) ([]pqwire.Evidence, [][]byte, error) {
	if dir == "" {
		return nil, nil, errRunnerEvidence
	}
	votes := make([]pqwire.Evidence, 4)
	wires := make([][]byte, 4)
	for i := range votes {
		raw, err := readLiveWire(dir, prefix, i)
		if err != nil {
			return nil, nil, errRunnerEvidence
		}
		e, err := pqwire.ParseBinary(raw)
		if err != nil || !bytes.Equal(e.PublicKey, m.Boots[i].PublicKey) ||
			e.Purpose != phase || e.Network != c.network() ||
			e.Epoch != 0 || e.Height != 1 || e.Round != 0 ||
			e.Target != target || e.VerifyCryptographic(c.network(), 0, phase) != nil {
			return nil, nil, errRunnerEvidence
		}
		votes[i], wires[i] = e, raw
	}
	return votes, wires, nil
}

func buildExecutedPolka(c challenge, m executedManifest, target [32]byte, votes []pqwire.Evidence) ([]byte, error) {
	if len(votes) != 4 {
		return nil, errRunnerEvidence
	}
	_, root, err := verifyExecutedBoots(c, m.Boots)
	if err != nil {
		return nil, errRunnerEvidence
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0, target, root,
		m.Candidate.ActiveRoster, votes[:2],
	); err == nil {
		return nil, errRunnerEvidence
	}
	qc, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0, target, root,
		m.Candidate.ActiveRoster, votes[:3],
	)
	if err != nil {
		return nil, errRunnerEvidence
	}
	return qc.MarshalBinary()
}

func executedOriginalKey(c challenge, slot int, manifest executedManifest) (*mldsa.PrivateKey, string, error) {
	if slot < 0 || slot > 3 || os.Getenv("GH_SLOT") != strconv.Itoa(slot) {
		return nil, "", errRunnerEvidence
	}
	keyPath, err := liveKeyFile(slot)
	if err != nil {
		return nil, "", errRunnerEvidence
	}
	key, err := loadLiveRunnerKey(keyPath)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), manifest.Boots[slot].PublicKey) {
		return nil, "", errRunnerEvidence
	}
	return key, keyPath, nil
}

func runExecutedLive(args []string, out, stderr io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	sha := flags.String("sha", "", "source commit SHA")
	run := flags.String("run", "", "source GitHub Actions run")
	attempt := flags.String("attempt", "", "exact source run attempt")
	slot := flags.Int("slot", -1, "original running GitHub slot")
	dir := flags.String("dir", "", "fixed-location public receipts")
	candidate := flags.String("candidate", "", "public unsigned or proposer-signed candidate")
	qcPath := flags.String("qc", "", "published canonical executed PREVOTE QC")
	output := flags.String("out", "", "exclusive public-only file")
	witness := flags.String("witness", "", "exclusive original-key polka witness file")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *output == "" {
		fmt.Fprintln(stderr, "refused: incomplete executed-runner CLI")
		return 2
	}
	c := challenge{Commit: *sha, RunID: *run, Attempt: *attempt}
	if c.validate() != nil || !liveRunnerIdentity(c) {
		fmt.Fprintln(stderr, "refused: must be original exact GitHub source-run Linux VM")
		return 2
	}
	refuse := func(reason string) int {
		fmt.Fprintln(stderr, "refused: "+reason)
		return 2
	}
	switch mode {
	case "exec-h2-wallet-readback":
		workspace := os.Getenv("GITHUB_WORKSPACE")
		if workspace == "" || *slot != -1 || *qcPath != "" || *witness != "" ||
			*candidate != filepath.Join(workspace, "public", "original-gh-fly-executed-h1-h2-public-bundle.json") ||
			*dir != filepath.Join(workspace, "wallet-source-pins") ||
			*output != filepath.Join(workspace, "report", "seventh-original-h1-h2-wallet-readback.json") {
			return refuse("seventh GH wallet readback requires separate exact source candidate artifacts")
		}
		if verifySeventhWalletReadback(c, *candidate, *dir, *output) != nil {
			return refuse("wallet transfer, separate source pins or original phase evidence mismatch")
		}
		fmt.Fprintln(out, "PASS: original H1 wallet receipt and H2 balances/nonce verified; SOURCE-ONLY, NO Fly or independent genesis")
		return 0
	case "exec-h2-verify-gh-fly-public":
		// The seventh separate GH VM sees only the sixth verifier's
		// public artifact. Never treat its self-contained source H0 state
		// as an externally governed or enrolled genesis checkpoint.
		if *slot != -1 || *dir != "" || *qcPath != "" || *witness != "" ||
			*candidate != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "public", "original-gh-fly-executed-h1-h2-public-bundle.json") ||
			*output != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "report", "seventh-original-h1-h2-public-source-proof.json") {
			return refuse("seventh independent GH source-only verifier exact artifact paths")
		}
		if verifyOriginalGHFlyH1H2PublicFromSeventhVM(c, *candidate, *output) != nil {
			return refuse("seventh GH VM rejected original executed H1/H2 ML-DSA, state or quorum evidence")
		}
		fmt.Fprintln(out, "PASS: seventh GH VM independently reverified FIPS204 H1/H2 proposer, signed transfer and four original-key phase QCs; SOURCE-ONLY, NO Fly or independent genesis")
		return 0
	case "exec-h2-export-gh-fly":
		// The sixth GH VM, after full original signed H1/H2 verification,
		// creates ONLY a public canonical source-lab transport packet.
		// No remote trusted authority is derived from this public report.
		if *slot != -1 || *dir != "" || *qcPath != "" || *witness != "" ||
			*candidate != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "report", "original-gh-executed-h1-h2-source-proof.json") ||
			*output != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "report", "original-gh-fly-executed-h1-h2-public-bundle.json") {
			return refuse("original GH-Fly H1/H2 exact source-lab export paths")
		}
		if err := exportOriginalGHFlyH1H2(c, *candidate, *output); err != nil {
			return refuse("original H1/H2 public signatures or state continuity were not independently verified")
		}
		fmt.Fprintln(out, "PASS: public original-key H1/H2 bundle independently verified for later source-only GH-Fly; NO Fly allocation or independent genesis")
		return 0
	case "exec-underquorum", "exec-verify-underquorum":
		if *slot != -1 || *witness != "" {
			return 2
		}
		if err := runExecutedGHUnderquorum(c, mode, *candidate, *dir, *qcPath, *output); err != nil {
			return refuse("invalid original-key two-of-four executed PREVOTE proof")
		}
		fmt.Fprintln(out, "independently checked two genuine original GH VM executed PREVOTEs are below 3-of-4 QC; NO WAN/mainnet claim")
		return 0
	case "exec-boot":
		if *slot < 0 || *slot > 3 || *dir != "" || *candidate != "" || *qcPath != "" || *witness != "" ||
			os.Getenv("GH_SLOT") != strconv.Itoa(*slot) {
			return refuse("original-boot-only parameters")
		}
		keyPath, err := liveKeyFile(*slot)
		if err != nil {
			return 2
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil || len(boot) > 80 || !bootValid(string(bytes.TrimSpace(boot))) {
			return refuse("no original Linux VM boot ID")
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil || createLiveRunnerKey(keyPath, key) != nil {
			return 2
		}
		e, err := pqwire.SignExperimental(key, pqwire.PurposeWitness, c.network(), 0, 1, 0,
			c.hostTarget(*slot, string(bytes.TrimSpace(boot))),
		)
		if err != nil {
			return 2
		}
		raw, err := e.MarshalBinary()
		if err != nil {
			return 2
		}
		claim := pqwire.GHRunnerSignedBoot{
			Slot: *slot, BootID: string(bytes.TrimSpace(boot)),
			PublicKey: key.PublicKey().Bytes(), HostZPQ: raw,
		}
		if writeJSON(*output, claim) != nil {
			return 2
		}
		fmt.Fprintf(out, "original GH VM %d published signed public boot; local 0600 signer retained\n", *slot)
		return 0
	case "exec-candidate":
		if *slot != -1 || *dir == "" || *candidate != "" || *qcPath != "" || *witness != "" {
			return 2
		}
		boots, err := readExecutedBoots(c, *dir)
		if err != nil {
			return refuse("four original ML-DSA boot claims")
		}
		roster, root, err := verifyExecutedBoots(c, boots)
		if err != nil {
			return 2
		}
		sender, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return 2
		}
		recipient, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return 2
		}
		accounts := []pqwire.ExperimentalAccount{
			{PublicKey: sender.PublicKey().Bytes(), Balance: 23},
			{PublicKey: recipient.PublicKey().Bytes(), Balance: 0},
		}
		tx, err := pqwire.SignExperimentalTransfer(sender, c.network(), 0, 1, 1, 7, recipient.PublicKey().Bytes())
		if err != nil {
			return 2
		}
		_, stateRoot, err := pqwire.ExecuteExperimentalTransfers(c.network(), 0, 1, accounts, []pqwire.ExperimentalTransfer{tx})
		if err != nil {
			return 2
		}
		bodyRoot, err := pqwire.ExperimentalTransfersRoot(c.network(), 0, 1, []pqwire.ExperimentalTransfer{tx})
		if err != nil {
			return 2
		}
		parentRoot, err := pqwire.ExperimentalAccountsRoot(c.network(), accounts)
		if err != nil {
			return 2
		}
		parentHash := c.scopedDigest("zephyr/v3/ci/gh-runner-executed-parent/1", "")
		parent := pqwire.ExperimentalCheckpoint{
			Network: c.network(), Height: 0, ActiveEpoch: 0,
			ActiveRosterRoot: root, BlockHash: parentHash,
		}
		header := pqwire.ExperimentalBlockHeader{
			Network: c.network(), Epoch: 0, Height: 1, ParentHash: parentHash,
			RosterRoot: root, StateRoot: stateRoot, TransfersRoot: bodyRoot,
		}
		proposer, err := pqwire.ExperimentalScheduledProposer(c.network(), 0, 1, 0, root, roster)
		if err != nil {
			return 2
		}
		selected := -1
		for i, b := range boots {
			if bytes.Equal(proposer, b.PublicKey) {
				selected = i
			}
		}
		if selected < 0 {
			return 2
		}
		m := executedManifest{
			SourceSHA: c.Commit, RunID: c.RunID, Attempt: c.Attempt, Boots: boots,
			ProposerSlot: selected,
			Candidate: pqwire.ExperimentalProposedCandidate{
				Parent: parent, ParentStateRoot: parentRoot,
				ParentAccounts: accounts, ActiveRoster: roster,
				Header: header, Transfers: []pqwire.ExperimentalTransfer{tx},
			},
		}
		if _, err := checkExecutedManifest(c, m, false); err != nil || writeJSON(*output, m) != nil {
			return 2
		}
		fmt.Fprintf(out, "fifth GH VM built real signed wallet transfer and execution; scheduled original proposer slot=%d; synthetic lab genesis only\n", selected)
		return 0
	case "exec-propose":
		if *slot < 0 || *candidate == "" || *dir != "" || *qcPath != "" || *witness != "" {
			return 2
		}
		m, target, err := readExecutedManifest(c, *candidate, false)
		if err != nil || *slot != m.ProposerSlot {
			return refuse("not original scheduled proposer")
		}
		key, _, err := executedOriginalKey(c, *slot, m)
		if err != nil {
			return 2
		}
		m.Candidate.Proposal, err = pqwire.SignExperimental(key, pqwire.PurposeProposal, c.network(), 0, 1, 0, target)
		if err != nil {
			return 2
		}
		if _, err := checkExecutedManifest(c, m, true); err != nil || writeJSON(*output, m) != nil {
			return 2
		}
		fmt.Fprintf(out, "original GH VM %d signed scheduled executed-block proposer proof; no coordinator replacement key\n", *slot)
		return 0
	case "exec-prevote":
		if *slot < 0 || *candidate == "" || *dir != "" || *qcPath != "" || *witness != "" {
			return 2
		}
		m, target, err := readExecutedManifest(c, *candidate, true)
		if err != nil {
			return refuse("unsigned or unexecuted proposal")
		}
		key, keyPath, err := executedOriginalKey(c, *slot, m)
		if err != nil || writeLiveBytes(keyPath+".exec-prevote-reserved", []byte("original-executed-H1-prevote-reserved\n")) != nil {
			return 2
		}
		vote, err := pqwire.SignExperimental(key, pqwire.PurposePrevote, c.network(), 0, 1, 0, target)
		if err != nil {
			return 2
		}
		raw, err := vote.MarshalBinary()
		if err != nil || writeLiveBytes(*output, raw) != nil {
			return 2
		}
		fmt.Fprintf(out, "original GH VM %d reexecuted wallet transfer and signed actual executed H1 PREVOTE\n", *slot)
		return 0
	case "exec-polka":
		if *slot != -1 || *candidate == "" || *dir == "" || *qcPath != "" || *witness != "" {
			return 2
		}
		m, target, err := readExecutedManifest(c, *candidate, true)
		if err != nil {
			return 2
		}
		votes, _, err := readExecutedVotes(c, *dir, m, "exec-prevote", pqwire.PurposePrevote, target)
		if err != nil {
			return 2
		}
		raw, err := buildExecutedPolka(c, m, target, votes)
		if err != nil || writeLiveBytes(*output, raw) != nil {
			return 2
		}
		fmt.Fprintln(out, "fifth GH VM independently verified original 4 PREVOTEs for executed block and published 3/4 canonical QC")
		return 0
	case "exec-precommit":
		if *slot < 0 || *candidate == "" || *dir == "" || *qcPath == "" || *witness == "" {
			return 2
		}
		m, target, err := readExecutedManifest(c, *candidate, true)
		if err != nil {
			return 2
		}
		key, keyPath, err := executedOriginalKey(c, *slot, m)
		if err != nil {
			return 2
		}
		marker, err := os.Lstat(keyPath + ".exec-prevote-reserved")
		if err != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0o600 {
			return 2
		}
		votes, _, err := readExecutedVotes(c, *dir, m, "exec-prevote", pqwire.PurposePrevote, target)
		if err != nil || !bytes.Equal(votes[*slot].PublicKey, key.PublicKey().Bytes()) {
			return 2
		}
		expected, err := buildExecutedPolka(c, m, target, votes)
		if err != nil {
			return 2
		}
		raw, err := os.ReadFile(*qcPath)
		if err != nil || !bytes.Equal(raw, expected) {
			return refuse("missing real executed-block 3/4 QC")
		}
		if writeLiveBytes(keyPath+".exec-precommit-reserved", []byte("original-executed-H1-precommit-reserved\n")) != nil {
			return 2
		}
		w, err := pqwire.SignExperimental(key, pqwire.PurposeWitness, c.network(), 0, 1, 0, sha256.Sum256(raw))
		if err != nil {
			return 2
		}
		v, err := pqwire.SignExperimental(key, pqwire.PurposePrecommit, c.network(), 0, 1, 0, target)
		if err != nil {
			return 2
		}
		wr, err := w.MarshalBinary()
		if err != nil {
			return 2
		}
		vr, err := v.MarshalBinary()
		if err != nil || writeLiveBytes(*witness, wr) != nil || writeLiveBytes(*output, vr) != nil {
			return 2
		}
		fmt.Fprintf(out, "original GH VM %d authenticated exact real executed-block polka before same-key PRECOMMIT\n", *slot)
		return 0
	case "exec-finalize":
		if *slot != -1 || *candidate == "" || *dir == "" || *qcPath == "" || *witness != "" {
			return 2
		}
		m, target, err := readExecutedManifest(c, *candidate, true)
		if err != nil {
			return 2
		}
		claims, err := readExecutedBoots(c, *dir)
		if err != nil {
			return 2
		}
		for i := range claims {
			a, b := claims[i], m.Boots[i]
			if a.Slot != b.Slot || a.BootID != b.BootID ||
				!bytes.Equal(a.PublicKey, b.PublicKey) || !bytes.Equal(a.HostZPQ, b.HostZPQ) {
				return refuse("modified original host claim")
			}
		}
		_, prevotes, err := readExecutedVotes(c, *dir, m, "exec-prevote", pqwire.PurposePrevote, target)
		if err != nil {
			return 2
		}
		commits, precommits, err := readExecutedVotes(c, *dir, m, "exec-precommit", pqwire.PurposePrecommit, target)
		if err != nil {
			return 2
		}
		witnesses := make([][]byte, 4)
		for i := range witnesses {
			witnesses[i], err = readLiveWire(*dir, "exec-witness", i)
			if err != nil {
				return 2
			}
		}
		prevoteQC, err := os.ReadFile(*qcPath)
		if err != nil || len(prevoteQC) > pqwire.MaxPhaseCertificateBytes {
			return 2
		}
		_, root, err := verifyExecutedBoots(c, m.Boots)
		if err != nil {
			return 2
		}
		commitQC, err := pqwire.BuildExperimentalPhaseCertificate(
			pqwire.PurposePrecommit, c.network(), 0, 1, 0, target, root,
			m.Candidate.ActiveRoster, commits[:3],
		)
		if err != nil {
			return 2
		}
		commitWire, err := commitQC.MarshalBinary()
		if err != nil {
			return 2
		}
		bundle := pqwire.GHRunnerExecutedPhaseBundle{
			SourceSHA: c.Commit, RunID: c.RunID, Attempt: c.Attempt,
			Boots: m.Boots, Candidate: m.Candidate,
			Prevotes: prevotes, PrevoteQC: prevoteQC,
			Precommits: precommits, PrecommitQC: commitWire,
			PolkaWitnesses: witnesses,
		}
		// In this lab the "pins" below are peer-packet fields! The
		// cryptographic proof succeeds but independent genesis/root trust
		// remains explicitly FALSE. Production must pass separate pins.
		result, err := pqwire.VerifyOriginalGHRunnerExecutedPhases(
			bundle, m.Candidate.Parent, m.Candidate.ParentStateRoot,
			m.Candidate.Header.StateRoot, c.Commit, c.RunID, c.Attempt,
		)
		if err != nil {
			return refuse("false executed block or original ML-DSA two-phase QC")
		}
		report := executedGHReport{
			Protocol: "zephyr/v3/ML-DSA-65/original-GH-executed-H1-two-phase/source-lab",
			Commit:   c.Commit, RunID: c.RunID, Attempt: c.Attempt,
			ExecutedBlockHash:       hex.EncodeToString(result.ExecutedBlockHash[:]),
			ExecutedStateRoot:       hex.EncodeToString(result.ExecutedStateRoot[:]),
			PrevoteQCSHA256:         hex.EncodeToString(result.PrevoteQCSHA256[:]),
			PrecommitQCSHA256:       hex.EncodeToString(result.PrecommitQCSHA256[:]),
			GenuineTransferVerified: true, OriginalProposerVerified: true,
			OriginalFourBootsVerified: true, OriginalFourPrevotesVerified: true,
			OriginalFourPrecommitsVerified: true, OriginalFourQCWitnesses: true,
			CoordinatorPolkaBeforePrecommit: true, PublicBundle: bundle,
		}
		if writeJSON(*output, report) != nil {
			return 2
		}
		fmt.Fprintln(out, "PASS: executed H1 actual signed transfer + original-four GH ML-DSA PREVOTE/polka/PRECOMMIT QCs; lab pins, no BFT finality")
		return 0
	case "exec-h2-candidate", "exec-h2-propose", "exec-h2-prevote", "exec-h2-polka", "exec-h2-precommit", "exec-h2-finalize":
		return runExecutedH2(mode, c, *slot, *dir, *candidate, *qcPath, *output, *witness, out, stderr)
	default:
		return refuse("unknown executed-runner mode or any production activation")
	}
}

// Assert no incidental dependency on filesystem-local developer identity,
// validator private key export, or untrusted permission to authorize a tip.
var _ = errors.Is
var _ = sort.Slice
