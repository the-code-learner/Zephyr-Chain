package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func executedRunnerTestScope(t *testing.T) (challenge, string) {
	t.Helper()
	c := challenge{
		Commit: "b485d7c8481fcd757e261c00ecc05f083c83e769",
		RunID:  "49160035105", Attempt: "1",
	}
	if c.validate() != nil {
		t.Fatal("bad source fixture")
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_SHA", c.Commit)
	t.Setenv("GITHUB_RUN_ID", c.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", c.Attempt)
	t.Setenv("GH_SLOT", "0")
	temp := t.TempDir()
	t.Setenv("RUNNER_TEMP", temp)
	dir := filepath.Join(temp, "public")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return c, dir
}

// A one-process unit test cannot have four real Linux VM boot UUIDs.
// Re-sign a distinct SYNTHETIC boot receipt using the SAME original key.
// Production exec-boot cannot choose an ID and still reads /proc.
func testReSignDistinctOriginalBoot(t *testing.T, c challenge, slot int, path string) {
	t.Helper()
	keyFile, err := liveKeyFile(slot)
	if err != nil {
		t.Fatal(err)
	}
	key, err := loadLiveRunnerKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	boot := fmt.Sprintf("11111111-2222-3333-4444-%012d", slot+1)
	w, err := pqwire.SignExperimental(
		key, pqwire.PurposeWitness, c.network(), 0, 1, 0,
		c.hostTarget(slot, boot),
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := w.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	claim := pqwire.GHRunnerSignedBoot{
		Slot: slot, BootID: boot, PublicKey: key.PublicKey().Bytes(), HostZPQ: raw,
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(path, claim); err != nil {
		t.Fatal(err)
	}
}

func executedArgs(c challenge, mode string, pairs ...string) []string {
	args := []string{
		mode, "-sha", c.Commit, "-run", c.RunID, "-attempt", c.Attempt,
	}
	return append(args, pairs...)
}

func executedMustRun(t *testing.T, c challenge, mode string, pairs ...string) {
	t.Helper()
	var output, errs bytes.Buffer
	if code := run(executedArgs(c, mode, pairs...), &output, &errs); code != 0 {
		t.Fatalf("%s source-only mode failed (%d): %s", mode, code, errs.String())
	}
}

func executedMustRefuse(t *testing.T, c challenge, mode string, pairs ...string) {
	t.Helper()
	var output, errs bytes.Buffer
	if code := run(executedArgs(c, mode, pairs...), &output, &errs); code == 0 {
		t.Fatalf("%s accepted adversarial executable lab input: %q", mode, output.String())
	}
}

func TestExecutedLiveFourOriginalKeysReexecuteBeforeBlockPREVOTEAndConditionalPRECOMMIT(t *testing.T) {
	c, dir := executedRunnerTestScope(t)
	for i := 0; i < 4; i++ {
		if err := os.Setenv("GH_SLOT", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		executedMustRun(t, c, "exec-boot",
			"-slot", strconv.Itoa(i),
			"-out", filepath.Join(dir, "exec-boot-"+strconv.Itoa(i)+".json"),
		)
		testReSignDistinctOriginalBoot(t, c, i, filepath.Join(dir, "exec-boot-"+strconv.Itoa(i)+".json"))
		seed, err := liveKeyFile(i)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(seed)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("original key not 0600: %v", err)
		}
	}
	unsigned := filepath.Join(dir, "unsigned-candidate.json")
	executedMustRun(t, c, "exec-candidate", "-dir", dir, "-out", unsigned)
	var manifest executedManifest
	if readExecutedJSON(unsigned, maxExecManifestBytes, &manifest) != nil {
		t.Fatal("unsigned public candidate not canonical")
	}
	if manifest.ProposerSlot < 0 || manifest.ProposerSlot > 3 {
		t.Fatal("no original scheduled proposer")
	}
	if len(manifest.Candidate.Transfers) != 1 || manifest.Candidate.Transfers[0].Amount != 7 {
		t.Fatal("source-only issuer did not sign a real transfer")
	}
	selected := manifest.ProposerSlot
	if err := os.Setenv("GH_SLOT", strconv.Itoa(selected)); err != nil {
		t.Fatal(err)
	}
	signed := filepath.Join(dir, "signed-candidate.json")
	executedMustRun(t, c, "exec-propose",
		"-slot", strconv.Itoa(selected), "-candidate", unsigned, "-out", signed)
	for i := 0; i < 4; i++ {
		if err := os.Setenv("GH_SLOT", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		executedMustRun(t, c, "exec-prevote",
			"-slot", strconv.Itoa(i), "-candidate", signed,
			"-out", filepath.Join(dir, "exec-prevote-"+strconv.Itoa(i)+".zpq3"))
		executedMustRefuse(t, c, "exec-prevote",
			"-slot", strconv.Itoa(i), "-candidate", signed,
			"-out", filepath.Join(dir, "repeat-prevote-"+strconv.Itoa(i)+".zpq3"))
	}
	polka := filepath.Join(dir, "executed-polka.zpc3")
	executedMustRun(t, c, "exec-polka", "-candidate", signed, "-dir", dir, "-out", polka)
	for i := 0; i < 4; i++ {
		if err := os.Setenv("GH_SLOT", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		executedMustRun(t, c, "exec-precommit",
			"-slot", strconv.Itoa(i), "-candidate", signed, "-dir", dir, "-qc", polka,
			"-witness", filepath.Join(dir, "exec-witness-"+strconv.Itoa(i)+".zpq3"),
			"-out", filepath.Join(dir, "exec-precommit-"+strconv.Itoa(i)+".zpq3"))
		executedMustRefuse(t, c, "exec-precommit",
			"-slot", strconv.Itoa(i), "-candidate", signed, "-dir", dir, "-qc", polka,
			"-witness", filepath.Join(dir, "repeat-witness-"+strconv.Itoa(i)+".zpq3"),
			"-out", filepath.Join(dir, "repeat-precommit-"+strconv.Itoa(i)+".zpq3"))
	}
	reportPath := filepath.Join(dir, "original-executed-public-report.json")
	executedMustRun(t, c, "exec-finalize",
		"-candidate", signed, "-dir", dir, "-qc", polka, "-out", reportPath)
	var report executedGHReport
	if readExecutedJSON(reportPath, 512<<10, &report) != nil {
		t.Fatal("public executed report invalid JSON or oversized")
	}
	if !report.GenuineTransferVerified || !report.OriginalProposerVerified ||
		!report.OriginalFourPrevotesVerified || !report.OriginalFourPrecommitsVerified ||
		!report.OriginalFourQCWitnesses || !report.OriginalFourBootsVerified ||
		report.ExternalGenesisTrustVerified || report.IndependentOperatorsVerified ||
		report.RealWANTransportVerified || report.ExecutedBFTFinalityVerified ||
		report.MainnetAuthorized || report.ExecutedBlockHash == "" {
		t.Fatalf("misrepresented original H1 executed source-only evidence: %+v", report)
	}
	if bytes.Equal(report.PublicBundle.PrevoteQC, report.PublicBundle.PrecommitQC) {
		t.Fatal("phase domain reflected")
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil || strings.Contains(string(raw), "private_seed") || strings.Contains(string(raw), "PrivateKey") {
		t.Fatal("report accidentally contains private key material")
	}
	if _, err := pqwire.VerifyOriginalGHRunnerExecutedPhases(
		report.PublicBundle, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
		manifest.Candidate.Header.StateRoot, c.Commit, c.RunID, c.Attempt,
	); err != nil {
		t.Fatalf("public packet cannot be verified independently: %v", err)
	}
	// Exact 3/4 QC, but a two-of-four subset still cannot qualify.
	qc, err := pqwire.ParseExperimentalPhaseCertificate(report.PublicBundle.PrecommitQC)
	if err != nil {
		t.Fatal(err)
	}
	qc.Signers = qc.Signers[:2]
	if pqwire.VerifyPinnedExperimentalPhaseCertificate(
		qc, pqwire.PurposePrecommit, c.network(), 0, 1, 0,
		report.PublicBundle.Candidate.Proposal.Target,
		manifest.Candidate.Header.RosterRoot, manifest.Candidate.ActiveRoster,
	) == nil {
		t.Fatal("two of four original PRECOMMIT QC accepted")
	}
}

func TestExecutedLiveRejectsFalseExecutionDuplicateJSONAndProposerSubstitution(t *testing.T) {
	c, dir := executedRunnerTestScope(t)
	for i := 0; i < 4; i++ {
		if err := os.Setenv("GH_SLOT", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		executedMustRun(t, c, "exec-boot",
			"-slot", strconv.Itoa(i),
			"-out", filepath.Join(dir, "exec-boot-"+strconv.Itoa(i)+".json"))
		testReSignDistinctOriginalBoot(t, c, i, filepath.Join(dir, "exec-boot-"+strconv.Itoa(i)+".json"))
	}
	unsigned := filepath.Join(dir, "unsigned-candidate.json")
	executedMustRun(t, c, "exec-candidate", "-dir", dir, "-out", unsigned)
	var m executedManifest
	if readExecutedJSON(unsigned, maxExecManifestBytes, &m) != nil {
		t.Fatal("missing source manifest")
	}
	if err := os.Setenv("GH_SLOT", strconv.Itoa(m.ProposerSlot)); err != nil {
		t.Fatal(err)
	}
	signed := filepath.Join(dir, "signed-candidate.json")
	executedMustRun(t, c, "exec-propose",
		"-slot", strconv.Itoa(m.ProposerSlot), "-candidate", unsigned, "-out", signed)
	signedRaw, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(raw []byte) executedManifest {
		t.Helper()
		var value executedManifest
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	checkRefusal := func(name string, edit func(*executedManifest)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			obj := decode(signedRaw)
			edit(&obj)
			raw, err := json.Marshal(obj)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(t.TempDir(), "forged.json")
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			executedMustRefuse(t, c, "exec-prevote",
				"-slot", strconv.Itoa(m.ProposerSlot), "-candidate", p,
				"-out", filepath.Join(t.TempDir(), "forged-vote.zpq3"))
		})
	}
	checkRefusal("proposer signature forged", func(m *executedManifest) {
		m.Candidate.Proposal.Signature[10] ^= 1
	})
	checkRefusal("hidden invalid state root", func(m *executedManifest) {
		m.Candidate.Header.StateRoot[0] ^= 1
	})
	checkRefusal("signed transfer nonce replay", func(m *executedManifest) {
		m.Candidate.Transfers[0].Nonce++
	})
	checkRefusal("real transfer amount changed", func(m *executedManifest) {
		m.Candidate.Transfers[0].Amount++
	})
	checkRefusal("same source fake parent hash", func(m *executedManifest) {
		m.Candidate.Parent.BlockHash[0] ^= 1
	})
	checkRefusal("new unsigned injected account balance", func(m *executedManifest) {
		m.Candidate.ParentAccounts[0].Balance++
	})
	checkRefusal("substitute original proposer", func(m *executedManifest) {
		m.ProposerSlot = (m.ProposerSlot + 1) % 4
	})
	checkRefusal("reorder original roster", func(m *executedManifest) {
		m.Candidate.ActiveRoster[0], m.Candidate.ActiveRoster[1] =
			m.Candidate.ActiveRoster[1], m.Candidate.ActiveRoster[0]
	})
	checkRefusal("fake original boot", func(m *executedManifest) {
		m.Boots[0].HostZPQ[30] ^= 1
	})
	t.Run("duplicate nested JSON signature field", func(t *testing.T) {
		bad := bytes.Replace(signedRaw, []byte(`"Amount":7`), []byte(`"Amount":9,"Amount":7`), 1)
		if bytes.Equal(bad, signedRaw) {
			t.Fatal("missing signed amount")
		}
		var result executedManifest
		if strictExecutedJSON(bad, &result) == nil {
			t.Fatal("accepted duplicate transfer key")
		}
	})
	t.Run("unrecognized new production activation field", func(t *testing.T) {
		bad := append(append([]byte(nil), signedRaw[:len(signedRaw)-2]...), []byte(`,"MainnetAuthorized":true}`)...)
		var result executedManifest
		if strictExecutedJSON(bad, &result) == nil {
			t.Fatal("accepted automatic mainnet")
		}
	})
}
