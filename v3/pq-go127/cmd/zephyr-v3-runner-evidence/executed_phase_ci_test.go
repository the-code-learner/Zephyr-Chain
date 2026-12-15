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
	underquorum := filepath.Join(dir, "original-two-of-four-underquorum.json")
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
		if i == 1 {
			// Simulate actual fifth-GH-VM snapshot BEFORE original slots
			// 2 and 3 are released to sign. No fabricated negative QC.
			executedMustRun(t, c, "exec-underquorum",
				"-candidate", signed, "-dir", dir, "-out", underquorum)
			executedMustRun(t, c, "exec-verify-underquorum",
				"-candidate", signed, "-dir", dir, "-qc", underquorum,
				"-out", filepath.Join(dir, "independent-two-of-four-check.json"))
			var report executedGHUnderquorumProof
			if readExecutedJSON(underquorum, 128<<10, &report) != nil ||
				!report.InsufficientTwoOfFour || report.MainnetAuthorized ||
				report.RealWANPartitionVerified || report.IndependentCustodyVerified ||
				len(report.OriginalSignedVotes) != 2 || len(report.OriginalSignedBoots) != 2 {
				t.Fatal("two genuine original-key signatures misreported underquorum scope")
			}
			// Tampering the public underquorum proof MUST fail independent
			// replay, including forged evidence and a forged Boolean.
			bad := report
			bad.OriginalSignedVotes = make([][]byte, len(report.OriginalSignedVotes))
			for j, sig := range report.OriginalSignedVotes {
				bad.OriginalSignedVotes[j] = append([]byte(nil), sig...)
			}
			bad.OriginalSignedVotes[0][len(bad.OriginalSignedVotes[0])-1] ^= 0x80
			badPath := filepath.Join(dir, "forged-two-of-four.json")
			if err := writeJSON(badPath, bad); err != nil {
				t.Fatal(err)
			}
			executedMustRefuse(t, c, "exec-verify-underquorum",
				"-candidate", signed, "-dir", dir, "-qc", badPath,
				"-out", filepath.Join(dir, "bad-two-of-four-check.json"))
		}
	}
	// After the third/fourth authentic signatures have arrived, a new
	// coordinator may not retroactively label the full set "outage".
	executedMustRefuse(t, c, "exec-underquorum",
		"-candidate", signed, "-dir", dir,
		"-out", filepath.Join(dir, "late-underquorum.json"))
	// The sixth independent verifier can replay the authentic *earlier*
	// two-of-four proof even after receiving the later full four votes.
	executedMustRun(t, c, "exec-verify-underquorum",
		"-candidate", signed, "-dir", dir, "-qc", underquorum,
		"-out", filepath.Join(dir, "independent-late-two-of-four-check.json"))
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

	// Continue the SAME original private keys through H1 -> H2, rechecking
	// the entire first-height proof before any H2 proposer or phase signing.
	// This local test simulates the six separately scheduled CI runners;
	// the workflow below is the physical multi-VM evidence, not this fixture.
	firstRaw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	h1Proof := filepath.Join(dir, "exec-h1-report.json")
	if err := os.WriteFile(h1Proof, firstRaw, 0600); err != nil {
		t.Fatal(err)
	}
	h2Unsigned := filepath.Join(dir, "exec-h2-unsigned.json")
	executedMustRun(t, c, "exec-h2-candidate", "-dir", dir, "-out", h2Unsigned)
	var h2Manifest executedH2Manifest
	if readExecutedJSON(h2Unsigned, maxExecutedH2ManifestBytes, &h2Manifest) != nil ||
		len(h2Manifest.H2.Candidate.Transfers) != 0 ||
		h2Manifest.H2.Candidate.Header.Height != 2 ||
		h2Manifest.H2.Candidate.Header.StateRoot != report.PublicBundle.Candidate.Header.StateRoot {
		t.Fatal("original H1 executed QC did not derive contiguous H2 empty-body block")
	}
	if err := os.Setenv("GH_SLOT", strconv.Itoa(h2Manifest.H2.ProposerSlot)); err != nil {
		t.Fatal(err)
	}
	h2Signed := filepath.Join(dir, "exec-h2-signed.json")
	executedMustRun(t, c, "exec-h2-propose",
		"-slot", strconv.Itoa(h2Manifest.H2.ProposerSlot), "-candidate", h2Unsigned, "-out", h2Signed)
	for i := 0; i < 4; i++ {
		if err := os.Setenv("GH_SLOT", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		executedMustRun(t, c, "exec-h2-prevote",
			"-slot", strconv.Itoa(i), "-candidate", h2Signed,
			"-out", filepath.Join(dir, "exec-h2-prevote-"+strconv.Itoa(i)+".zpq3"))
		executedMustRefuse(t, c, "exec-h2-prevote",
			"-slot", strconv.Itoa(i), "-candidate", h2Signed,
			"-out", filepath.Join(dir, "exec-h2-duplicate-prevote-"+strconv.Itoa(i)+".zpq3"))
	}
	h2Polka := filepath.Join(dir, "executed-h2-polka.zpc3")
	executedMustRun(t, c, "exec-h2-polka",
		"-candidate", h2Signed, "-dir", dir, "-out", h2Polka)
	for i := 0; i < 4; i++ {
		if err := os.Setenv("GH_SLOT", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		executedMustRun(t, c, "exec-h2-precommit",
			"-slot", strconv.Itoa(i), "-candidate", h2Signed,
			"-dir", dir, "-qc", h2Polka,
			"-witness", filepath.Join(dir, "exec-h2-witness-"+strconv.Itoa(i)+".zpq3"),
			"-out", filepath.Join(dir, "exec-h2-precommit-"+strconv.Itoa(i)+".zpq3"))
		executedMustRefuse(t, c, "exec-h2-precommit",
			"-slot", strconv.Itoa(i), "-candidate", h2Signed,
			"-dir", dir, "-qc", h2Polka,
			"-witness", filepath.Join(dir, "exec-h2-duplicate-witness-"+strconv.Itoa(i)+".zpq3"),
			"-out", filepath.Join(dir, "exec-h2-duplicate-precommit-"+strconv.Itoa(i)+".zpq3"))
	}
	h2ReportPath := filepath.Join(dir, "exec-h2-complete-public-proof.json")
	executedMustRun(t, c, "exec-h2-finalize",
		"-candidate", h2Signed, "-dir", dir, "-qc", h2Polka, "-out", h2ReportPath)
	var h2Report executedH2PublicProof
	if readExecutedJSON(h2ReportPath, 1024<<10, &h2Report) != nil ||
		h2Report.Height1 != 1 || h2Report.Height2 != 2 ||
		!h2Report.SameFourOriginalValidatorKeys ||
		!h2Report.SameOriginalLinuxVMProcesses ||
		!h2Report.H1SignedTransferReexecuted ||
		!h2Report.H2EmptyBlockStateContinuity ||
		!h2Report.H2ScheduledOriginalProposer ||
		!h2Report.H1H2ThreeOfFourPhaseQCs ||
		!h2Report.H2FourOriginalPolkaWitnesses ||
		h2Report.ExternalGenesisTrustVerified ||
		h2Report.IndependentOperatorsVerified ||
		h2Report.RealWANTransportVerified ||
		h2Report.ExecutedBFTFinalityVerified ||
		h2Report.MainnetAuthorized {
		t.Fatal("source-only H1->H2 verified public evidence invalid")
	}
	// The separate physical GH-Fly transport is allowed to receive ONLY
	// a source-run-scoped, independently reverified PUBLIC H1/H2 packet,
	// never the source report's self-asserted independent-genesis flags.
	workspace := filepath.Dir(dir)
	t.Setenv("GITHUB_WORKSPACE", workspace)
	exportReport := filepath.Join(workspace, "report")
	if err := os.Mkdir(exportReport, 0700); err != nil {
		t.Fatal(err)
	}
	exportInput := filepath.Join(exportReport, "original-gh-executed-h1-h2-source-proof.json")
	exportOutput := filepath.Join(exportReport, "original-gh-fly-executed-h1-h2-public-bundle.json")
	sourceRaw, err := os.ReadFile(h2ReportPath)
	if err != nil || os.WriteFile(exportInput, sourceRaw, 0600) != nil {
		t.Fatal("cannot create original source-run public export fixture")
	}
	executedMustRun(t, c, "exec-h2-export-gh-fly", "-candidate", exportInput, "-out", exportOutput)
	var exported pqwire.GHRunnerExecutedTwoHeightBundle
	if readExecutedJSON(exportOutput, maxExecutedFlyH1H2BundleBytes, &exported) != nil ||
		!bytes.Equal(exported.H1.Boots[0].PublicKey, h2Report.H1.Boots[0].PublicKey) ||
		exported.H1.Candidate.Proposal.Target != h2Report.H1.Candidate.Proposal.Target ||
		exported.H2.Proposal.Target != h2Report.H2.Proposal.Target ||
		len(exported.H2Precommits) != 4 || len(exported.H2PolkaWitnesses) != 4 {
		t.Fatal("canonical H1/H2 original GH-Fly public packet lost signed proof")
	}
	if raw, err := os.ReadFile(exportOutput); err != nil ||
		bytes.Contains(raw, []byte("OperatorKey")) ||
		bytes.Contains(raw, []byte("PrivateKey")) ||
		bytes.Contains(raw, []byte("independent_genesis")) {
		t.Fatal("original GH-Fly source export unexpectedly contains secrets or self-trusted authority")
	}
	// A SEVENTH independent GitHub VM must revalidate all genuine ML-DSA
	// original-key H1/H2 signatures and the executed H1 signed transfer,
	// NOT merely check untrusted JSON field counts. The fixture has a
	// synthetic self-contained H0 and cannot claim independent genesis.
	publicPacket := filepath.Join(workspace, "public", "original-gh-fly-executed-h1-h2-public-bundle.json")
	verificationOutput := filepath.Join(exportReport, "seventh-original-h1-h2-public-source-proof.json")
	exportedBytes, err := os.ReadFile(exportOutput)
	if err != nil || os.WriteFile(publicPacket, exportedBytes, 0600) != nil {
		t.Fatal("cannot create seventh original GH VM public packet fixture")
	}
	executedMustRun(t, c, "exec-h2-verify-gh-fly-public", "-candidate", publicPacket, "-out", verificationOutput)
	var independentReport seventhOriginalGHSourceReport
	if readExecutedJSON(verificationOutput, maxReceiptSize, &independentReport) != nil ||
		independentReport.Commit != c.Commit || independentReport.RunID != c.RunID ||
		independentReport.Attempt != c.Attempt ||
		!independentReport.OriginalFourKeyTwoHeightQCVerified ||
		!independentReport.OriginalH1SignedTransferReexecuted ||
		!independentReport.OriginalH2EmptyStateChainVerified ||
		!independentReport.GitHubArtifactRelayOnly ||
		independentReport.IndependentGenesisTrustVerified ||
		independentReport.IndependentProviderOperatorsVerified ||
		independentReport.DirectPeerHybridTLSVerified ||
		independentReport.ExecutedBFTFinalityVerified ||
		independentReport.MainnetAuthorized {
		t.Fatal("seventh original GH VM falsely reported trust or did not cryptographically verify H1/H2")
	}
	if err := os.Remove(verificationOutput); err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(workspace, "wallet-source-pins")
	if err := os.Mkdir(pins, 0700); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{unsigned, "unsigned-candidate.json"}, {h2Unsigned, "h2-unsigned-candidate.json"}} {
		raw, err := os.ReadFile(pair[0])
		if err != nil || os.WriteFile(filepath.Join(pins, pair[1]), raw, 0600) != nil {
			t.Fatal("separate source candidate fixture unavailable")
		}
	}
	walletReportPath := filepath.Join(exportReport, "seventh-original-h1-h2-wallet-readback.json")
	walletArgs := []string{"-candidate", publicPacket, "-dir", pins, "-out", walletReportPath}
	executedMustRun(t, c, "exec-h2-wallet-readback", walletArgs...)
	var wallet seventhWalletReadback
	if readExecutedJSON(walletReportPath, maxReceiptSize, &wallet) != nil ||
		wallet.Commit != c.Commit || wallet.RunID != c.RunID || wallet.Attempt != c.Attempt ||
		wallet.Amount != "7" || wallet.TransferNonce != "1" ||
		wallet.SenderBalance != "16" || wallet.SenderNonce != "1" ||
		wallet.RecipientBalance != "7" || wallet.RecipientNonce != "0" ||
		!wallet.SeparateSourceCandidates || !wallet.OriginalPhaseQuorums || !wallet.GitHubArtifactRelayOnly ||
		wallet.IndependentGenesisTrust || wallet.IndependentOperatorCustody || wallet.PhysicalCrossProviderVerified ||
		wallet.ExecutedBFTFinality || wallet.MainnetAuthorized {
		t.Fatal("wallet readback misrepresented verified state or trust")
	}
	if err := os.Remove(walletReportPath); err != nil {
		t.Fatal(err)
	}
	// Separate candidate artifacts cannot be omitted, aliased or altered.
	executedMustRefuse(t, c, "exec-h2-wallet-readback", "-candidate", publicPacket, "-dir", dir, "-out", walletReportPath)
	pinPath := filepath.Join(pins, "unsigned-candidate.json")
	pinRaw, err := os.ReadFile(pinPath)
	if err != nil {
		t.Fatal(err)
	}
	badPin := manifest
	badPin.Candidate.Header.StateRoot[0] ^= 1
	badPinRaw, err := json.Marshal(badPin)
	if err != nil || os.WriteFile(pinPath, badPinRaw, 0600) != nil {
		t.Fatal("cannot create hostile separate pin")
	}
	executedMustRefuse(t, c, "exec-h2-wallet-readback", walletArgs...)
	if _, err := os.Stat(walletReportPath); !os.IsNotExist(err) {
		t.Fatal("invalid source pin emitted a wallet report")
	}
	if err := os.WriteFile(pinPath, pinRaw, 0600); err != nil {
		t.Fatal(err)
	}
	// Independently selected transfer commitment cannot be substituted.
	digest, err := manifest.Candidate.Transfers[0].Commitment()
	if err != nil {
		t.Fatal(err)
	}
	digest[0] ^= 1
	if got, err := pqwire.VerifyPinnedOriginalGHRunnerWalletReceipt(
		exported, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
		exported.H1.Candidate.Proposal.Target, manifest.Candidate.Header.StateRoot,
		exported.H2.Proposal.Target, exported.H2.Header.StateRoot, digest,
		c.Commit, c.RunID, c.Attempt,
	); err == nil || got != (pqwire.GHRunnerVerifiedWalletReceipt{}) {
		t.Fatal("wrong independently supplied transfer commitment produced a receipt")
	}
	seventhRefuse := func(name string, edit func(*pqwire.GHRunnerExecutedTwoHeightBundle)) {
		t.Helper()
		t.Run("seventh GH cryptographic refusal "+name, func(t *testing.T) {
			var altered pqwire.GHRunnerExecutedTwoHeightBundle
			if json.Unmarshal(exportedBytes, &altered) != nil {
				t.Fatal("valid exported original packet decode failed")
			}
			edit(&altered)
			raw, err := json.Marshal(altered)
			if err != nil || os.WriteFile(publicPacket, raw, 0600) != nil {
				t.Fatal("cannot write tampered seventh-VM source packet")
			}
			executedMustRefuse(t, c, "exec-h2-verify-gh-fly-public",
				"-candidate", publicPacket, "-out", verificationOutput)
			if _, err := os.Stat(verificationOutput); !os.IsNotExist(err) {
				t.Fatal("forged public H1/H2 evidence created a seventh-GH success artifact")
			}
			executedMustRefuse(t, c, "exec-h2-wallet-readback", walletArgs...)
			if _, err := os.Stat(walletReportPath); !os.IsNotExist(err) {
				t.Fatal("forged public H1/H2 evidence created a wallet receipt")
			}
		})
	}
	seventhRefuse("H1 forged transfer amount", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H1.Candidate.Transfers[0].Amount++
	})
	seventhRefuse("original H1 PRECOMMIT signature forged", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H1.Precommits[1][200] ^= 1
	})
	seventhRefuse("original H2 PRECOMMIT signature forged", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H2Precommits[1][200] ^= 1
	})
	seventhRefuse("original H2 polka witness forged", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H2PolkaWitnesses[0][200] ^= 1
	})
	seventhRefuse("original H2 only 2 of 4 votes", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H2Prevotes = p.H2Prevotes[:2]
	})
	seventhRefuse("original H2 forged parent hash", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H2.Parent.BlockHash[0] ^= 1
	})
	seventhRefuse("cross-run replay", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H1.RunID = "7"
	})
	seventhRefuse("source synthetic H0 substitution", func(p *pqwire.GHRunnerExecutedTwoHeightBundle) {
		p.H1.Candidate.Parent.BlockHash[0] ^= 1
	})
	if err := os.WriteFile(publicPacket, exportedBytes, 0600); err != nil {
		t.Fatal(err)
	}
	executedMustRefuse(t, c, "exec-h2-verify-gh-fly-public",
		"-candidate", exportOutput, "-out", verificationOutput)
	executedMustRefuse(t, c, "exec-h2-verify-gh-fly-public",
		"-candidate", publicPacket, "-out", publicPacket)
	if err := os.WriteFile(publicPacket,
		append(append([]byte(nil), exportedBytes...), []byte("{}")...), 0600); err != nil {
		t.Fatal(err)
	}
	executedMustRefuse(t, c, "exec-h2-verify-gh-fly-public",
		"-candidate", publicPacket, "-out", verificationOutput)
	if err := os.WriteFile(publicPacket, exportedBytes, 0600); err != nil {
		t.Fatal(err)
	}
	// The genuine source-only packet remains re-verifiable after all
	// forged/truncated/foreign input trials.
	executedMustRun(t, c, "exec-h2-verify-gh-fly-public",
		"-candidate", publicPacket, "-out", verificationOutput)
	if err := os.Remove(verificationOutput); err != nil {
		t.Fatal(err)
	}
	if os.Remove(exportOutput) != nil {
		t.Fatal("cannot reset exclusive public proof export")
	}
	rejectExport := func(name string, edit func(*executedH2PublicProof)) {
		t.Helper()
		t.Run("GH-Fly export rejects "+name, func(t *testing.T) {
			var forged executedH2PublicProof
			if json.Unmarshal(sourceRaw, &forged) != nil {
				t.Fatal("invalid original public report")
			}
			edit(&forged)
			encoded, err := json.Marshal(forged)
			if err != nil || os.WriteFile(exportInput, encoded, 0600) != nil {
				t.Fatal("could not create modified public report")
			}
			executedMustRefuse(t, c, "exec-h2-export-gh-fly",
				"-candidate", exportInput, "-out", exportOutput)
			if _, err := os.Stat(exportOutput); !os.IsNotExist(err) {
				t.Fatal("exporter created a success artifact from invalid signed H1/H2 evidence")
			}
		})
	}
	rejectExport("wrong original H1 proposer signed target", func(p *executedH2PublicProof) {
		p.H1.Candidate.Proposal.Target[0] ^= 1
	})
	rejectExport("H2 PRECOMMIT original ML-DSA signature", func(p *executedH2PublicProof) {
		p.H2Precommits[1][200] ^= 1
	})
	rejectExport("two-of-four H2 PREVOTEs", func(p *executedH2PublicProof) {
		p.H2Prevotes = p.H2Prevotes[:2]
	})
	rejectExport("remote trust self-assertion", func(p *executedH2PublicProof) {
		p.ExternalGenesisTrustVerified = true
	})
	rejectExport("claim physical Fly peers", func(p *executedH2PublicProof) {
		p.RealWANTransportVerified = true
	})
	rejectExport("foreign source SHA", func(p *executedH2PublicProof) {
		p.Commit = strings.Repeat("a", 40)
	})
	rejectExport("H1 hash mismatch in signed report", func(p *executedH2PublicProof) {
		p.H1Hash = strings.Repeat("0", 64)
	})
	rejectExport("H2 reported hash mismatch", func(p *executedH2PublicProof) {
		p.H2Hash = strings.Repeat("f", 64)
	})
	rejectExport("false H2 state continuity", func(p *executedH2PublicProof) {
		p.H2StateRoot = strings.Repeat("a", 64)
	})
	if os.WriteFile(exportInput, sourceRaw, 0600) != nil {
		t.Fatal("cannot restore original verified public source report")
	}
	// A different package's source-independent verifier (usable by a
	// future Fly peer) MUST recompute both actual original-key H1/H2 QCs
	// and exact H1 wallet execution from distinct trusted external pins.
	// These test pins are synthetic/derived by CI, NOT public genesis.
	externalProof := pqwire.GHRunnerExecutedTwoHeightBundle{
		H1: h2Report.H1, H2: h2Report.H2,
		H2Prevotes: h2Report.H2Prevotes, H2PrevoteQC: h2Report.H2PrevoteQC,
		H2Precommits:     h2Report.H2Precommits,
		H2PrecommitQC:    h2Report.H2PrecommitQC,
		H2PolkaWitnesses: h2Report.H2PolkaWitnesses,
	}
	independent, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		externalProof, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
		report.PublicBundle.Candidate.Proposal.Target,
		report.PublicBundle.Candidate.Header.StateRoot,
		h2Report.H2.Proposal.Target, h2Report.H2.Header.StateRoot,
		c.Commit, c.RunID, c.Attempt,
	)
	if err != nil || independent.H2BlockHash != h2Report.H2.Proposal.Target ||
		independent.H2StateRoot != h2Report.H2.Header.StateRoot ||
		independent.H1.ExecutedBlockHash != report.PublicBundle.Candidate.Proposal.Target {
		t.Fatalf("source-independent original H1/H2 full-body remote verifier failed: %v %+v", err, independent)
	}
	// Independent external tip anchors MUST be supplied separately.
	// A matching source-provided packet cannot select its own H1/H2 pins.
	if _, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		externalProof, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
		[32]byte{0x19}, report.PublicBundle.Candidate.Header.StateRoot,
		h2Report.H2.Proposal.Target, h2Report.H2.Header.StateRoot,
		c.Commit, c.RunID, c.Attempt,
	); err == nil {
		t.Fatal("remote independent verifier accepted wrong externally pinned H1 block")
	}
	if _, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		externalProof, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
		report.PublicBundle.Candidate.Proposal.Target,
		report.PublicBundle.Candidate.Header.StateRoot,
		[32]byte{0x1a}, h2Report.H2.Header.StateRoot,
		c.Commit, c.RunID, c.Attempt,
	); err == nil {
		t.Fatal("remote independent verifier accepted wrong externally pinned H2 block")
	}
	if _, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		externalProof, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
		report.PublicBundle.Candidate.Proposal.Target,
		report.PublicBundle.Candidate.Header.StateRoot,
		h2Report.H2.Proposal.Target, [32]byte{0x1b},
		c.Commit, c.RunID, c.Attempt,
	); err == nil {
		t.Fatal("remote independent verifier accepted wrong externally pinned H2 state")
	}
	mutateRemote := func(name string, edit func(*pqwire.GHRunnerExecutedTwoHeightBundle)) {
		t.Helper()
		t.Run("independent remote rejects "+name, func(t *testing.T) {
			raw, err := json.Marshal(externalProof)
			if err != nil {
				t.Fatal(err)
			}
			var altered pqwire.GHRunnerExecutedTwoHeightBundle
			if json.Unmarshal(raw, &altered) != nil {
				t.Fatal("could not clone canonical original proof")
			}
			edit(&altered)
			if _, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
				altered, manifest.Candidate.Parent, manifest.Candidate.ParentStateRoot,
				report.PublicBundle.Candidate.Proposal.Target,
				report.PublicBundle.Candidate.Header.StateRoot,
				h2Report.H2.Proposal.Target, h2Report.H2.Header.StateRoot,
				c.Commit, c.RunID, c.Attempt,
			); err == nil {
				t.Fatal("untrusted mutated H1/H2 original proof accepted")
			}
		})
	}
	mutateRemote("H1 forged original wallet", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H1.Candidate.Transfers[0].Amount++
	})
	mutateRemote("H2 substituted parent block", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2.Parent.BlockHash[0] ^= 1
	})
	mutateRemote("H2 omitted executed state history", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2.ParentAccounts[0].Balance++
	})
	mutateRemote("H2 early changed committee", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2.ActiveRoster[0].Power++
	})
	mutateRemote("H2 false signed proposer", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2.Proposal.Signature[0] ^= 1
	})
	mutateRemote("H2 substituted original voter", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2Prevotes[0] = b.H2Prevotes[1]
	})
	mutateRemote("H2 missing signed original voter", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2Prevotes = b.H2Prevotes[:3]
	})
	mutateRemote("H2 insufficient two-of-four PREVOTE QC", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2PrevoteQC = b.H2PrevoteQC[:len(b.H2PrevoteQC)-pqwire.WireSize]
	})
	mutateRemote("H2 PRECOMMIT substituted with PREVOTE QC", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2PrecommitQC = append([]byte(nil), b.H2PrevoteQC...)
	})
	mutateRemote("H2 forged original precommit signature", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2Precommits[1][200] ^= 1
	})
	mutateRemote("H2 wrong original polka witness", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2PolkaWitnesses[3][150] ^= 1
	})
	mutateRemote("H2 additional unapproved signed wallet transfer", func(b *pqwire.GHRunnerExecutedTwoHeightBundle) {
		b.H2.Transfers = append(b.H2.Transfers, b.H1.Candidate.Transfers[0])
	})

	signedRaw, err := os.ReadFile(h2Signed)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(name string, edit func(*executedH2Manifest)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			var candidate executedH2Manifest
			if err := json.Unmarshal(signedRaw, &candidate); err != nil {
				t.Fatal(err)
			}
			edit(&candidate)
			if _, err := checkExecutedH2(c, candidate, true); err == nil {
				t.Fatal("accepted forged H1->H2 signed execution lineage")
			}
		})
	}
	mutate("foreign H1 hash", func(m *executedH2Manifest) {
		m.H2.Candidate.Parent.BlockHash[0] ^= 1
	})
	mutate("wrong H2 poststate", func(m *executedH2Manifest) {
		m.H2.Candidate.Header.StateRoot[0] ^= 1
	})
	mutate("H2 sender injection", func(m *executedH2Manifest) {
		m.H2.Candidate.ParentAccounts[0].Balance++
	})
	mutate("foreign original H1 precommit", func(m *executedH2Manifest) {
		m.H1.Precommits[0][30] ^= 1
	})
	mutate("H2 unscheduled proposer", func(m *executedH2Manifest) {
		m.H2.ProposerSlot = (m.H2.ProposerSlot + 1) % 4
	})
	mutate("H2 opportunistic extra transaction", func(m *executedH2Manifest) {
		m.H2.Candidate.Transfers = m.H1.Candidate.Transfers
	})
	qc2, err := pqwire.ParseExperimentalPhaseCertificate(h2Report.H2PrecommitQC)
	if err != nil {
		t.Fatal(err)
	}
	qc2.Signers = qc2.Signers[:2]
	if pqwire.VerifyPinnedExperimentalPhaseCertificate(
		qc2, pqwire.PurposePrecommit, c.network(), 0, 2, 0,
		h2Report.H2.Proposal.Target, h2Report.H2.Header.RosterRoot,
		h2Manifest.H2.Candidate.ActiveRoster,
	) == nil {
		t.Fatal("accepted two-of-four H2 PRECOMMIT without >2/3 original keys")
	}
	publicRaw, err := os.ReadFile(h2ReportPath)
	if err != nil || strings.Contains(string(publicRaw), "private_seed") ||
		strings.Contains(string(publicRaw), "PrivateKey") {
		t.Fatal("H1->H2 public proof contains secret keys")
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
