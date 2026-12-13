package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func testLiveConditional(t *testing.T) (challenge, []*mldsa.PrivateKey, []runnerReceipt, []pqwire.Validator, []byte, [][]byte, [][]byte) {
	t.Helper()
	c := challenge{Commit: strings.Repeat("cd", 20), RunID: "123456789", Attempt: "1"}
	keys := make([]*mldsa.PrivateKey, 4)
	receipts := make([]runnerReceipt, 4)
	roster := make([]pqwire.Validator, 4)
	for i := 0; i < 4; i++ {
		var err error
		keys[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		boot := fmt.Sprintf("1a2b3c4d-1234-4321-8765-%012x", i+1)
		receipts[i], err = newReceipt(keys[i], c, i, boot)
		if err != nil {
			t.Fatal(err)
		}
		roster[i] = pqwire.Validator{PublicKey: keys[i].PublicKey().Bytes(), Power: 1}
	}
	qc, err := buildLivePolka(c, receipts, roster)
	if err != nil {
		t.Fatal(err)
	}
	commit, witness := make([][]byte, 4), make([][]byte, 4)
	for i := 0; i < 4; i++ {
		commit[i], witness[i], err = conditionalLivePrecommit(
			keys[i], c, i, receipts, roster, qc)
		if err != nil {
			t.Fatalf("legitimate original key %d refused actual signed polka: %v", i, err)
		}
	}
	return c, keys, receipts, roster, qc, commit, witness
}

func TestV3LiveOriginalFourVMKeysOnlyPRECOMMITAfterVerifiedPolkaAndSignedQCDigest(t *testing.T) {
	c, keys, receipts, roster, qc, commits, witnesses := testLiveConditional(t)
	report, err := verifyLiveConditionalEvidence(c, receipts, roster, qc, commits, witnesses)
	if err != nil || !report.OriginalKeyConditional ||
		!report.ThreeOfFourPrevote || !report.TwoOfFourPrevoteRejected ||
		!report.ThreeOfFourPrecommit || !report.TwoOfFourPrecommitRejected ||
		report.ConditionalQCWitnesses != 4 ||
		report.DistinctMLDSAKeys != 4 || report.AuthenticatedBootIDs != 4 ||
		len(report.PrevoteQCSHA256) != 64 || len(report.PrecommitQCSHA256) != 64 ||
		!report.OnlyGitHubArtifactRelay ||
		report.DirectPeerHybridTLS || report.IndependentOperators ||
		report.ExternalRosterPinned || report.ExecutedBFTFinality ||
		report.MainnetAuthorized {
		t.Fatalf("real conditional signed polka incorrectly accepted/overclaimed: %+v %v", report, err)
	}
	for i := 0; i < 4; i++ {
		e, err := pqwire.ParseBinary(witnesses[i])
		if err != nil || e.Purpose != pqwire.PurposeWitness ||
			!bytes.Equal(e.PublicKey, keys[i].PublicKey().Bytes()) ||
			e.VerifyCryptographic(c.network(), 0, pqwire.PurposeWitness) != nil {
			t.Fatal("original signing key failed to sign actual per-run polka digest")
		}
	}
}

func TestV3LiveConditionalOriginalHostSignerRefusesAnyForgedOrUnderQuorumPolka(t *testing.T) {
	c, keys, receipts, roster, qc, _, _ := testLiveConditional(t)
	alter := func(name string, c challenge, slot int, rs []runnerReceipt, root []pqwire.Validator, proof []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, _, err := conditionalLivePrecommit(
				keys[0], c, slot, rs, root, proof); err == nil {
				t.Fatal("forged, unpinned or non-quorum polka authorized original key")
			}
		})
	}
	alter("missing polka", c, 0, receipts, roster, nil)
	alter("classical 64-byte polka", c, 0, receipts, roster, qc[:64])
	alter("other original signing key", c, 1, receipts, roster, qc)
	alter("missing validator", c, 0, receipts[:3], roster[:3], qc)
	next := c
	next.Attempt = "2"
	alter("new run attempt", next, 0, receipts, roster, qc)
	wrongTarget := append([]byte(nil), qc...)
	wrongTarget[61] ^= 0x80
	alter("forged signed target", c, 0, receipts, roster, wrongTarget)
	wrongPhase := append([]byte(nil), qc...)
	wrongPhase[4] = byte(pqwire.PurposePrecommit)
	alter("reflected PRECOMMIT QC", c, 0, receipts, roster, wrongPhase)
	under, err := pqwire.ParseExperimentalPhaseCertificate(qc)
	if err != nil {
		t.Fatal(err)
	}
	under.Signers = under.Signers[:2]
	underBytes, err := under.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	alter("2 of 4 genuine signatures", c, 0, receipts, roster, underBytes)
	substitute := append([]runnerReceipt(nil), receipts...)
	substitute[0] = receipts[1]
	alter("replaced original prevote", c, 0, substitute, roster, qc)
	shiftedRoster := append([]pqwire.Validator(nil), roster...)
	shiftedRoster[1] = roster[2]
	alter("roster key substitution", c, 0, receipts, shiftedRoster, qc)
}

func TestV3LiveIndependentFifthGHVerifierRefusesSwappedQCHostAndPhase(t *testing.T) {
	c, _, originals, roster, qc, commits, witnesses := testLiveConditional(t)
	reject := func(name string, edit func(*challenge, []runnerReceipt, []pqwire.Validator, *[]byte, [][]byte, [][]byte)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ctx := c
			rs := cloneReceipts(originals)
			root := append([]pqwire.Validator(nil), roster...)
			polka := append([]byte(nil), qc...)
			phases := clonePhaseWires(commits)
			proofs := clonePhaseWires(witnesses)
			edit(&ctx, rs, root, &polka, phases, proofs)
			if _, err := verifyLiveConditionalEvidence(ctx, rs, root, polka, phases, proofs); err == nil {
				t.Fatal("fake conditional GitHub signed phase bridge passed independent verifier")
			}
		})
	}
	reject("untrusted GitHub run replay", func(c *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, _ [][]byte, _ [][]byte) {
		c.RunID = "111111111"
	})
	reject("missing fourth signer", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, p [][]byte, _ [][]byte) {
		p[3] = nil
	})
	reject("PREVOTE reflected as PRECOMMIT", func(_ *challenge, r []runnerReceipt, _ []pqwire.Validator, _ *[]byte, p [][]byte, _ [][]byte) {
		p[1] = r[1].PrevoteZPQ
	})
	reject("swap two independent host commits", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, p [][]byte, _ [][]byte) {
		p[0], p[2] = p[2], p[0]
	})
	reject("signature tampering", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, p [][]byte, _ [][]byte) {
		p[2][len(p[2])-1] ^= 0x40
	})
	reject("polka not original coordinator QC", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, q *[]byte, _ [][]byte, _ [][]byte) {
		(*q)[61] ^= 1
	})
	reject("missing polka witness", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, _ [][]byte, p [][]byte) {
		p[0] = nil
	})
	reject("witness reflects other signer", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, _ [][]byte, p [][]byte) {
		p[1] = p[2]
	})
	reject("witness signature changed", func(_ *challenge, _ []runnerReceipt, _ []pqwire.Validator, _ *[]byte, _ [][]byte, p [][]byte) {
		p[3][len(p[3])-1] ^= 0x20
	})
	reject("same Linux VM boot ID", func(_ *challenge, r []runnerReceipt, _ []pqwire.Validator, _ *[]byte, _ [][]byte, _ [][]byte) {
		r[3].BootID = r[1].BootID
	})
}

func TestV3LiveGHArtifactsArePublicOnlyAndKeysStayLocalExclusive0600(t *testing.T) {
	c, keys, receipts, roster, qc, commits, witness := testLiveConditional(t)
	root := t.TempDir()
	t.Setenv("RUNNER_TEMP", root)
	path, err := liveKeyFile(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := createLiveRunnerKey(path, keys[0]); err != nil {
		t.Fatal(err)
	}
	if err := createLiveRunnerKey(path, keys[0]); err == nil {
		t.Fatal("overwrote ephemeral local signing seed")
	}
	key, err := loadLiveRunnerKey(path)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), keys[0].PublicKey().Bytes()) {
		t.Fatalf("source-only original VM seed not locally reconstructable: %v", err)
	}
	publicDir := t.TempDir()
	for i, r := range receipts {
		if err := writeJSON(filepath.Join(publicDir, fmt.Sprintf("validator-%d.json", i)), r); err != nil {
			t.Fatal(err)
		}
		if err := writeLiveBytes(filepath.Join(publicDir, fmt.Sprintf("precommit-%d.zpq3", i)), commits[i]); err != nil {
			t.Fatal(err)
		}
		if err := writeLiveBytes(filepath.Join(publicDir, fmt.Sprintf("polka-witness-%d.zpq3", i)), witness[i]); err != nil {
			t.Fatal(err)
		}
	}
	polkaPath := filepath.Join(publicDir, "polka.zpc3")
	if err := writeLiveBytes(polkaPath, qc); err != nil {
		t.Fatal(err)
	}
	read, loadedRoster, _, err := readLiveReceipts(c, publicDir)
	if err != nil || len(read) != 4 || len(loadedRoster) != len(roster) {
		t.Fatalf("fixed public source-scoped receipts invalid: %v", err)
	}
	output := filepath.Join(t.TempDir(), "live-report.json")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_SHA", c.Commit)
	t.Setenv("GITHUB_RUN_ID", c.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", c.Attempt)
	var out, stderr bytes.Buffer
	if code := run([]string{"live-verify", "-sha", c.Commit, "-run", c.RunID,
		"-attempt", c.Attempt, "-dir", publicDir, "-qc", polkaPath, "-out", output}, &out, &stderr); code != 0 {
		t.Fatalf("public-only original key conditional evidence invalid: %d %q", code, stderr.String())
	}
	raw, err := os.ReadFile(output)
	if err != nil || !json.Valid(raw) ||
		!bytes.Contains(raw, []byte(`"original_key_conditional_polka_evidence_verified":true`)) ||
		!bytes.Contains(raw, []byte(`"executed_bft_finality_verified":false`)) ||
		bytes.Contains(raw, []byte("private_key")) ||
		bytes.Contains(raw, keys[0].Bytes()) {
		t.Fatal("GitHub verifier report missing conditional proof or leaked private signing seed")
	}
	alias := filepath.Join(publicDir, "alias")
	if err := os.Symlink(path, alias); err == nil {
		if _, err := loadLiveRunnerKey(alias); err == nil {
			t.Fatal("runner seed symlink was accepted")
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiveRunnerKey(path); err == nil {
		t.Fatal("world-readable original runner key was accepted")
	}
}

func TestV3LiveUntrustedGHActionsHostNeverSigns(t *testing.T) {
	c, _, _, _, _, _, _ := testLiveConditional(t)
	t.Setenv("GITHUB_ACTIONS", "false")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_SHA", c.Commit)
	t.Setenv("GITHUB_RUN_ID", c.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", c.Attempt)
	t.Setenv("GH_SLOT", "0")
	t.Setenv("RUNNER_TEMP", t.TempDir())
	var out, errOut bytes.Buffer
	output := filepath.Join(t.TempDir(), "public.json")
	if code := run([]string{"live-emit", "-sha", c.Commit, "-run", c.RunID,
		"-attempt", c.Attempt, "-slot", "0", "-out", output}, &out, &errOut); code == 0 {
		t.Fatal("untrusted GitHub runner environment minted new FIPS204 signing key")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("untrusted GitHub runner wrote public vote")
	}
}


func TestV3LiveOriginalFourVMExportPublicQCForActualFlyVerifier(t *testing.T) {
	c, _, receipts, _, qc, _, _ := testLiveConditional(t)
	directory := t.TempDir()
	for slot, receipt := range receipts {
		if err := writeJSON(filepath.Join(directory, fmt.Sprintf("validator-%d.json", slot)), receipt); err != nil {
			t.Fatal(err)
		}
	}
	qcPath := filepath.Join(directory, "polka.zpc3")
	if err := writeLiveBytes(qcPath, qc); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(directory, "gh-fly-polka.json")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_SHA", c.Commit)
	t.Setenv("GITHUB_RUN_ID", c.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", c.Attempt)
	args := []string{"live-export-gh-fly",
		"-sha", c.Commit, "-run", c.RunID, "-attempt", c.Attempt,
		"-dir", directory, "-qc", qcPath, "-out", outPath}
	var logs bytes.Buffer
	if code := run(args, &logs, &logs); code != 0 {
		t.Fatalf("real original four-runner public QC could not be exported for Fly: %s", logs.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || len(raw) >= 80000 {
		t.Fatalf("original four-runner Fly bundle missing or oversized: %v", err)
	}
	var bundle pqwire.GHRunnerPolkaBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(qc, bundle.PrevoteQC) {
		t.Fatal("original GH coordinator changed the canonical signed 3/4 QC")
	}
	if _, _, err := pqwire.VerifyOriginalGHRunnerPolka(bundle, c.Commit, c.RunID, c.Attempt); err != nil {
		t.Fatalf("original GH public bundle rejected by actual Fly verifier: %v", err)
	}
	if code := run(args, &logs, &logs); code == 0 {
		t.Fatal("second original source-run export overwrote publicly published immutable QC")
	}
	wrong := append([]string(nil), args...)
	wrong[4] = "123456790"
	if code := run(wrong, &logs, &logs); code == 0 {
		t.Fatal("wrong original GitHub run was allowed to export old signed 3/4 QC")
	}
}
