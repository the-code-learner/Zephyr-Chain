package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// These are source-only generated signatures. The REAL workflow instead
// keeps original GitHub-hosted private keys on four separate live runners.
func TestV3LiveOriginalConditionalTwoPhasePublicBundleReadyForFlyVerification(t *testing.T) {
	c, keys, receipts, _, prevoteQC, commits, witnesses := testLiveConditional(t)
	directory := t.TempDir()
	for slot, receipt := range receipts {
		if err := writeJSON(filepath.Join(directory, fmt.Sprintf("validator-%d.json", slot)), receipt); err != nil {
			t.Fatal(err)
		}
		if err := writeLiveBytes(filepath.Join(directory, fmt.Sprintf("precommit-%d.zpq3", slot)), commits[slot]); err != nil {
			t.Fatal(err)
		}
		if err := writeLiveBytes(filepath.Join(directory, fmt.Sprintf("polka-witness-%d.zpq3", slot)), witnesses[slot]); err != nil {
			t.Fatal(err)
		}
	}
	polkaPath := filepath.Join(directory, "polka.zpc3")
	if err := writeLiveBytes(polkaPath, prevoteQC); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_SHA", c.Commit)
	t.Setenv("GITHUB_RUN_ID", c.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", c.Attempt)

	makeArgs := func(path string) []string {
		return []string{
			"live-export-gh-fly-conditional",
			"-sha", c.Commit, "-run", c.RunID, "-attempt", c.Attempt,
			"-dir", directory, "-qc", polkaPath, "-out", path,
		}
	}
	outPath := filepath.Join(t.TempDir(), "public-conditional-for-fly.json")
	var logs bytes.Buffer
	if code := run(makeArgs(outPath), &logs, &logs); code != 0 {
		t.Fatalf("public original-run conditional PRECOMMIT export rejected: %s", logs.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || len(raw) > 100000 || !json.Valid(raw) {
		t.Fatalf("public two-phase source packet invalid: %v", err)
	}
	for i, key := range keys {
		if bytes.Contains(raw, key.Bytes()) {
			t.Fatalf("original private key %d leaked into PUBLIC Fly packet", i)
		}
	}
	var bundle pqwire.GHRunnerConditionalPhaseBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	prevoteDigest, precommitDigest, root, err := pqwire.VerifyOriginalGHRunnerConditionalPhases(
		bundle, c.Commit, c.RunID, c.Attempt,
	)
	if err != nil || prevoteDigest != sha256.Sum256(prevoteQC) ||
		precommitDigest != sha256.Sum256(bundle.PrecommitQC) || root == ([32]byte{}) {
		t.Fatalf("Fly-compatible original signer two-phase packet failed independent verification: %v", err)
	}
	if len(bundle.Polka.Hosts) != 4 || len(bundle.PolkaWitnesses) != 4 {
		t.Fatal("lost original host identities or same-key polka witnesses")
	}
	if code := run(makeArgs(outPath), &logs, &logs); code == 0 {
		t.Fatal("duplicate same-run Fly packet overwrote immutable public evidence")
	}
	bundle.PolkaWitnesses[0] = bundle.PolkaWitnesses[1]
	if _, _, _, err := pqwire.VerifyOriginalGHRunnerConditionalPhases(
		bundle, c.Commit, c.RunID, c.Attempt,
	); err == nil {
		t.Fatal("Fly verifier accepted wrong original key polka acknowledgement")
	}
	wrong := makeArgs(filepath.Join(t.TempDir(), "foreign-scope.json"))
	wrong[4] = "123456789987654321"
	if code := run(wrong, &logs, &logs); code == 0 {
		t.Fatal("foreign GitHub run replayed original conditional two-phase packet")
	}
	if err := os.Remove(filepath.Join(directory, "polka-witness-3.zpq3")); err != nil {
		t.Fatal(err)
	}
	if code := run(makeArgs(filepath.Join(t.TempDir(), "missing-witness.json")), &logs, &logs); code == 0 {
		t.Fatal("missing fourth original polka witness exported as valid Fly packet")
	}
}
