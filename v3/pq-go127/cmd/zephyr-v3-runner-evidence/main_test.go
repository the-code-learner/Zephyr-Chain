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

func testGHEvidence(t *testing.T) (challenge, []runnerReceipt) {
	t.Helper()
	c := challenge{
		Commit:  strings.Repeat("a1", 20),
		RunID:   "123456789",
		Attempt: "2",
	}
	receipts := make([]runnerReceipt, 4)
	for i := range receipts {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		boot := fmt.Sprintf("f1234567-0000-4000-8000-%012x", i+1)
		receipts[i], err = newReceipt(key, c, i, boot)
		if err != nil {
			t.Fatal(err)
		}
	}
	return c, receipts
}

func cloneReceipts(receipts []runnerReceipt) []runnerReceipt {
	copied := append([]runnerReceipt(nil), receipts...)
	for i := range copied {
		copied[i].PrevoteZPQ = append([]byte(nil), copied[i].PrevoteZPQ...)
		copied[i].HostZPQ = append([]byte(nil), copied[i].HostZPQ...)
	}
	return copied
}

func TestV3FourGHRunnerRealMLDSASignedThreeOfFourPrevoteAndTwoOfFourNoQuorum(t *testing.T) {
	c, proofs := testGHEvidence(t)
	report, err := verifyReceipts(c, proofs)
	if err != nil {
		t.Fatalf("four real independent-key ML-DSA receipts refused: %v", err)
	}
	if report.GitHubRunnerJobs != 4 ||
		report.DistinctReportedBootIDs != 4 ||
		report.DistinctEphemeralMLDSAKeys != 4 ||
		!report.ThreeOfFourVerified || !report.TwoOfFourRejected ||
		report.MainnetAuthorized || report.ExecutedBFTFinality ||
		report.DirectPeerTLSVerified || report.IndependentOperators ||
		report.ExternalRosterPinned ||
		len(report.QuorumRosterRoot) != 64 || len(report.PrevoteQCDigest) != 64 {
		t.Fatalf("CI/source-only quorum overclaimed production guarantees: %+v", report)
	}
	// The phase is PREVOTE, never a PRECOMMIT QC/finality certificate.
	if _, err := pqwire.ParseExperimentalPhaseCertificate(proofs[0].PrevoteZPQ); err == nil {
		t.Fatal("ZPQ3 single vote masqueraded as ZPC3 phase QC")
	}
	if _, err := verifyReceipts(c, proofs[:3]); err == nil {
		t.Fatal("missing fourth CI runner passed the strict four-host provenance gate")
	}
	if _, err := newReceipt(nil, c, 0, proofs[0].BootID); err == nil {
		t.Fatal("no ML-DSA key accepted for independent runner receipt")
	}
}

func TestV3FourGHRunnerRefusesForgedOrClonedHostVotes(t *testing.T) {
	c, originals := testGHEvidence(t)
	reject := func(name string, edit func(*challenge, []runnerReceipt)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ctx := c
			cases := cloneReceipts(originals)
			edit(&ctx, cases)
			if _, err := verifyReceipts(ctx, cases); err == nil {
				t.Fatal("forged, cloned, rolled-back or hostile GH runner evidence accepted")
			}
		})
	}
	reject("same Linux boot ID of two alleged hosts", func(_ *challenge, r []runnerReceipt) {
		r[1].BootID = r[0].BootID
	})
	reject("cloned validator ML-DSA key", func(_ *challenge, r []runnerReceipt) {
		r[1].PrevoteZPQ = append([]byte(nil), r[0].PrevoteZPQ...)
		r[1].HostZPQ = append([]byte(nil), r[0].HostZPQ...)
	})
	reject("copy another matrix slot", func(_ *challenge, r []runnerReceipt) {
		r[2].Slot = 1
	})
	reject("wrong source SHA", func(c *challenge, _ []runnerReceipt) {
		c.Commit = strings.Repeat("b2", 20)
	})
	reject("same source but wrong run attempt", func(c *challenge, _ []runnerReceipt) {
		c.Attempt = "3"
	})
	reject("replayed run ID", func(c *challenge, _ []runnerReceipt) {
		c.RunID = "987654321"
	})
	reject("forged pre-vote signature", func(_ *challenge, r []runnerReceipt) {
		r[0].PrevoteZPQ[len(r[0].PrevoteZPQ)-1] ^= 0x80
	})
	reject("forged signed host witness", func(_ *challenge, r []runnerReceipt) {
		r[0].HostZPQ[len(r[0].HostZPQ)-1] ^= 0x40
	})
	reject("incorrect signed phase purpose", func(_ *challenge, r []runnerReceipt) {
		r[0].PrevoteZPQ[4] = byte(pqwire.PurposePrecommit)
	})
	reject("legacy ordinary V2-like vote phase", func(_ *challenge, r []runnerReceipt) {
		r[0].PrevoteZPQ[4] = byte(pqwire.PurposeVote)
	})
	reject("classical 64-byte signature", func(_ *challenge, r []runnerReceipt) {
		r[0].PrevoteZPQ = r[0].PrevoteZPQ[:64]
	})
	reject("rewritten boot ID without matching signed proof", func(_ *challenge, r []runnerReceipt) {
		r[0].BootID = "f1234567-0000-4000-8000-0000000000ff"
	})
	reject("synthetic all-zero boot ID", func(_ *challenge, r []runnerReceipt) {
		r[0].BootID = "00000000-0000-0000-0000-000000000000"
	})
	reject("mainnet production flag", func(_ *challenge, r []runnerReceipt) {
		r[0].Production = true
	})
	reject("wrong network", func(_ *challenge, r []runnerReceipt) {
		r[2].PrevoteZPQ[5] ^= 1
	})
	reject("wrong epoch", func(_ *challenge, r []runnerReceipt) {
		r[0].PrevoteZPQ[44] ^= 1
	})
	reject("different height", func(_ *challenge, r []runnerReceipt) {
		r[1].PrevoteZPQ[52] ^= 1
	})
	reject("different round", func(_ *challenge, r []runnerReceipt) {
		r[1].PrevoteZPQ[60] ^= 1
	})
	reject("different signed target", func(_ *challenge, r []runnerReceipt) {
		r[3].PrevoteZPQ[61] ^= 1
	})
}

func TestV3FourGHRunnerStrictReceiptWireAndCanonicalRunIdentity(t *testing.T) {
	c, rs := testGHEvidence(t)
	raw, err := json.Marshal(rs[0])
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeReceipt(raw)
	if err != nil || parsed.Commit != rs[0].Commit || parsed.Slot != 0 {
		t.Fatalf("genuine bounded source-only receipt rejected: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	delete(obj, "linux_boot_id")
	missing, _ := json.Marshal(obj)
	if _, err := decodeReceipt(missing); err == nil {
		t.Fatal("missing host provenance accepted")
	}
	obj["linux_boot_id"] = json.RawMessage(`"f1234567-0000-4000-8000-000000000001"`)
	obj["unsupported_mainnet"] = json.RawMessage("true")
	unknown, _ := json.Marshal(obj)
	if _, err := decodeReceipt(unknown); err == nil {
		t.Fatal("unrecognized mainnet metadata accepted")
	}
	double := append([]byte(`{"slot":0,"slot":1,`), raw[1:]...)
	if _, err := decodeReceipt(double); err == nil {
		t.Fatal("duplicate JSON slot accepted")
	}
	for _, bad := range [][]byte{
		nil, []byte("ZQC3"), append(append([]byte(nil), raw...), '{'),
		bytes.Repeat([]byte{'a'}, maxReceiptSize+1),
	} {
		if _, err := decodeReceipt(bad); err == nil {
			t.Fatal("unbounded/invalid runner receipt passed")
		}
	}
	for _, invalid := range []challenge{
		{Commit: "0", RunID: c.RunID, Attempt: c.Attempt},
		{Commit: strings.ToUpper(c.Commit), RunID: c.RunID, Attempt: c.Attempt},
		{Commit: c.Commit, RunID: "00", Attempt: c.Attempt},
		{Commit: c.Commit, RunID: "0", Attempt: c.Attempt},
		{Commit: c.Commit, RunID: c.RunID, Attempt: "01"},
		{Commit: c.Commit, RunID: c.RunID, Attempt: "0"},
	} {
		if invalid.validate() == nil {
			t.Fatalf("noncanonical source/Actions run ID accepted: %+v", invalid)
		}
	}
}

func TestV3FourGHRunnerCLIRefusesHostAliasAndEmitsOnlyPublicEvidence(t *testing.T) {
	c, rs := testGHEvidence(t)
	dir := t.TempDir()
	for i, r := range rs {
		path := filepath.Join(dir, fmt.Sprintf("validator-%d.json", i))
		raw, err := json.Marshal(r)
		if err != nil || os.WriteFile(path, raw, 0o600) != nil {
			t.Fatal("could not write public-only fixture")
		}
	}
	runVerify := func(directory, dest string) (int, string) {
		var out, stderr bytes.Buffer
		code := run([]string{
			"verify", "-sha", c.Commit, "-run", c.RunID,
			"-attempt", c.Attempt, "-dir", directory, "-out", dest,
		}, &out, &stderr)
		return code, out.String()
	}
	good := filepath.Join(t.TempDir(), "evidence-report.json")
	status, stdout := runVerify(dir, good)
	if status != 0 || !strings.Contains(stdout, `"mainnet_authorized":false`) {
		t.Fatalf("source-only 4/4 verified report refused or mislabeled: %d %q", status, stdout)
	}
	report, err := os.ReadFile(good)
	if err != nil || !bytes.Contains(report, []byte(`"three_of_four_real_prevote_signatures_verified":true`)) {
		t.Fatal("verified 3/4 source-only PREVOTE receipt report missing")
	}
	if bytes.Contains(report, []byte("private_key")) {
		t.Fatal("private-key material leaked into GH verification report")
	}
	t.Setenv("GITHUB_ACTIONS", "false")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_SHA", c.Commit)
	t.Setenv("GITHUB_RUN_ID", c.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", c.Attempt)
	var out, stderr bytes.Buffer
	if run([]string{
		"emit", "-sha", c.Commit, "-run", c.RunID,
		"-attempt", c.Attempt, "-slot", "0",
		"-out", filepath.Join(t.TempDir(), "unauthorized.json"),
	}, &out, &stderr) == 0 {
		t.Fatal("non-GitHub host emitted purported independent-runner evidence")
	}
	if run([]string{
		"start-mainnet", "-sha", c.Commit, "-run", c.RunID,
		"-attempt", c.Attempt, "-out", filepath.Join(t.TempDir(), "mainnet"),
	}, &out, &stderr) == 0 {
		t.Fatal("mainnet or validator-daemon mode accidentally exposed")
	}

	// A symlinked public receipt cannot substitute for a matrix slot.
	os.Remove(filepath.Join(dir, "validator-2.json"))
	if err := os.Symlink(filepath.Join(dir, "validator-1.json"),
		filepath.Join(dir, "validator-2.json")); err == nil {
		if code, _ := runVerify(dir, filepath.Join(t.TempDir(), "bad.json")); code == 0 {
			t.Fatal("symlinked GH runner receipt passed provenance gate")
		}
	}
}
