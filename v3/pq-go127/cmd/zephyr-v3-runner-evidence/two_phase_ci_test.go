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

// Every PRECOMMIT is signed by the exact key that emitted a separate
// runner's PREVOTE and boot witness; the verifier never forges votes.
func testGHTwoPhase(t *testing.T) (challenge, []runnerReceipt, [][]byte) {
	t.Helper()
	c := challenge{Commit: strings.Repeat("a1", 20), RunID: "123456789", Attempt: "2"}
	receipts := make([]runnerReceipt, 4)
	phases := make([][]byte, 4)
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
		phases[i], err = signedIndependentPrecommit(key, c)
		if err != nil {
			t.Fatal(err)
		}
	}
	return c, receipts, phases
}

func clonePhaseWires(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		out[i] = append([]byte(nil), in[i]...)
	}
	return out
}

func TestV3FourIndependentGHRunnerTwoPhaseRealMLDSAAndNoQuorum(t *testing.T) {
	c, rs, phases := testGHTwoPhase(t)
	report, err := verifyIndependentTwoPhaseRunnerProof(c, rs, phases)
	if err != nil {
		t.Fatalf("genuine two-phase source-only signatures were refused: %v", err)
	}
	if !report.ThreeOfFourVerified || !report.TwoOfFourRejected ||
		!report.ThreeOfFourTwoPhaseVerified || !report.TwoOfFourPrecommitRejected ||
		len(report.PrevoteQCDigest) != 64 || len(report.PrecommitQCDigest) != 64 ||
		report.PrevoteQCDigest == report.PrecommitQCDigest ||
		report.GitHubRunnerJobs != 4 || report.DistinctEphemeralMLDSAKeys != 4 ||
		report.ExecutedBFTFinality || report.DirectPeerTLSVerified ||
		report.IndependentOperators || report.ExternalRosterPinned ||
		report.MainnetAuthorized {
		t.Fatalf("two-phase source-only proof overclaimed or missing evidence: %+v", report)
	}
	for i := range phases {
		vote, err := pqwire.ParseBinary(phases[i])
		if err != nil || vote.Purpose != pqwire.PurposePrecommit {
			t.Fatalf("runner %d did not generate authentic PRECOMMIT ZPQ3", i)
		}
		if _, err := pqwire.ParseExperimentalPhaseCertificate(phases[i]); err == nil {
			t.Fatal("single PRECOMMIT ZPQ3 was decoded as canonical ZPC3 quorum")
		}
	}
	if _, err := verifyIndependentTwoPhaseRunnerProof(c, rs, phases[:3]); err == nil {
		t.Fatal("only 3 of 4 original independently verified runners admitted")
	}
}

func TestV3FourRunnerPRECOMMITReplayRoleAndForgeryRefusal(t *testing.T) {
	c, receipts, originals := testGHTwoPhase(t)
	reject := func(name string, edit func(*challenge, []runnerReceipt, [][]byte)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ctx := c
			rs := cloneReceipts(receipts)
			wires := clonePhaseWires(originals)
			edit(&ctx, rs, wires)
			if _, err := verifyIndependentTwoPhaseRunnerProof(ctx, rs, wires); err == nil {
				t.Fatal("forged, malformed or cross-run PRECOMMIT accepted")
			}
		})
	}
	reject("wrong ML-DSA PRECOMMIT signer", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[1] = append([]byte(nil), p[0]...)
	})
	reject("swapped signer slots", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[0], p[2] = p[2], p[0]
	})
	reject("forged PRECOMMIT signature", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[0][len(p[0])-1] ^= 0x80
	})
	reject("PREVOTE phase substitution", func(_ *challenge, r []runnerReceipt, p [][]byte) {
		p[0] = append([]byte(nil), r[0].PrevoteZPQ...)
	})
	reject("unknown classical phase or purpose", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[0][4] = byte(pqwire.PurposeVote)
	})
	reject("wrong SHA source challenge", func(c *challenge, _ []runnerReceipt, _ [][]byte) {
		c.Commit = strings.Repeat("b2", 20)
	})
	reject("cross-run replay attempt", func(c *challenge, _ []runnerReceipt, _ [][]byte) {
		c.Attempt = "3"
	})
	reject("wrong target", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[0][61] ^= 1
	})
	reject("wrong round", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[2][60] ^= 1
	})
	reject("wrong epoch", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[2][44] ^= 1
	})
	reject("legacy 64-byte signature", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[3] = p[3][:64]
	})
	reject("missing fourth phase", func(_ *challenge, _ []runnerReceipt, p [][]byte) {
		p[3] = nil
	})
	reject("missing fourth runner", func(_ *challenge, r []runnerReceipt, _ [][]byte) {
		r[3].BootID = r[2].BootID
	})
}

func TestV3FourRunnerDetachedPRECOMMITExactFilesAndCLI(t *testing.T) {
	c, rs, phases := testGHTwoPhase(t)
	dir := t.TempDir()
	for i := range rs {
		receipt, err := json.Marshal(rs[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("validator-%d.json", i)), receipt, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("precommit-%d.zpq3", i)), phases[i], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := readIndependentPrecommit(dir)
	if err != nil || len(loaded) != 4 {
		t.Fatalf("genuine detached public-only PRECOMMIT files were rejected: %v", err)
	}
	var out, stderr bytes.Buffer
	output := filepath.Join(t.TempDir(), "two-phase-source-only.json")
	code := run([]string{
		"verify", "-sha", c.Commit, "-run", c.RunID,
		"-attempt", c.Attempt, "-dir", dir, "-phase-dir", dir, "-out", output,
	}, &out, &stderr)
	if code != 0 {
		t.Fatalf("detached signed source-only verifier failed: %d %q", code, stderr.String())
	}
	raw, err := os.ReadFile(output)
	if err != nil || !bytes.Contains(raw, []byte(`"three_of_four_two_phase_signatures_verified":true`)) ||
		!bytes.Contains(raw, []byte(`"two_of_four_precommit_signatures_rejected":true`)) ||
		!bytes.Contains(raw, []byte(`"mainnet_authorized":false`)) ||
		bytes.Contains(raw, []byte("private_key")) {
		t.Fatal("missing or unsafe public-only two-phase verifier report")
	}
	// The existing 8-field Cloudflare receipt remains schema-compatible.
	jsonReceipt, err := os.ReadFile(filepath.Join(dir, "validator-0.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeReceipt(jsonReceipt); err != nil {
		t.Fatal("existing Cloudflare OIDC receipt schema was broken")
	}
	t.Run("symlink refused", func(t *testing.T) {
		path := filepath.Join(dir, "precommit-2.zpq3")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "precommit-1.zpq3"), path); err != nil {
			t.Fatal(err)
		}
		if _, err := readIndependentPrecommit(dir); err == nil {
			t.Fatal("symlink to another public PRECOMMIT accepted")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, phases[2][:100], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readIndependentPrecommit(dir); err == nil {
			t.Fatal("truncated public PRECOMMIT evidence accepted")
		}
	})
}

func TestV3SingleRunnerDetachedPRECOMMITNeverLeaksOrOverwritesKey(t *testing.T) {
	c := challenge{Commit: strings.Repeat("c3", 20), RunID: "12345", Attempt: "1"}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "precommit-0.zpq3")
	if err := writeIndependentPrecommit(path, key, c); err != nil {
		t.Fatalf("could not write public-only phase: %v", err)
	}
	if err := writeIndependentPrecommit(path, key, c); err == nil {
		t.Fatal("same runner phase file was silently overwritten")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) != pqwire.WireSize {
		t.Fatal("detached phase was not a fixed-size ZPQ3 vote")
	}
	evidence, err := pqwire.ParseBinary(raw)
	if err != nil || evidence.Purpose != pqwire.PurposePrecommit ||
		verifyEvidence(evidence, pqwire.PurposePrecommit, c, c.target()) != nil {
		t.Fatal("detached phase is not a genuine isolated PRECOMMIT signature")
	}
}
