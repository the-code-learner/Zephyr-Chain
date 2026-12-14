package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV3GHFlySixOriginalGHVMsH1H2PublicPacketRequiresIndependentOperatorBeforeAnyFly(t *testing.T) {
	source := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	b, approved, requester := testOriginalExecutedH1H2TLSFixture(t, source)
	workspace, temp := t.TempDir(), t.TempDir()
	t.Setenv("GITHUB_WORKSPACE", workspace)
	t.Setenv("RUNNER_TEMP", temp)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
	t.Setenv("GITHUB_SHA", source.SHA)
	t.Setenv("GITHUB_RUN_ID", source.Run)
	t.Setenv("GITHUB_RUN_ATTEMPT", source.Attempt)
	t.Setenv("ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY", "1")
	if err := os.Mkdir(filepath.Join(workspace, "public"), 0700); err != nil {
		t.Fatal(err)
	}
	publicFile := filepath.Join(workspace, "public", "original-gh-fly-executed-h1-h2-public-bundle.json")
	raw, err := json.Marshal(b)
	if err != nil || len(raw) >= maxOriginalExecutedTwoHeightTransportBytes {
		t.Fatal("original four-key full signed H1/H2 public packet too large", err)
	}
	if err := os.WriteFile(publicFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinnedGHKeyFile(), requester.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	adminValues := operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: source.SHA, RunID: source.Run, Attempt: source.Attempt,
		GHRequesterSHA256: approved.PinnedGHKeyHash,
		H0:                approved.ExecutedParentPin,
		H0StateRoot:       approved.ExecutedParentStateRoot,
		H1BlockHash:       approved.ExecutedTipBlockHash,
		H1StateRoot:       approved.ExecutedTipStateRoot,
		H2BlockHash:       approved.ExecutedH2BlockHash,
		H2StateRoot:       approved.ExecutedH2StateRoot,
	}
	enrollment, expectedAuthority := testSignOperatorTwoHeightPins(t, source, adminValues)
	enrollmentJSON, err := json.Marshal(enrollment)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256", hex.EncodeToString(expectedAuthority[:]))
	t.Setenv("ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64", base64.StdEncoding.EncodeToString(enrollmentJSON))
	args := []string{
		"-mode=verify-executed-h2", "-sha=" + source.SHA,
		"-run=" + source.Run, "-attempt=" + source.Attempt,
		"-polka-file=" + publicFile,
	}
	var out, errOut bytes.Buffer
	if got := run(args, &out, &errOut); got != 0 ||
		!strings.Contains(out.String(), "NO Fly launched") {
		t.Fatalf("signed original six GH VM H1/H2 + separate ML-DSA operator enrollment refused before provider spend: exit=%d stderr=%s stdout=%s", got, errOut.String(), out.String())
	}
	independent, decoded, err := preflightOriginalH2Outbound(source, requester, publicFile)
	if err != nil || !independent.OperatorPinEnrollmentVerified ||
		!independent.RequireExecutedH2 || decoded == nil ||
		decoded.H1.Candidate.Proposal.Target != b.H1.Candidate.Proposal.Target ||
		decoded.H2.Proposal.Target != b.H2.Proposal.Target {
		t.Fatal("trusted off-path signed original H1/H2 was not independently replayed and pinned")
	}
	refuse := func(name string, change func(), rollback func()) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			change()
			defer rollback()
			out.Reset()
			errOut.Reset()
			if got := run(args, &out, &errOut); got == 0 {
				t.Fatal("untrusted GH H1/H2 source, operator or original private GH signer was accepted")
			}
		})
	}
	resetEnv := func(key string, value string, modified string) (func(), func()) {
		return func() { os.Setenv(key, modified) }, func() { os.Setenv(key, value) }
	}
	for _, tc := range []struct{ name, key, value string }{
		{"H2 opt-in disabled", "ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY", "0"},
		{"independent operator key missing", "ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256", ""},
		{"operator key spoofed as GH client", "ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256", hex.EncodeToString(approved.PinnedGHKeyHash[:])},
		{"operator key foreign", "ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256", strings.Repeat("f", 64)},
		{"signed operator pins absent", "ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64", ""},
		{"signed operator pins malformed", "ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64", "Zm9v"},
		{"not original protected GH runner", "GITHUB_EVENT_NAME", "push"},
		{"different original GH repository", "GITHUB_REPOSITORY", "attacker/Zephyr-Chain"},
	} {
		key := tc.key
		old := os.Getenv(key)
		ch, rb := resetEnv(key, old, tc.value)
		refuse(tc.name, ch, rb)
	}
	foreignProof := b
	foreignProof.H2Precommits = append([][]byte(nil), b.H2Precommits...)
	foreignProof.H2Precommits[0] = append([]byte(nil), b.H2Precommits[0]...)
	foreignProof.H2Precommits[0][150] ^= 1
	altered, err := json.Marshal(foreignProof)
	if err != nil {
		t.Fatal(err)
	}
	refuse("tampered original H2 PRECOMMIT", func() { os.WriteFile(publicFile, altered, 0600) }, func() { os.WriteFile(publicFile, raw, 0600) })
	refuse("foreign source packet path", func() { os.Rename(publicFile, publicFile+".old") }, func() { os.Rename(publicFile+".old", publicFile) })
	refuse("foreign original GH transport signer", func() {
		other, e := mldsa.GenerateKey(mldsa.MLDSA65())
		if e != nil {
			t.Fatal(e)
		}
		os.WriteFile(pinnedGHKeyFile(), other.Bytes(), 0600)
	}, func() { os.WriteFile(pinnedGHKeyFile(), requester.Bytes(), 0600) })
	refuse("GH SHA was replaced after original signature", func() { os.Setenv("GITHUB_SHA", strings.Repeat("b", 40)) }, func() { os.Setenv("GITHUB_SHA", source.SHA) })
	out.Reset()
	errOut.Reset()
	if got := run(args, &out, &errOut); got != 0 {
		t.Fatalf("refused authentic restored signed source and operator trust after hostile trials: %d %q", got, errOut.String())
	}
}
