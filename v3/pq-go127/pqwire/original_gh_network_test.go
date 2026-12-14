package pqwire

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestOriginalGHRunnerSourceNetworkSeparatesConsensusFromFlyTransport(t *testing.T) {
	sha := strings.Repeat("a", 40)
	got, err := OriginalGHRunnerSourceNetwork(sha, "12345", "1")
	if err != nil || got == ([32]byte{}) {
		t.Fatalf("valid exact GH source-run validator network refused: %v", err)
	}
	expected := ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-network/1", sha, "12345", "1", "",
	)
	if got != expected {
		t.Fatal("original GitHub consensus network diverged from QC verifier's canonical network")
	}
	transport := sha256.Sum256([]byte("zephyr/v3/gh-fly-direct/network/1:" + sha + ":12345:1"))
	if got == transport {
		t.Fatal("original validator network must not alias the separate GH-Fly transport witness network")
	}
	otherRun, err := OriginalGHRunnerSourceNetwork(sha, "12346", "1")
	if err != nil || otherRun == got {
		t.Fatal("original GH network did not bind exact run")
	}
	otherAttempt, err := OriginalGHRunnerSourceNetwork(sha, "12345", "2")
	if err != nil || otherAttempt == got {
		t.Fatal("original GH network did not bind exact attempt")
	}
	for _, tc := range []struct{ sha, run, attempt string }{
		{strings.Repeat("g", 40), "12345", "1"},
		{sha, "0", "1"},
		{sha, "012345", "1"},
		{sha, "12345", "0"},
		{sha, "12345", "01"},
	} {
		net, err := OriginalGHRunnerSourceNetwork(tc.sha, tc.run, tc.attempt)
		if err == nil || net != ([32]byte{}) {
			t.Fatal("malformed original source/run/attempt created a trusted validator network")
		}
	}
}
