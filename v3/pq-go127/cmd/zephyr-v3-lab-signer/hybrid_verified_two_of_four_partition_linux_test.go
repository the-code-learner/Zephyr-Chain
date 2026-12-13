//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Fail closed with ONLY two reachable original-key ML-DSA PIDs, then resume
// the exact same stopped process and verify executed H1 and H2 with 3/4.
// The fourth process was SIGKILLed by the shared genuine-signer harness.
// SIGSTOP is a same-host process pause, NOT a WAN partition, independently
// governed machine, network firewall or independently custodied key.
func TestV3HybridTLS2of4StoppedNoQCRecoveredSameKeyH1H2(t *testing.T) {
	runV3FourHybridPIDsVerifiedTwoHeights(t, v3LinuxPauseOneOfThreeSignedQuorum)
}

func v3LinuxWaitPIDStopped(t *testing.T, pid int, want bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			t.Fatalf("original validator PID %d vanished while testing availability: %v", pid, err)
		}
		state := ""
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "State:") {
				state = strings.TrimSpace(strings.TrimPrefix(line, "State:"))
				break
			}
		}
		stopped := strings.HasPrefix(state, "T ") || strings.HasPrefix(state, "t ")
		if state != "" && stopped == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("original ML-DSA PID %d state never became stopped=%t: %q", pid, want, state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func v3LinuxPauseOneOfThreeSignedQuorum(
	t *testing.T, alive []hybridQuorumProcess,
	roster []pqwire.Validator,
	candidate pqwire.ExperimentalProposedCandidate,
) []pqwire.Evidence {
	t.Helper()
	if len(alive) != 3 || len(roster) != 4 ||
		candidate.Proposal.Purpose != pqwire.PurposeProposal {
		t.Fatal("invalid 4-PID original-key executed candidate for quorum-loss test")
	}
	// All three remaining signers already entered the legitimate
	// proof-verified scheduled proposal round. Stop one actual Linux
	// process while the fourth is already dead from SIGKILL. This leaves
	// EXACTLY two live, independently keyed original validators.
	stopped := alive[2]
	if err := syscall.Kill(stopped.id.PID, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	// An unexpected assertion failure must never leave the child paused
	// into its unrelated process cleanup.
	t.Cleanup(func() { _ = syscall.Kill(stopped.id.PID, syscall.SIGCONT) })
	v3LinuxWaitPIDStopped(t, stopped.id.PID, true)
	target, err := candidate.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	var votes []pqwire.Evidence
	for _, child := range alive[:2] {
		status, raw := hybridQuorumPost(t, child, "/verified/prevote",
			hybridVerifiedPhaseRequest{Candidate: candidate})
		if status != http.StatusOK {
			t.Fatalf("original hybrid signer PID %d refused expected live PREVOTE: %d %q",
				child.id.PID, status, raw)
		}
		votes = append(votes, hybridVerifiedDecodeEvidence(t, raw,
			pqwire.PurposePrevote, child, candidate.Header,
			candidate.Proposal.Round, target))
	}
	if len(votes) != 2 || bytes.Equal(votes[0].PublicKey, votes[1].PublicKey) {
		t.Fatal("two live original validators did not produce two independent PREVOTEs")
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, candidate.Header.Network,
		candidate.Header.Epoch, candidate.Header.Height,
		candidate.Proposal.Round, target,
		candidate.Header.RosterRoot, roster, votes,
	); err == nil {
		t.Fatal("2/4 actual TLS-authenticated, originally keyed PREVOTEs falsely certified a block")
	}
	// Without >2/3 original PREVOTEs, neither remaining voter may
	// precommit: a successful response here would be an unsafe BFT gap.
	for _, child := range alive[:2] {
		if status, _ := hybridQuorumPost(t, child, "/verified/precommit",
			hybridVerifiedPhaseRequest{Candidate: candidate}); status == http.StatusOK {
			t.Fatal("precommit signed despite genuine stopped 2/4 no-quorum condition")
		}
		status, raw := hybridQuorumPost(t, child, "/verified/status", struct{}{})
		var state hybridVerifiedStatus
		if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
			state.Height != candidate.Header.Height ||
			state.ParentBlockHash != candidate.Parent.BlockHash ||
			state.ParentStateRoot != candidate.ParentStateRoot {
			t.Fatalf("two-of-four signer PID %d advanced despite underquorum: %d %q",
				child.id.PID, status, raw)
		}
	}
	// Do NOT create or import a replacement private key. The same
	// Linux process (same PID and private ML-DSA identity) rejoins.
	if err := syscall.Kill(stopped.id.PID, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	v3LinuxWaitPIDStopped(t, stopped.id.PID, false)
	status, raw := hybridQuorumPost(t, stopped, "/verified/status", struct{}{})
	var recovered hybridVerifiedStatus
	if status != http.StatusOK || json.Unmarshal(raw, &recovered) != nil ||
		recovered.Production || recovered.Height != candidate.Header.Height ||
		recovered.ParentBlockHash != candidate.Parent.BlockHash ||
		recovered.ParentStateRoot != candidate.ParentStateRoot {
		t.Fatalf("same original live PID did not rejoin at genuine H%d pin: %d %q",
			candidate.Header.Height, status, raw)
	}
	t.Logf("V3 LOCAL ONLY: SIGKILL signer 4, SIGSTOP signer 3 (PID %d), reject original 2/4 over mutual ML-DSA hybrid TLS, SIGCONT SAME PID/key then independently execute H1/H2 with 3/4; no WAN or remote custody", stopped.id.PID)
	// Reuse exactly the already reserved signed original PREVOTEs. The
	// outer harness obtains ONLY the missing signer's genuine vote, then
	// requires real 3/4 PREVOTE+PRECOMMIT QCs and verified executed H2.
	return votes
}
