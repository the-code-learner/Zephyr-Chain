//go:build linux

package pqwire

import (
	"bytes"
	"context"
)

// Operator supplies only an unsigned candidate and history. The
// scheduled proposer consumes its own independently verified prefix;
// remote callers cannot invoke this orchestration path. All actual
// signing remains behind the existing strict runtime and durable CAS.
func (p *testStrictPeer) certifyCandidate(ctx context.Context, roster []Validator, runtime *ExperimentalStrictValidatorRuntime, timers *testStrictTimeoutTimers, req testStrictProcessRequest, parent ExperimentalCheckpoint, root [32]byte, prefix []ExperimentalRoundTimeoutCertificate, execute func(testStrictProcessRequest) testStrictProcessResponse) testStrictProcessResponse {
	reject := testStrictProcessResponse{Status: "rejected"}
	fail := testStrictProcessResponse{Status: "candidate-failed"}
	if ctx.Err() != nil || !req.Certify || req.Round != 0 || len(req.Timeouts) != 0 ||
		req.Timeout || req.ReadTimeout || req.ReadReady || req.ReadAdvance || req.ReadFinal || req.RecoverFinal || req.CollectTimeout || req.Progress ||
		req.Collect || req.Propose || req.Advance || req.Deliver || req.Phase != 0 || req.QC != nil || len(req.Relay) != 0 {
		return reject
	}
	current, stopped := runtime.Snapshot()
	round := current.RoundFloor
	h := req.Proposal.Header
	if stopped || current.GenesisPin != p.pin || current.Parent != parent || current.ParentRoot != root ||
		round < testStrictMinProbeRound || round >= MaxExperimentalCertifiedRound || uint64(len(prefix)) != round ||
		current.Journal.State.HasPrevote || current.Journal.State.HasPrecommit || current.Journal.State.Locked ||
		h.ParentHash != parent.BlockHash || h.Height != parent.Height+1 || h.Network != parent.Network ||
		h.Epoch != parent.ActiveEpoch || h.RosterRoot != parent.ActiveRosterRoot || req.Proposal.Transition != nil {
		return reject
	}
	leader, err := ExperimentalScheduledProposer(h.Network, h.Epoch, h.Height, round, h.RosterRoot, roster)
	if err != nil || !bytes.Equal(leader, p.ready.Key) {
		return reject
	}
	target, err := ExperimentalRoundTimeoutTarget(parent, root, round)
	if err != nil || timers.readReady(target).Status != "leader-ready" {
		return reject
	}
	// The runtime independently revalidates the prefix and candidate,
	// commits the proposal intent and signs only after exact readback.
	propose := testStrictProcessRequest{History: req.History, Proposal: req.Proposal, Propose: true, Round: round, Timeouts: prefix}
	signed := execute(propose)
	if signed.Status == "rejected" {
		return reject
	}
	if signed.Status != "proposal" || len(signed.Record) == 0 || len(signed.Vote) == 0 {
		return fail
	}
	proposal, err := ParseBinary(signed.Vote)
	if err != nil {
		return fail
	}
	candidate := req.Proposal
	candidate.Proposal = proposal
	collect := testStrictProcessRequest{History: req.History, Proposal: candidate, Collect: true, Timeouts: prefix}
	result := p.collectTwoPhases(ctx, roster, collect, execute)
	if result.Status != "certified" || result.Phases == nil {
		// No retry: some durable proposal/phase reservations may already
		// exist even when the response contains no certificate.
		return fail
	}
	result.Record, result.Vote = signed.Record, signed.Vote
	return p.deliverCertified(ctx, runtime, req.History, candidate, result, execute)
}
