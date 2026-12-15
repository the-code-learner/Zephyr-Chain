//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"time"
)

const (
	testStrictRoundCollectBudget = 4 * time.Second
	testStrictMinProbeRound      = 2
	testStrictLeaderProbeBudget  = 3 * time.Second
)

// One private operator command starts the entire bounded prefix. Each
// child owns its timers and independently verifies its own ZTC3 chain.
// Only read-only fetches may be retried; never retry a signing request.
// After two forced test timeouts, stop only on an authenticated
// readiness hint from the scheduled proposer. The hint is NOT a QC
// or evidence of honest availability; this is not a full pacemaker.
func (p *testStrictPeer) progressRounds(ctx context.Context, roster []Validator, runtime *ExperimentalStrictValidatorRuntime, timers *testStrictTimeoutTimers, req testStrictProcessRequest, execute func(testStrictProcessRequest) testStrictProcessResponse) testStrictProcessResponse {
	fail := testStrictProcessResponse{Status: "rounds-failed"}
	if ctx.Err() != nil || !req.Progress || req.Round != 0 ||
		req.Timeout || req.ReadTimeout || req.ReadReady || req.ReadAdvance || req.ReadFinal || req.RecoverFinal || req.CollectTimeout || req.Propose || req.Advance || req.Deliver ||
		req.Collect || req.Certify || req.Phase != 0 || req.QC != nil || len(req.Relay) != 0 || len(req.Timeouts) != 0 {
		return fail
	}
	initial, stopped := runtime.Snapshot()
	if stopped || initial.RoundFloor != 0 || initial.Journal.State.HasPrevote ||
		initial.Journal.State.HasPrecommit || initial.Journal.State.Locked ||
		initial.GenesisPin != p.pin || uint64(len(req.History.Blocks)) != initial.Parent.Height ||
		verifyAnchoredValidatorParent(initial, req.History, false) != nil {
		return fail
	}
	var prefix []ExperimentalRoundTimeoutCertificate
	var receipts []testStrictPhaseReceipt
	for round := uint64(0); round < MaxExperimentalCertifiedRound; round++ {
		current, stopped := runtime.Snapshot()
		if stopped || current.Parent != initial.Parent || current.ParentRoot != initial.ParentRoot ||
			current.RoundFloor != round || ctx.Err() != nil {
			return fail
		}
		target, err := ExperimentalRoundTimeoutTarget(current.Parent, current.ParentRoot, round)
		if err != nil {
			return fail
		}
		if round >= testStrictMinProbeRound {
			leader, err := ExperimentalScheduledProposer(current.Parent.Network, current.Parent.ActiveEpoch,
				current.Parent.Height+1, round, current.Parent.ActiveRosterRoot, roster)
			if err != nil {
				return fail
			}
			if p.awaitLeaderReady(ctx, leader, target, timers) {
				return testStrictProcessResponse{Status: "rounds-ready", Prefix: prefix, Receipts: receipts}
			}
		}
		local := testStrictProcessRequest{History: req.History, Timeout: true, Round: round, Timeouts: prefix}
		if !timers.arm(ctx, current, local, execute) {
			return fail
		}
		reply := timers.read(ctx, target)
		if reply.Status != "timeout" {
			return fail
		}
		receipt, err := ParseExperimentalAnchoredValidatorRecord(reply.Record)
		confirmed, stopped := runtime.Snapshot()
		if err != nil || stopped || !equalAnchoredValidator(receipt, confirmed) ||
			receipt.RoundFloor != round+1 || receipt.PreviousDigest != current.Digest {
			return fail
		}
		receipts = append(receipts, testStrictPhaseReceipt{Record: reply.Record, Vote: reply.Vote})
		// A slower peer may not have armed its local timer yet. Poll
		// the read-only cache for a bounded interval without asking
		// that peer to sign or relaxing the original roster threshold.
		collectCtx, cancel := context.WithTimeout(ctx, testStrictRoundCollectBudget)
		var qc *ExperimentalRoundTimeoutCertificate
		for collectCtx.Err() == nil {
			collected := p.collectTimeout(collectCtx, roster, confirmed, round, timers)
			if collected.Status == "timeout-certified" && collected.TimeoutQC != nil {
				qc = collected.TimeoutQC
				break
			}
			if collected.Status != "timeout-insufficient" {
				break
			}
			pause := time.NewTimer(100 * time.Millisecond)
			select {
			case <-collectCtx.Done():
			case <-pause.C:
			}
			pause.Stop()
		}
		cancel()
		if qc == nil {
			// A local timeout is durable even without a quorum. Never
			// pretend that a missing QC rolled the reservation back.
			return testStrictProcessResponse{Status: "rounds-insufficient", Prefix: prefix, Receipts: receipts}
		}
		if qc.Round != round || VerifyPinnedExperimentalRoundTimeoutCertificate(*qc, initial.Parent, initial.ParentRoot, roster) != nil {
			return fail
		}
		prefix = append(prefix, *qc)
	}
	return testStrictProcessResponse{Status: "rounds-exhausted", Prefix: prefix, Receipts: receipts}
}

// Readiness is an ephemeral, parent/height/round-target-bound hint.
// Only the locally scheduled proposer publishes it after verifying
// the complete prefix. Neither network ingress nor the parent can
// publish a hint. It carries no voting power and is not durable.
func (m *testStrictTimeoutTimers) publishReady(target [32]byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ready) >= 2*MaxExperimentalCertifiedRound {
		return false
	}
	m.ready[target] = true
	return true
}

func (m *testStrictTimeoutTimers) readReady(target [32]byte) testStrictProcessResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ready[target] {
		return testStrictProcessResponse{Status: "leader-ready"}
	}
	return testStrictProcessResponse{Status: "leader-not-ready"}
}

func (p *testStrictPeer) awaitLeaderReady(ctx context.Context, leader []byte, target [32]byte, timers *testStrictTimeoutTimers) bool {
	if ctx.Err() != nil {
		return false
	}
	if bytes.Equal(leader, p.ready.Key) {
		return timers.publishReady(target)
	}
	probe, cancel := context.WithTimeout(ctx, testStrictLeaderProbeBudget)
	defer cancel()
	for probe.Err() == nil {
		reply := p.send(probe, leader, testStrictProcessRequest{ReadReady: true, TimeoutTarget: target})
		if reply.Status == "leader-ready" && len(reply.Record) == 0 && len(reply.Vote) == 0 &&
			len(reply.Prefix) == 0 && len(reply.Receipts) == 0 && reply.TimeoutQC == nil && reply.Phases == nil {
			return true
		}
		if reply.Status != "leader-not-ready" && reply.Status != "transport-failed" {
			return false
		}
		pause := time.NewTimer(100 * time.Millisecond)
		select {
		case <-probe.Done():
		case <-pause.C:
		}
		pause.Stop()
	}
	return false
}
