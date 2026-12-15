//go:build linux

package pqwire

import (
	"context"
	"time"
)

const testStrictRoundCollectBudget = 4 * time.Second

// One private operator command starts the entire bounded prefix. Each
// child owns its timers and independently verifies its own ZTC3 chain.
// Only read-only fetches may be retried; never retry a signing request.
// This driver deliberately stops at an operator-selected round before
// proposal, not an autonomous consensus pacemaker or leader detector.
func (p *testStrictPeer) progressRounds(ctx context.Context, roster []Validator, runtime *ExperimentalStrictValidatorRuntime, timers *testStrictTimeoutTimers, req testStrictProcessRequest, execute func(testStrictProcessRequest) testStrictProcessResponse) testStrictProcessResponse {
	fail := testStrictProcessResponse{Status: "rounds-failed"}
	if ctx.Err() != nil || !req.Progress || req.Round == 0 || req.Round >= MaxExperimentalCertifiedRound ||
		req.Timeout || req.ReadTimeout || req.CollectTimeout || req.Propose || req.Advance ||
		req.Collect || req.Phase != 0 || req.QC != nil || len(req.Relay) != 0 || len(req.Timeouts) != 0 {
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
	for round := uint64(0); round < req.Round; round++ {
		current, stopped := runtime.Snapshot()
		if stopped || current.Parent != initial.Parent || current.ParentRoot != initial.ParentRoot ||
			current.RoundFloor != round || ctx.Err() != nil {
			return fail
		}
		local := testStrictProcessRequest{History: req.History, Timeout: true, Round: round, Timeouts: prefix}
		target, err := ExperimentalRoundTimeoutTarget(current.Parent, current.ParentRoot, round)
		if err != nil || !timers.arm(ctx, current, local, execute) {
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
			pause := time.NewTimer(50 * time.Millisecond)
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
	return testStrictProcessResponse{Status: "rounds-ready", Prefix: prefix, Receipts: receipts}
}
