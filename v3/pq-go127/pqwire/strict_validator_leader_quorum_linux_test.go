//go:build linux

package pqwire

import (
	"bytes"
	"context"
)

// collectTwoPhases runs ONLY inside the scheduled proposer child.
// The initial roster is installed from verified genesis, never from a
// remote response. Each phase validates actual votes and reservation
// receipts before constructing a QC. This ordinary-height test driver
// is not a pacemaker, timeout protocol or production peer API.
func (p *testStrictPeer) collectTwoPhases(ctx context.Context, roster []Validator, req testStrictProcessRequest, execute func(testStrictProcessRequest) testStrictProcessResponse) testStrictProcessResponse {
	fail := testStrictProcessResponse{Status: "collection-failed"}
	c := req.Proposal
	h := c.Header
	proposal := c.Proposal
	target, err := h.Commitment()
	if err != nil || ctx.Err() != nil || !req.Collect || req.Advance || req.Deliver || req.Propose || req.Timeout || req.ReadTimeout || req.ReadReady || req.ReadAdvance || req.ReadFinal || req.RecoverFinal || req.CollectTimeout || req.Progress || req.Certify || req.Phase != 0 ||
		req.QC != nil || len(req.Relay) != 0 || len(roster) != 4 || len(p.peers) != 4 ||
		h.Epoch != 0 || c.Transition != nil || h.Network != p.pin.Network ||
		proposal.Height != h.Height || proposal.Target != target ||
		!bytes.Equal(proposal.PublicKey, p.ready.Key) ||
		proposal.VerifyCryptographic(h.Network, h.Epoch, PurposeProposal) != nil {
		return fail
	}
	expected, err := ExperimentalScheduledProposer(h.Network, h.Epoch, h.Height, proposal.Round, h.RosterRoot, roster)
	if err != nil || !bytes.Equal(expected, p.ready.Key) {
		return fail
	}
	req.Collect = false
	var receipts []testStrictPhaseReceipt
	prevoted := make(map[string]bool)
	phase := func(purpose Purpose, qc *ExperimentalPhaseCertificate) (ExperimentalPhaseCertificate, error) {
		req.Phase, req.QC = purpose, qc
		var votes []Evidence
		for _, member := range p.peers {
			if purpose == PurposePrecommit && !prevoted[string(member.Key)] {
				continue
			}
			var reply testStrictProcessResponse
			if bytes.Equal(member.Key, p.ready.Key) {
				reply = execute(req)
			} else {
				reply = p.send(ctx, member.Key, req)
			}
			// A failed remote transport is not a vote. Never retry or
			// reduce the genesis-installed roster/threshold. Other
			// refusals, malformed evidence and local failure fail closed.
			if reply.Status == "transport-failed" && !bytes.Equal(member.Key, p.ready.Key) {
				continue
			}
			if reply.Status != "ok" || reply.Phases != nil || len(reply.Receipts) != 0 {
				return ExperimentalPhaseCertificate{}, ErrExperimentalFencing
			}
			vote, err := ParseBinary(reply.Vote)
			if err != nil || !bytes.Equal(vote.PublicKey, member.Key) || vote.Height != h.Height ||
				vote.Round != proposal.Round || vote.Target != target ||
				vote.VerifyCryptographic(h.Network, h.Epoch, purpose) != nil {
				return ExperimentalPhaseCertificate{}, ErrExperimentalFencing
			}
			record, err := ParseExperimentalAnchoredValidatorRecord(reply.Record)
			if err != nil || record.GenesisPin != p.pin || record.Parent.BlockHash != h.ParentHash ||
				record.Parent.ActiveRosterRoot != h.RosterRoot || !bytes.Equal(record.Journal.ValidatorPublicKey, member.Key) ||
				record.Journal.State.Height != h.Height || record.Journal.State.Epoch != h.Epoch ||
				!record.Journal.State.HasPrevote || record.Journal.State.LastPrevoteRound != proposal.Round ||
				record.Journal.State.LastPrevoteTarget != target ||
				(purpose == PurposePrecommit && (!record.Journal.State.HasPrecommit ||
					record.Journal.State.LastPrecommitRound != proposal.Round ||
					record.Journal.State.LastPrecommitTarget != target || !record.Journal.State.Locked)) {
				return ExperimentalPhaseCertificate{}, ErrExperimentalFencing
			}
			if purpose == PurposePrevote {
				prevoted[string(member.Key)] = true
			}
			votes = append(votes, vote)
			receipts = append(receipts, testStrictPhaseReceipt{Record: reply.Record, Vote: reply.Vote})
		}
		// Always calculate quorum against the full installed roster.
		// A two-vote result must fail before any PRECOMMIT is requested.
		if len(votes) >= 2 {
			if _, err := BuildExperimentalPhaseCertificate(purpose, h.Network, h.Epoch, h.Height, proposal.Round, target, h.RosterRoot, roster, votes[:2]); err == nil {
				return ExperimentalPhaseCertificate{}, ErrExperimentalFencing
			}
		}
		quorum := votes
		if len(votes) == 4 {
			// Retain the rotating subset in the all-online scenario.
			omit := int(h.Height % uint64(len(votes)))
			quorum = append([]Evidence(nil), votes[:omit]...)
			quorum = append(quorum, votes[omit+1:]...)
		}
		return BuildExperimentalPhaseCertificate(purpose, h.Network, h.Epoch, h.Height, proposal.Round, target, h.RosterRoot, roster, quorum)
	}
	pv, err := phase(PurposePrevote, nil)
	if err != nil {
		return fail
	}
	pc, err := phase(PurposePrecommit, &pv)
	if err != nil {
		return fail
	}
	proof := ExperimentalTwoPhaseCommit{PrevoteQC: pv, PrecommitQC: pc}
	if ctx.Err() != nil || VerifyPinnedExperimentalTwoPhaseCommit(proof, h, h.RosterRoot, roster) != nil {
		return fail
	}
	return testStrictProcessResponse{Status: "certified", Phases: &proof, Receipts: receipts}
}
