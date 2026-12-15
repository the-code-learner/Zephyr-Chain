//go:build linux

package pqwire

import (
	"bytes"
	"context"
)

// Ordinary certified block delivery is separate from signing. Refuse
// mixed operations and malformed proof before opening a signing handle.
func validTestStrictDeliveryShape(req testStrictProcessRequest) bool {
	return req.Deliver && !req.ReadFinal && !req.RecoverFinal && !req.ReadAdvance && !req.Advance && !req.Propose && !req.Collect && !req.Certify &&
		!req.Timeout && !req.ReadTimeout && !req.ReadReady && !req.CollectTimeout && !req.Progress &&
		req.Round == 0 && req.Phase == 0 && req.QC == nil && len(req.Relay) == 0 && len(req.Timeouts) == 0 &&
		req.Proposal.Header == (ExperimentalBlockHeader{}) && len(req.Proposal.Transfers) == 0 &&
		len(req.Proposal.Proposal.Signature) == 0 && req.Proposal.Transition == nil &&
		req.AdvanceFrom == ([32]byte{}) && len(req.History.Blocks) > 0 && len(req.History.Blocks) < MaxExperimentalChainBlocks
}

// Executed under the child's operation mutex, before the existing
// fail-stop Advance. A stale or bad remote proof cannot fence an
// otherwise healthy runtime just by calling this read-only predicate.
func admitTestStrictCertifiedDelivery(current ExperimentalAnchoredValidatorRecord, req testStrictProcessRequest) bool {
	if !validTestStrictDeliveryShape(req) {
		return false
	}
	s := current.Journal.State
	last := req.History.Blocks[len(req.History.Blocks)-1]
	h := last.Executed.Header
	if last.Executed.Transition != nil || !s.Locked || !s.HasPrecommit ||
		req.Tip.Height != current.Parent.Height+1 || req.Tip.Height != uint64(len(req.History.Blocks)) ||
		req.Tip.Height != s.Height || req.Tip.Network != current.Parent.Network ||
		req.Tip.ActiveEpoch != current.Parent.ActiveEpoch || req.Tip.ActiveRosterRoot != current.Parent.ActiveRosterRoot ||
		req.Tip.BlockHash != s.LockedTarget || req.Tip.BlockHash != s.LastPrecommitTarget ||
		h.ParentHash != current.Parent.BlockHash || h.StateRoot != req.Root ||
		last.Executed.Phases.PrecommitQC.Round < s.LastPrecommitRound {
		return false
	}
	anchor := ExperimentalLocalValidatorProposalAnchor{JournalDigest: current.Journal.Digest, GenesisPin: current.GenesisPin, Parent: current.Parent, ParentStateRoot: current.ParentRoot}
	candidate := ExperimentalUncommittedV3Proposal{Header: h, Transfers: last.Executed.Transfers, Proposal: last.Proposal}
	history := req.History
	target, _, err := verifyLocalValidatorProposalWithActivation(current.Journal, anchor, history.Genesis, history.Council,
		history.Validators, history.Accounts, history.Blocks[:len(history.Blocks)-1], candidate, false)
	return err == nil && target == req.Tip.BlockHash &&
		VerifyPinnedExperimentalV3OnlyChain(history.Genesis, current.GenesisPin, history.Council,
			history.Validators, history.Accounts, history.Blocks, req.Tip, req.Root) == nil
}

// The proposer disseminates the certified ordinary block to each
// member from which it received a PRECOMMIT receipt. A QC is already
// final even if delivery is partial. Preserve that proof and report
// partial delivery explicitly; never retry an uncertain CAS or infer
// that a missing acknowledgement means the receiver did not advance.
func (p *testStrictPeer) deliverCertified(ctx context.Context, runtime *ExperimentalStrictValidatorRuntime, history ExperimentalValidatorHistory, candidate ExperimentalUncommittedV3Proposal, result testStrictProcessResponse, execute func(testStrictProcessRequest) testStrictProcessResponse) testStrictProcessResponse {
	result.Status = "candidate-partial"
	current, stopped := runtime.Snapshot()
	if stopped || result.Phases == nil || ctx.Err() != nil {
		return result
	}
	h := candidate.Header
	target, err := h.Commitment()
	if err != nil {
		return result
	}
	tip := current.Parent
	tip.Height, tip.BlockHash = h.Height, target
	history.Blocks = append(cloneV3OnlyProposed(history.Blocks), ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{Header: h, Transfers: candidate.Transfers, Phases: *result.Phases},
		Proposal: candidate.Proposal,
	})
	req := testStrictProcessRequest{History: history, Deliver: true, Tip: tip, Root: h.StateRoot}
	if !admitTestStrictCertifiedDelivery(current, req) {
		return result
	}
	// Retain the verified proof before any delivery attempt. This
	// archive is read-only to peers; it is not a signing floor.
	if !p.retainFinal(req) {
		return result
	}
	// The phase driver emits PREVOTE receipts followed by PRECOMMIT
	// receipts. Derive the exact recipient set from genuine evidence.
	precommits := make(map[string]ExperimentalAnchoredValidatorRecord)
	for _, receipt := range result.Receipts {
		vote, err := ParseBinary(receipt.Vote)
		if err != nil {
			return result
		}
		if vote.VerifyCryptographic(h.Network, h.Epoch, PurposePrecommit) != nil {
			continue
		}
		r, err := ParseExperimentalAnchoredValidatorRecord(receipt.Record)
		if err != nil || !bytes.Equal(r.Journal.ValidatorPublicKey, vote.PublicKey) ||
			vote.Target != target || vote.Height != h.Height || vote.Round != candidate.Proposal.Round {
			return result
		}
		precommits[string(vote.PublicKey)] = r
	}
	if len(precommits) < 3 {
		return result
	}
	for _, member := range p.peers {
		prior, ok := precommits[string(member.Key)]
		if !ok {
			continue
		}
		var reply testStrictProcessResponse
		if bytes.Equal(member.Key, p.ready.Key) {
			reply = execute(req)
		} else {
			reply = p.send(ctx, member.Key, req)
		}
		reconciled := false
		if reply.Status == "transport-failed" && !bytes.Equal(member.Key, p.ready.Key) {
			// Query only the exact expected successor. Do not retry
			// Deliver: the receiver may already have committed.
			reply = p.send(ctx, member.Key, testStrictProcessRequest{ReadAdvance: true, Tip: tip,
				Root: h.StateRoot, AdvanceFrom: prior.Digest})
			reconciled = reply.Status == "advance-observed"
		}
		next, err := ParseExperimentalAnchoredValidatorRecord(reply.Record)
		if (reply.Status != "advanced" && !reconciled) || len(reply.Vote) != 0 || err != nil ||
			next.GenesisPin != p.pin || !bytes.Equal(next.Journal.ValidatorPublicKey, member.Key) ||
			next.Parent != tip || next.ParentRoot != h.StateRoot || next.RoundFloor != 0 ||
			next.PreviousDigest != prior.Digest || next.Journal.PreviousDigest != prior.Journal.Digest ||
			next.Journal.Revision != prior.Journal.Revision+1 {
			continue
		}
		if reconciled {
			result.Recovered++
		}
		result.Advances = append(result.Advances, testStrictPhaseReceipt{Record: reply.Record})
	}
	if len(result.Advances) == len(precommits) {
		result.Status = "candidate-delivered"
	}
	return result
}

// Pure query shape. The caller supplies only the expected successor
// checkpoint, state root and predecessor digest. No authority to write.
func validTestStrictAdvanceRead(req testStrictProcessRequest) bool {
	return req.ReadAdvance && !req.ReadFinal && !req.RecoverFinal && !req.Deliver && !req.Advance && !req.Propose && !req.Collect && !req.Certify &&
		!req.Timeout && !req.ReadTimeout && !req.ReadReady && !req.CollectTimeout && !req.Progress &&
		req.Round == 0 && req.Phase == 0 && req.QC == nil && len(req.Relay) == 0 && len(req.Timeouts) == 0 &&
		req.TimeoutTarget == ([32]byte{}) && req.AdvanceFrom != ([32]byte{}) && req.Tip.Height > 0 &&
		req.Proposal.Header == (ExperimentalBlockHeader{}) && len(req.Proposal.Transfers) == 0 &&
		len(req.Proposal.Proposal.Signature) == 0 && req.Proposal.Transition == nil && len(req.History.Blocks) == 0
}
