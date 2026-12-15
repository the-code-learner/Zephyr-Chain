//go:build linux

package pqwire

import (
	"bytes"
	"context"
)

// A deterministic fault in the loopback lab, not a network policy.
func (p *testStrictPeer) missFinalDelivery(proposer []byte) bool {
	for _, peer := range p.peers {
		if !bytes.Equal(peer.Key, proposer) {
			return bytes.Equal(peer.Key, p.ready.Key)
		}
	}
	return false
}

// Only the local proposer can publish a verified proof. The public
// archive stores immutable per-height proofs, not signing authority.
func (p *testStrictPeer) retainFinal(req testStrictProcessRequest) bool {
	return validTestStrictDeliveryShape(req) &&
		RetainExperimentalLocalFinalityProof(p.finalDir, p.pin, ExperimentalFinalityProof{
			History: req.History, Tip: req.Tip, Root: req.Root,
		}) == nil
}

func validTestStrictFinalQuery(req testStrictProcessRequest) bool {
	return req.ReadFinal != req.RecoverFinal && !req.ReadAdvance && !req.Deliver && !req.Advance &&
		!req.Propose && !req.Certify && !req.Collect && !req.Progress && !req.CollectTimeout &&
		!req.Timeout && !req.ReadTimeout && !req.ReadReady && req.Phase == 0 && req.Round == 0 &&
		req.QC == nil && len(req.Relay) == 0 && len(req.Timeouts) == 0 && len(req.History.Blocks) == 0 &&
		req.Root == ([32]byte{}) && req.AdvanceFrom == ([32]byte{}) && req.TimeoutTarget == ([32]byte{}) &&
		req.Proposal.Header == (ExperimentalBlockHeader{}) && len(req.Proposal.Transfers) == 0 &&
		len(req.Proposal.Proposal.Signature) == 0 && req.Proposal.Transition == nil
}

func (p *testStrictPeer) readFinal(req testStrictProcessRequest) testStrictProcessResponse {
	if !req.ReadFinal || !validTestStrictFinalQuery(req) || req.Tip.Height == 0 {
		return testStrictProcessResponse{Status: "rejected"}
	}
	proof, err := ReadExperimentalLocalFinalityProof(p.finalDir, p.pin, req.Tip)
	if err != nil {
		return testStrictProcessResponse{Status: "final-unavailable"}
	}
	delivery := testStrictProcessRequest{History: proof.History, Deliver: true, Tip: proof.Tip, Root: proof.Root}
	return testStrictProcessResponse{Status: "final-proof", Final: &delivery}
}

// Operator-only recovery. Derive the exact missing checkpoint and
// source from our own retained precommit lock and installed roster.
// Fetching the proof cannot mutate the source. Applying the proof
// invokes the same strict CAS advance; no implicit retry or adoption.
func (p *testStrictPeer) recoverFinal(ctx context.Context, roster []Validator, runtime *ExperimentalStrictValidatorRuntime, req testStrictProcessRequest, execute func(testStrictProcessRequest) testStrictProcessResponse) testStrictProcessResponse {
	reject := testStrictProcessResponse{Status: "rejected"}
	fail := testStrictProcessResponse{Status: "final-unavailable"}
	if ctx.Err() != nil || !req.RecoverFinal || !validTestStrictFinalQuery(req) || req.Tip != (ExperimentalCheckpoint{}) {
		return reject
	}
	current, stopped := runtime.Snapshot()
	s := current.Journal.State
	if stopped || current.GenesisPin != p.pin || !s.Locked || !s.HasPrecommit || s.LastPrecommitTarget != s.LockedTarget {
		return reject
	}
	tip := current.Parent
	tip.Height, tip.BlockHash = s.Height, s.LockedTarget
	leader, err := ExperimentalScheduledProposer(s.Network, s.Epoch, s.Height, s.LastPrecommitRound, current.Parent.ActiveRosterRoot, roster)
	if err != nil || bytes.Equal(leader, p.ready.Key) {
		return reject
	}
	reply := p.send(ctx, leader, testStrictProcessRequest{ReadFinal: true, Tip: tip})
	if reply.Status != "final-proof" || reply.Final == nil || len(reply.Record) != 0 || len(reply.Vote) != 0 {
		return fail
	}
	delivery := *reply.Final
	if !validTestStrictDeliveryShape(delivery) || delivery.Tip != tip ||
		!bytes.Equal(delivery.History.Blocks[len(delivery.History.Blocks)-1].Proposal.PublicKey, leader) ||
		!admitTestStrictCertifiedDelivery(current, delivery) {
		return fail
	}
	return execute(delivery)
}
