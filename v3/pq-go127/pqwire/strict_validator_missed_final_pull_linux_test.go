//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"encoding/json"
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
	if !validTestStrictDeliveryShape(req) {
		return false
	}
	proof := ExperimentalFinalityProof{History: req.History, Tip: req.Tip, Root: req.Root}
	// The leader already retained the proof before its own advance.
	// An existing exact public proof is sufficient; never overwrite it.
	if existing, err := ReadExperimentalLocalFinalityProof(p.finalDir, p.pin, req.Tip); err == nil {
		old, e1 := json.Marshal(existing)
		want, e2 := json.Marshal(proof)
		return e1 == nil && e2 == nil && bytes.Equal(old, want)
	}
	return RetainExperimentalLocalFinalityProof(p.finalDir, p.pin, proof) == nil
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
	// Lab fault: the H2 proposer's proof service is unavailable.
	// Replicas must serve the same independently verifiable proof.
	if req.Tip.Height == 2 && bytes.Equal(proof.History.Blocks[len(proof.History.Blocks)-1].Proposal.PublicKey, p.ready.Key) {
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
	// The original proposer is preferred, not trusted as an oracle.
	// Other pinned committee peers may relay the exact same proof.
	sources := [][]byte{leader}
	for _, peer := range p.peers {
		if !bytes.Equal(peer.Key, p.ready.Key) && !bytes.Equal(peer.Key, leader) {
			sources = append(sources, peer.Key)
		}
	}
	for _, source := range sources {
		if ctx.Err() != nil {
			return fail
		}
		reply := p.send(ctx, source, testStrictProcessRequest{ReadFinal: true, Tip: tip})
		if reply.Status == "final-unavailable" || reply.Status == "transport-failed" {
			continue
		}
		if reply.Status != "final-proof" || reply.Final == nil || len(reply.Record) != 0 || len(reply.Vote) != 0 {
			return fail
		}
		delivery := *reply.Final
		if !validTestStrictDeliveryShape(delivery) || delivery.Tip != tip ||
			!bytes.Equal(delivery.History.Blocks[len(delivery.History.Blocks)-1].Proposal.PublicKey, leader) ||
			!admitTestStrictCertifiedDelivery(current, delivery) {
			return fail
		}
		// Once a write is attempted, never try another source.
		return execute(delivery)
	}
	return fail
}
