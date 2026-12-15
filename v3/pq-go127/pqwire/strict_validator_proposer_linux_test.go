//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"os"
	"testing"
)

func TestV3ReservedProposalReopenAndLostAck(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	parent, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers, Transition: block.Executed.Transition}
	round := block.Proposal.Round
	var key *mldsa.PrivateKey
	for _, k := range f.validatorA {
		if bytes.Equal(k.PublicKey().Bytes(), block.Proposal.PublicKey) {
			key = k
		}
	}
	if key == nil {
		t.Fatal("scheduled key")
	}
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, parent, root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil || ProvisionExperimentalAnchoredValidator(dir, r, h) != nil {
		t.Fatal("provision")
	}
	store := newTestAnchoredFloorStore(t, dir, r)
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	bad := c
	bad.Header.StateRoot[0] ^= 1
	if _, e, err := v.ProposeAdmitted(ctx, h, bad, round, ExperimentalAnchoredHandover); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 || store.writes != 0 {
		t.Fatal("invalid execution reserved proposal", err)
	}
	next, proposal, err := v.ProposeAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover)
	if err != nil || next.Journal.Revision != 2 || !next.Journal.State.HasPrevote ||
		next.Journal.State.LastPrevoteTarget != proposal.Target || next.Journal.State.LastPrevoteRound != round ||
		proposal.VerifyCryptographic(parent.Network, parent.ActiveEpoch, PurposeProposal) != nil ||
		verifyAnchoredFloor(ctx, store, next) != nil {
		t.Fatal("proposal reservation", err)
	}
	// Reopening from the exact retained revision must not reset proposal
	// admission. No volatile map or raw signing path is consulted.
	v, err = OpenExperimentalStrictValidatorRuntime(ctx, dir, key, next, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, e, err := v.ProposeAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 || store.writes != 1 {
		t.Fatal("duplicate proposal after reopen", err)
	}
	tx, err := SignExperimentalTransfer(f.walletKeys[0], g.network, 0, 1, 1, 18, f.walletKeys[1].PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alt, _, _, _ := testMakeExecutedBlock(t, parent, f.rosterA, f.validatorA, f.accounts, []ExperimentalTransfer{tx}, c.Transition)
	conflict := ExperimentalUncommittedV3Proposal{Header: alt.Signed.Header, Transfers: alt.Transfers, Transition: c.Transition}
	if _, e, err := v.ProposeAdmitted(ctx, h, conflict, round, ExperimentalAnchoredHandover); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 || store.writes != 1 {
		t.Fatal("conflicting proposal after reopen", err)
	}
	conflict.Proposal = testSignScheduledV3Proposal(t, conflict.Header, f.rosterA, f.validatorA, round)
	if _, e, err := v.VoteAdmitted(ctx, h, conflict, PurposePrevote, nil, ExperimentalAnchoredHandover); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 {
		t.Fatal("proposal intent did not fence conflicting prevote", err)
	}
	c.Proposal = proposal
	prevoted, e, err := v.VoteAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover)
	if err != nil || prevoted.Journal.Revision != 3 || e.VerifyCryptographic(parent.Network, parent.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("exact reserved prevote", err)
	}

	// At a later round scheduled for this key, lose the CAS ACK after
	// commitment. Even a valid candidate must release no proposal.
	for round++; round < 256; round++ {
		pk, err := ExperimentalScheduledProposer(parent.Network, parent.ActiveEpoch, 1, round, parent.ActiveRosterRoot, f.rosterA)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(pk, key.PublicKey().Bytes()) {
			break
		}
	}
	if round == 256 {
		t.Fatal("no later scheduled round")
	}
	c.Proposal = Evidence{}
	store.mode = "lost-ack"
	if got, e, err := v.ProposeAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover); err != ErrExperimentalFencing || got.Journal.Revision != 0 || len(e.Signature) != 0 {
		t.Fatal("ambiguous proposal released evidence", err)
	}
	snapshot, stopped := v.Snapshot()
	current, err := readAnchoredValidator(dir)
	if !stopped || !equalAnchoredValidator(snapshot, prevoted) || err != nil || current.Journal.Revision != 4 ||
		current.Journal.State.LastPrevoteRound != round || verifyAnchoredFloor(ctx, store, current) != nil {
		t.Fatal("ambiguous reservation lost", err)
	}
	store.mode = "ok"
	if _, e, err := v.ProposeAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover); err != ErrExperimentalFencing || len(e.Signature) != 0 || store.writes != 3 {
		t.Fatal("stopped runtime retried proposal", err)
	}
}
