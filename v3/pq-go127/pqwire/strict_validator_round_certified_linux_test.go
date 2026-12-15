//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"os"
	"testing"
)

func TestV3RoundCertifiedRuntimeRequiresConsecutiveProofAndKeepsLock(t *testing.T) {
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
	if round != 2 {
		t.Fatal("fixture round")
	}
	var key *mldsa.PrivateKey
	for _, k := range f.validatorA {
		if bytes.Equal(k.PublicKey().Bytes(), block.Proposal.PublicKey) {
			key = k
		}
	}
	if key == nil {
		t.Fatal("scheduled key")
	}
	initial, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, parent, root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil || ProvisionExperimentalAnchoredValidator(dir, initial, h) != nil {
		t.Fatal("provision")
	}
	store := newTestAnchoredFloorStore(t, dir, initial)
	v, err := OpenExperimentalRoundCertifiedValidatorRuntime(ctx, dir, key, initial, store)
	if err != nil {
		t.Fatal(err)
	}
	// Real ML-DSA timeout QCs are fixture-generated. This test exercises
	// admission, not durable timeout production or elapsed wall time.
	makeCert := func(r uint64) ExperimentalRoundTimeoutCertificate {
		t.Helper()
		target, err := ExperimentalRoundTimeoutTarget(parent, root, r)
		if err != nil {
			t.Fatal(err)
		}
		var votes []Evidence
		for _, k := range f.validatorA[:3] {
			e, err := SignExperimental(k, PurposeRoundTimeout, parent.Network, parent.ActiveEpoch, 1, r, target)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, e)
		}
		if _, err := BuildExperimentalRoundTimeoutCertificate(parent, root, r, f.rosterA, votes[:2]); err == nil {
			t.Fatal("two timeout votes accepted")
		}
		cert, err := BuildExperimentalRoundTimeoutCertificate(parent, root, r, f.rosterA, votes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	proof := []ExperimentalRoundTimeoutCertificate{makeCert(0), makeCert(1)}
	corrupt := append([]ExperimentalRoundTimeoutCertificate(nil), proof...)
	raw, err := corrupt[1].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	corrupt[1], err = ParseExperimentalRoundTimeoutCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]ExperimentalRoundTimeoutCertificate{nil, proof[:1], {proof[1], proof[0]}, {proof[0], proof[0]}, corrupt} {
		if _, e, err := v.ProposeRoundAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover, bad); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 || store.writes != 0 {
			t.Fatal("invalid timeout prefix reserved proposal", err)
		}
	}
	if _, e, err := v.ProposeAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 {
		t.Fatal("legacy proposal bypass")
	}
	c.Proposal = block.Proposal
	if _, e, err := v.VoteAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 || store.writes != 0 {
		t.Fatal("legacy vote bypass")
	}
	c.Proposal = Evidence{}
	next, e, err := v.ProposeRoundAdmitted(ctx, h, c, round, ExperimentalAnchoredHandover, proof)
	if err != nil || next.Journal.Revision != 2 || verifyAnchoredFloor(ctx, store, next) != nil {
		t.Fatal("valid certified proposal", err)
	}
	c.Proposal = e
	next, e, err = v.VoteRoundAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover, proof)
	if err != nil || next.Journal.Revision != 3 || e.VerifyCryptographic(parent.Network, parent.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("valid certified prevote", err)
	}
	qc := block.Executed.Phases.PrevoteQC
	next, e, err = v.VoteRoundAdmitted(ctx, h, c, PurposePrecommit, &qc, ExperimentalAnchoredHandover, proof)
	if err != nil || next.Journal.Revision != 4 || !next.Journal.State.Locked ||
		e.VerifyCryptographic(parent.Network, parent.ActiveEpoch, PurposePrecommit) != nil || verifyAnchoredFloor(ctx, store, next) != nil {
		t.Fatal("valid certified precommit", err)
	}
	v, err = OpenExperimentalRoundCertifiedValidatorRuntime(ctx, dir, key, next, store)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := SignExperimentalTransfer(f.walletKeys[0], g.network, 0, 1, 1, 18, f.walletKeys[1].PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alt, _, _, _ := testMakeExecutedBlock(t, parent, f.rosterA, f.validatorA, f.accounts, []ExperimentalTransfer{tx}, c.Transition)
	conflict := ExperimentalUncommittedV3Proposal{Header: alt.Signed.Header, Transfers: alt.Transfers, Transition: c.Transition,
		Proposal: testSignScheduledV3Proposal(t, alt.Signed.Header, f.rosterA, f.validatorA, 3)}
	proof = append(proof, makeCert(2))
	if _, e, err := v.VoteRoundAdmitted(ctx, h, conflict, PurposePrevote, nil, ExperimentalAnchoredHandover, proof); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 || store.writes != 3 {
		t.Fatal("genuine timeout QC unlocked conflicting block", err)
	}
	current, stopped := v.Snapshot()
	if stopped || !equalAnchoredValidator(current, next) || verifyAnchoredFloor(ctx, store, next) != nil {
		t.Fatal("refusal changed lock")
	}
	t.Log("ZSA3_CERTIFIED_ROUND_ADMISSION_PRESERVES_LOCK_PASS")
}
