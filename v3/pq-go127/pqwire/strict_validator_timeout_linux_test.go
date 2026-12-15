//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestV3DurableTimeoutRoundFloor(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	parent, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	var nodes [4]*ExperimentalStrictValidatorRuntime
	var dirs [4]string
	var stores [4]*ExperimentalLocalAnchoredFloorStore
	var records [4]ExperimentalAnchoredValidatorRecord
	for i, k := range f.validatorA {
		dirs[i] = t.TempDir()
		floorDir := t.TempDir()
		records[i], err = NewExperimentalAnchoredValidatorRecord(k.PublicKey().Bytes(), g.pin, parent, root)
		if err != nil || os.Chmod(dirs[i], 0o700) != nil || os.Chmod(floorDir, 0o700) != nil ||
			ProvisionExperimentalAnchoredValidator(dirs[i], records[i], h) != nil ||
			ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, records[i], h, false) != nil {
			t.Fatal("enrollment", err)
		}
		stores[i] = NewExperimentalLocalAnchoredFloorStore(floorDir)
		nodes[i], err = OpenExperimentalRoundCertifiedValidatorRuntime(ctx, dirs[i], k, records[i], stores[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	var proof []ExperimentalRoundTimeoutCertificate
	for round := uint64(0); round < 2; round++ {
		var votes []Evidence
		for i, v := range nodes {
			prior := records[i]
			next, e, err := v.TimeoutRoundAdmitted(ctx, h, round, ExperimentalAnchoredHandover, proof)
			if err != nil || next.RoundFloor != round+1 || next.Journal.State != prior.Journal.State ||
				next.PreviousDigest != prior.Digest || next.Journal.PreviousDigest != prior.Journal.Digest ||
				verifyAnchoredFloor(ctx, stores[i], next) != nil {
				t.Fatal("durable timeout", i, err)
			}
			records[i] = next
			votes = append(votes, e)
			nodes[i], err = OpenExperimentalRoundCertifiedValidatorRuntime(ctx, dirs[i], f.validatorA[i], next, stores[i])
			if err != nil {
				t.Fatal(err)
			}
			if _, e, err := nodes[i].TimeoutRoundAdmitted(ctx, h, round, ExperimentalAnchoredHandover, proof); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 {
				t.Fatal("closed round replay", err)
			}
		}
		if _, err := BuildExperimentalRoundTimeoutCertificate(parent, root, round, f.rosterA, votes[:2]); err == nil {
			t.Fatal("two timeout votes accepted")
		}
		q, err := BuildExperimentalRoundTimeoutCertificate(parent, root, round, f.rosterA, votes[:3])
		if err != nil {
			t.Fatal(err)
		}
		proof = append(proof, q)
	}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: testSignScheduledV3Proposal(t, block.Executed.Header, f.rosterA, f.validatorA, 1)}
	if _, e, err := nodes[0].VoteRoundAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover, proof[:1]); err != ErrExperimentalVoteAdmission || len(e.Signature) != 0 {
		t.Fatal("closed round accepted", err)
	}
	rawHandle, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dirs[0], records[0], stores[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, e, err := rawHandle.SignHandoverPrevote(ctx, f.validatorA[0], h, c); err == nil || len(e.Signature) != 0 {
		t.Fatal("raw anchored path bypassed floor")
	}
	c.Proposal = Evidence{}
	leader := -1
	for i, k := range f.validatorA {
		if bytes.Equal(k.PublicKey().Bytes(), block.Proposal.PublicKey) {
			leader = i
		}
	}
	if leader < 0 {
		t.Fatal("scheduled leader")
	}
	records[leader], c.Proposal, err = nodes[leader].ProposeRoundAdmitted(ctx, h, c, 2, ExperimentalAnchoredHandover, proof)
	if err != nil {
		t.Fatal(err)
	}
	var prevotes []Evidence
	for i := 0; i < 3; i++ {
		var e Evidence
		records[i], e, err = nodes[i].VoteRoundAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover, proof)
		if err != nil {
			t.Fatal(err)
		}
		prevotes = append(prevotes, e)
	}
	target, err := c.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	qc, err := BuildExperimentalPhaseCertificate(PurposePrevote, parent.Network, 0, 1, 2, target, parent.ActiveRosterRoot, f.rosterA, prevotes)
	if err != nil {
		t.Fatal(err)
	}
	records[0], _, err = nodes[0].VoteRoundAdmitted(ctx, h, c, PurposePrecommit, &qc, ExperimentalAnchoredHandover, proof)
	if err != nil {
		t.Fatal(err)
	}
	locked := records[0]
	next, e, err := nodes[0].TimeoutRoundAdmitted(ctx, h, 2, ExperimentalAnchoredHandover, proof)
	if err != nil || next.RoundFloor != 3 || next.Journal.State != locked.Journal.State ||
		!next.Journal.State.Locked || e.VerifyCryptographic(parent.Network, 0, PurposeRoundTimeout) != nil {
		t.Fatal("timeout changed precommit lock", err)
	}
	if _, err := OpenExperimentalRoundCertifiedValidatorRuntime(ctx, dirs[0], f.validatorA[0], locked, stores[0]); err == nil {
		t.Fatal("stale floor reopened")
	}
	// A digest-correct old-format record cannot silently downgrade the
	// new format. The old magic and shorter wire must both be rejected.
	raw, err := next.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copy(raw[:4], []byte("ZSA3"))
	if _, err := ParseExperimentalAnchoredValidatorRecord(raw); err == nil {
		t.Fatal("old format accepted")
	}
	t.Log("ZAR3_DURABLE_TIMEOUT_QCS_AND_LOCK_PRESERVATION_PASS")
}

func TestV3DurableTimeoutLostAckStops(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	parent, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	key := f.validatorA[0]
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, parent, root)
	dir := t.TempDir()
	if err != nil || os.Chmod(dir, 0o700) != nil || ProvisionExperimentalAnchoredValidator(dir, r, h) != nil {
		t.Fatal("enrollment", err)
	}
	store := newTestAnchoredFloorStore(t, dir, r)
	v, err := OpenExperimentalRoundCertifiedValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	store.mode = "lost-ack"
	if next, e, err := v.TimeoutRoundAdmitted(ctx, h, 0, ExperimentalAnchoredOrdinary, nil); err != ErrExperimentalFencing || next.Journal.Revision != 0 || len(e.Signature) != 0 {
		t.Fatal("ambiguous timeout released evidence", err)
	}
	current, err := readAnchoredValidator(dir)
	ack, stopped := v.Snapshot()
	if err != nil || !stopped || !equalAnchoredValidator(ack, r) || current.RoundFloor != 1 ||
		current.Journal.Revision != 2 || verifyAnchoredFloor(ctx, store, current) != nil {
		t.Fatal("ambiguous closure lost", err)
	}
	store.mode = "ok"
	if _, e, err := v.TimeoutRoundAdmitted(ctx, h, 0, ExperimentalAnchoredOrdinary, nil); err != ErrExperimentalFencing || len(e.Signature) != 0 || store.writes != 1 {
		t.Fatal("stopped session retried")
	}
}
