//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestV3PristineOrdinaryCatchupSameIdentity(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	start, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	var runtimes [4]*ExperimentalStrictValidatorRuntime
	var dirs [4]string
	var stores [4]*ExperimentalLocalAnchoredFloorStore
	var records [4]ExperimentalAnchoredValidatorRecord
	for i, k := range f.validatorA {
		dirs[i] = t.TempDir()
		floorDir := t.TempDir()
		if os.Chmod(dirs[i], 0o700) != nil || os.Chmod(floorDir, 0o700) != nil {
			t.Fatal("directories")
		}
		records[i], err = NewExperimentalAnchoredValidatorRecord(k.PublicKey().Bytes(), g.pin, start, root)
		if err != nil || ProvisionExperimentalAnchoredValidator(dirs[i], records[i], h) != nil ||
			ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, records[i], h, false) != nil {
			t.Fatal("one-time enrollment", err)
		}
		stores[i] = NewExperimentalLocalAnchoredFloorStore(floorDir)
		runtimes[i], err = OpenExperimentalStrictValidatorRuntime(ctx, dirs[i], k, records[i], stores[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	initial := records[3]
	parent, accounts := start, f.accounts
	var tips [2]ExperimentalCheckpoint
	var roots [2][32]byte
	var candidate ExperimentalUncommittedV3Proposal
	for height := uint64(1); height <= 3; height++ {
		tx, err := SignExperimentalTransfer(f.walletKeys[0], g.network, 0, height, height, 1, f.walletKeys[1].PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		block, tip, nextAccounts, nextRoot := testMakeExecutedBlock(t, parent, f.rosterA, f.validatorA, accounts, []ExperimentalTransfer{tx}, nil)
		// The disconnected fourth identity does not propose either.
		round := uint64(2)
		for ; round < 256; round++ {
			pk, err := ExperimentalScheduledProposer(g.network, 0, height, round, parent.ActiveRosterRoot, f.rosterA)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pk, f.validatorA[3].PublicKey().Bytes()) {
				break
			}
		}
		if round == 256 {
			t.Fatal("no surviving scheduled proposer")
		}
		candidate = ExperimentalUncommittedV3Proposal{Header: block.Signed.Header, Transfers: block.Transfers,
			Proposal: testSignScheduledV3Proposal(t, block.Signed.Header, f.rosterA, f.validatorA, round)}
		if height == 3 {
			break
		}
		phase := func(p Purpose, qc *ExperimentalPhaseCertificate) ExperimentalPhaseCertificate {
			t.Helper()
			var votes []Evidence
			for i := 0; i < 3; i++ {
				r, e, err := runtimes[i].VoteAdmitted(ctx, h, candidate, p, qc, ExperimentalAnchoredOrdinary)
				if err != nil || verifyAnchoredFloor(ctx, stores[i], r) != nil {
					t.Fatal("survivor vote", i, err)
				}
				records[i] = r
				votes = append(votes, e)
			}
			target, err := candidate.Header.Commitment()
			if err != nil {
				t.Fatal(err)
			}
			q, err := BuildExperimentalPhaseCertificate(p, g.network, 0, height, round, target, candidate.Header.RosterRoot, f.rosterA, votes)
			if err != nil {
				t.Fatal(err)
			}
			return q
		}
		pv := phase(PurposePrevote, nil)
		pc := phase(PurposePrecommit, &pv)
		h.Blocks = append(h.Blocks, ExperimentalV3OnlyProposedBlock{
			Executed: ExperimentalPhaseOnlyExecutedBlock{Header: candidate.Header, Transfers: candidate.Transfers,
				Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv, PrecommitQC: pc}},
			Proposal: candidate.Proposal,
		})
		// Delivery admission must reject malformed evidence before
		// calling the fail-stop runtime, even at the correct height.
		delivery := testStrictProcessRequest{History: h, Deliver: true, Tip: tip, Root: nextRoot}
		invalid := delivery
		invalid.History.Blocks = cloneV3OnlyProposed(h.Blocks)
		invalid.History.Blocks[len(h.Blocks)-1].Executed.Phases.PrecommitQC.Signers[0].Signature[0] ^= 1
		wrongRoot := delivery
		wrongRoot.Root[0] ^= 1
		mixed := delivery
		mixed.Advance = true
		if !admitTestStrictCertifiedDelivery(records[0], delivery) ||
			admitTestStrictCertifiedDelivery(records[0], invalid) ||
			admitTestStrictCertifiedDelivery(records[0], wrongRoot) ||
			admitTestStrictCertifiedDelivery(records[0], mixed) ||
			admitTestStrictCertifiedDelivery(initial, delivery) ||
			verifyAnchoredFloor(ctx, stores[0], records[0]) != nil {
			t.Fatal("delivery admission or unchanged floor")
		}
		for i := 0; i < 3; i++ {
			records[i], err = runtimes[i].Advance(ctx, h, tip, nextRoot, ExperimentalAnchoredOrdinary)
			if err != nil {
				t.Fatal(err)
			}
		}
		tips[height-1], roots[height-1] = tip, nextRoot
		parent, accounts = tip, nextAccounts
	}
	key := f.validatorA[3]
	// Reopen the original exact durable identity, not a new H3 journal.
	reopen := func(r ExperimentalAnchoredValidatorRecord) *ExperimentalStrictValidatorRuntime {
		t.Helper()
		v, err := OpenExperimentalStrictValidatorRuntime(ctx, dirs[3], key, r, stores[3])
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := reopen(initial)
	if _, err := v.CatchUpOrdinary(ctx, h, tips[1], roots[1]); err == nil {
		t.Fatal("skipped H1")
	}
	first := h
	first.Blocks = h.Blocks[:1]
	bad := first
	bad.Blocks = cloneV3OnlyProposed(first.Blocks)
	bad.Blocks[0].Executed.Phases.PrecommitQC.Signers[0].Signature[0] ^= 1
	v = reopen(initial)
	if _, err := v.CatchUpOrdinary(ctx, bad, tips[0], roots[0]); err == nil ||
		verifyAnchoredFloor(ctx, stores[3], initial) != nil {
		t.Fatal("corrupt QC advanced observer")
	}
	v = reopen(initial)
	wrongRoot := roots[0]
	wrongRoot[0] ^= 1
	if _, err := v.CatchUpOrdinary(ctx, first, tips[0], wrongRoot); err == nil {
		t.Fatal("corrupt root accepted")
	}
	// Deliberately manufacture contradictory PUBLIC evidence in this
	// disposable fixture using the observer key outside the strict
	// runtime. A valid QC is not sufficient to reconcile a pristine
	// journal when it actually contains the missing identity.
	inconsistent := first
	inconsistent.Blocks = cloneV3OnlyProposed(first.Blocks)
	block := &inconsistent.Blocks[0]
	qc := block.Executed.Phases.PrevoteQC
	var contradictory []Evidence
	for _, i := range []int{0, 1, 3} {
		e, err := SignExperimental(f.validatorA[i], PurposePrevote, qc.Network, qc.Epoch, qc.Height, qc.Round, qc.Target)
		if err != nil {
			t.Fatal(err)
		}
		contradictory = append(contradictory, e)
	}
	block.Executed.Phases.PrevoteQC, err = BuildExperimentalPhaseCertificate(PurposePrevote, qc.Network, qc.Epoch, qc.Height, qc.Round, qc.Target, qc.RosterRoot, f.rosterA, contradictory)
	if err != nil || VerifyPinnedExperimentalV3OnlyChain(g.cert, g.pin, g.council, f.rosterA, f.accounts, inconsistent.Blocks, tips[0], roots[0]) != nil {
		t.Fatal("contradictory fixture must be cryptographically valid", err)
	}
	v = reopen(initial)
	if _, err := v.CatchUpOrdinary(ctx, inconsistent, tips[0], roots[0]); err == nil ||
		verifyAnchoredFloor(ctx, stores[3], initial) != nil {
		t.Fatal("pristine journal contradicted by own public vote accepted")
	}
	v = reopen(initial)
	one, err := v.CatchUpOrdinary(ctx, first, tips[0], roots[0])
	if err != nil || one.Journal.Revision != 2 || one.PreviousDigest != initial.Digest ||
		one.Journal.State.Height != 2 || verifyAnchoredFloor(ctx, stores[3], one) != nil {
		t.Fatal("H1 catchup", err)
	}
	v = reopen(one)
	two, err := v.CatchUpOrdinary(ctx, h, tips[1], roots[1])
	if err != nil || two.Journal.Revision != 3 || two.PreviousDigest != one.Digest ||
		two.Journal.State.Height != 3 || verifyAnchoredFloor(ctx, stores[3], two) != nil {
		t.Fatal("H2 catchup", err)
	}
	if _, err := OpenExperimentalStrictValidatorRuntime(ctx, dirs[3], key, initial, stores[3]); err == nil {
		t.Fatal("stale genesis reopened")
	}
	v = reopen(two)
	next, vote, err := v.VoteAdmitted(ctx, h, candidate, PurposePrevote, nil, ExperimentalAnchoredOrdinary)
	if err != nil || next.Journal.Revision != 4 || !bytes.Equal(vote.PublicKey, initial.Journal.ValidatorPublicKey) ||
		vote.VerifyCryptographic(g.network, 0, PurposePrevote) != nil || vote.Height != 3 ||
		verifyAnchoredFloor(ctx, stores[3], next) != nil {
		t.Fatal("same key failed H3 vote", err)
	}
	t.Log("ZSA3_PRISTINE_CERTIFIED_CATCHUP_SAME_IDENTITY_H3_PASS")
}
