//go:build linux

package pqwire

import (
	"context"
	"crypto/mldsa"
	"os"
	"testing"
)

func TestV3AnchoredRetainedValidatorEpochContinuity(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	roster := append([]Validator(nil), f.rosterB...)
	keys := append([]*mldsa.PrivateKey(nil), f.validatorB...)
	roster[2].PublicKey = f.validatorA[0].PublicKey().Bytes()
	keys[2] = f.validatorA[0]
	start, startRoot, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _ := testSignedTransition(t, g.network, 0, 2, f.rosterA, f.validatorA, roster, []int{0, 1, 2})
	signed, tip, accounts, root := testMakeExecutedBlock(t, start, f.rosterA, f.validatorA, f.accounts, f.proposed[0].Executed.Transfers, &tr)
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	c := ExperimentalUncommittedV3Proposal{
		Header: signed.Signed.Header, Transfers: signed.Transfers, Transition: &tr,
		Proposal: testSignScheduledV3Proposal(t, signed.Signed.Header, f.rosterA, f.validatorA, 2),
	}
	const n = 3
	var dirs [n]string
	var floors [n]ExperimentalAnchoredValidatorRecord
	var votes []Evidence
	var retainedFloor *testAnchoredFloorStore
	open := func(i int) *ExperimentalAnchoredValidator {
		t.Helper()
		var v *ExperimentalAnchoredValidator
		var err error
		if i == 0 {
			v, err = OpenExperimentalAnchoredValidatorWithFloor(ctx, dirs[i], floors[i], retainedFloor)
		} else {
			v, err = OpenExperimentalAnchoredValidator(dirs[i], floors[i])
		}
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for i := 0; i < n; i++ {
		dirs[i] = t.TempDir()
		if os.Chmod(dirs[i], 0o700) != nil {
			t.Fatal("directory mode")
		}
		floors[i], err = NewExperimentalAnchoredValidatorRecord(f.validatorA[i].PublicKey().Bytes(), g.pin, start, startRoot)
		if err != nil || ProvisionExperimentalAnchoredValidator(dirs[i], floors[i], h) != nil {
			t.Fatal("old provisioning", err)
		}
		if i == 0 {
			retainedFloor = newTestAnchoredFloorStore(t, dirs[i], floors[i])
		}
		v := open(i)
		if r, e, err := v.SignPrevote(ctx, f.validatorA[i], h, c); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("ordinary vote accepted handover")
		}
		bad := c
		broken := tr
		broken.Approvals = broken.Approvals[:2]
		bad.Transition = &broken
		if r, e, err := v.SignHandoverPrevote(ctx, f.validatorA[i], h, bad); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("insufficient transition approvals")
		}
		r, e, err := v.SignHandoverPrevote(ctx, f.validatorA[i], h, c)
		if err != nil {
			t.Fatal(err)
		}
		floors[i] = r
		votes = append(votes, e)
	}
	build := func(phase Purpose, header ExperimentalBlockHeader, roster []Validator, votes []Evidence) ExperimentalPhaseCertificate {
		t.Helper()
		target, err := header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		q, err := BuildExperimentalPhaseCertificate(phase, header.Network, header.Epoch, header.Height, 2, target, header.RosterRoot, roster, votes)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	pv := build(PurposePrevote, c.Header, f.rosterA, votes)
	votes = nil
	for i := 0; i < n; i++ {
		r, e, err := open(i).SignHandoverPrecommit(ctx, f.validatorA[i], h, c, pv)
		if err != nil {
			t.Fatal(err)
		}
		floors[i] = r
		votes = append(votes, e)
	}
	pc := build(PurposePrecommit, c.Header, f.rosterA, votes)
	h.Blocks = []ExperimentalV3OnlyProposedBlock{{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: c.Header, Transfers: c.Transfers, Transition: &tr,
			Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv, PrecommitQC: pc},
		},
		Proposal: c.Proposal,
	}}
	for i := 1; i < n; i++ {
		if r, err := open(i).AdvanceRetainedEpoch(ctx, h, tip, root); err == nil || r.Journal.Revision != 0 {
			t.Fatal("removed key advanced")
		}
	}
	before := floors[0]
	testAnchoredSIGKILLRecovery(t, dirs[0], before)
	v := open(0)
	wrong := root
	wrong[0] ^= 1
	if r, err := v.AdvanceRetainedEpoch(ctx, h, tip, wrong); err == nil || r.Journal.Revision != 0 {
		t.Fatal("false state root advanced")
	}
	next, err := v.AdvanceRetainedEpoch(ctx, h, tip, root)
	if err != nil || next.Journal.Revision != 4 || next.Journal.State.Epoch != 1 ||
		next.Journal.State.Height != 2 || next.PreviousDigest != before.Digest ||
		next.Journal.PreviousDigest != before.Journal.Digest || next.Journal.State.Locked {
		t.Fatal("retained identity failed epoch advance", err)
	}
	if _, err := OpenExperimentalAnchoredValidator(dirs[0], before); err == nil {
		t.Fatal("old epoch reopened")
	}
	// The retained identity votes H2 on the SAME persisted journal.
	floors[0] = next
	second, tip2, _, root2 := testMakeExecutedBlock(t, tip, roster, keys, accounts, f.proposed[1].Executed.Transfers, nil)
	c2 := ExperimentalUncommittedV3Proposal{
		Header: second.Signed.Header, Transfers: second.Transfers,
		Proposal: testSignScheduledV3Proposal(t, second.Signed.Header, roster, keys, 2),
	}
	votes = nil
	var nextDirs [n]string
	var nextFloors [n]ExperimentalAnchoredValidatorRecord
	nextDirs[2], nextFloors[2] = dirs[0], next
	for i := 0; i < n; i++ {
		if i != 2 {
			nextDirs[i] = t.TempDir()
			if os.Chmod(nextDirs[i], 0o700) != nil {
				t.Fatal("directory mode")
			}
			nextFloors[i], err = NewExperimentalAnchoredValidatorRecord(keys[i].PublicKey().Bytes(), g.pin, tip, root)
			if err != nil || ProvisionExperimentalPendingAnchoredValidator(nextDirs[i], nextFloors[i], h) != nil {
				t.Fatal("new identity provision", err)
			}
		}
		var v *ExperimentalAnchoredValidator
		if i == 2 {
			v, err = OpenExperimentalAnchoredValidatorWithFloor(ctx, nextDirs[i], nextFloors[i], retainedFloor)
		} else {
			v, err = OpenExperimentalAnchoredValidator(nextDirs[i], nextFloors[i])
		}
		if err != nil {
			t.Fatal(err)
		}
		r, e, err := v.SignActivationPrevote(ctx, keys[i], h, c2)
		if err != nil {
			t.Fatal(err)
		}
		nextFloors[i] = r
		votes = append(votes, e)
	}
	pv2 := build(PurposePrevote, c2.Header, roster, votes)
	votes = nil
	for i := 0; i < n; i++ {
		var v *ExperimentalAnchoredValidator
		if i == 2 {
			v, err = OpenExperimentalAnchoredValidatorWithFloor(ctx, nextDirs[i], nextFloors[i], retainedFloor)
		} else {
			v, err = OpenExperimentalAnchoredValidator(nextDirs[i], nextFloors[i])
		}
		if err != nil {
			t.Fatal(err)
		}
		r, e, err := v.SignActivationPrecommit(ctx, keys[i], h, c2, pv2)
		if err != nil {
			t.Fatal(err)
		}
		nextFloors[i] = r
		votes = append(votes, e)
	}
	pc2 := build(PurposePrecommit, c2.Header, roster, votes)
	testAnchoredSIGKILLRecovery(t, nextDirs[2], nextFloors[2])
	h.Blocks = append(h.Blocks, ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: c2.Header, Transfers: c2.Transfers,
			Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv2, PrecommitQC: pc2},
		},
		Proposal: c2.Proposal,
	})
	if err := VerifyPinnedExperimentalV3OnlyChain(g.cert, g.pin, g.council, f.rosterA, f.accounts, h.Blocks, tip2, root2); err != nil {
		t.Fatal("strict handover verification", err)
	}
	v, err = OpenExperimentalAnchoredValidatorWithFloor(ctx, nextDirs[2], nextFloors[2], retainedFloor)
	if err != nil {
		t.Fatal(err)
	}
	final, err := v.CompleteActivation(ctx, h, tip2, root2)
	if err != nil || final.Journal.Revision != 7 || final.Journal.State.Height != 3 || final.Journal.State.Epoch != 1 {
		t.Fatal("retained identity did not complete H2", err)
	}
	if retainedFloor.writes != 6 || verifyAnchoredFloor(ctx, retainedFloor, final) != nil {
		t.Fatal("external floor did not follow all six retained-key transitions")
	}
	t.Log("ZSA3_RETAINED_VALIDATOR_EPOCH_CONTINUITY_PASS")
}
