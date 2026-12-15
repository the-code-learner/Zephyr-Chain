//go:build linux

package pqwire

import (
	"context"
	"os"
	"testing"
)

func TestV3AdmittedVotesRejectInvalidEvidenceWithoutStopping(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	start, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	key := f.validatorA[0]
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, start, root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil || ProvisionExperimentalAnchoredValidator(dir, r, h) != nil {
		t.Fatal("genesis provisioning")
	}
	store := newTestAnchoredFloorStore(t, dir, r)
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal}
	reject := func(candidate ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, mode ExperimentalAnchoredMode, expected ExperimentalAnchoredValidatorRecord, writes int) {
		t.Helper()
		next, e, err := v.VoteAdmitted(ctx, h, candidate, phase, qc, mode)
		if err != ErrExperimentalVoteAdmission || next.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("invalid input not classified as safe refusal", err)
		}
		snapshot, stopped := v.Snapshot()
		current, err := readAnchoredValidator(dir)
		if stopped || err != nil || !equalAnchoredValidator(current, expected) ||
			!equalAnchoredValidator(snapshot, expected) || store.writes != writes ||
			verifyAnchoredFloor(ctx, store, expected) != nil {
			t.Fatal("rejected evidence altered session or floor", err)
		}
	}
	bad := c
	bad.Header.StateRoot[0] ^= 1
	reject(bad, PurposePrevote, nil, ExperimentalAnchoredHandover, r, 0)
	reject(c, PurposePrevote, nil, ExperimentalAnchoredOrdinary, r, 0)
	reject(c, PurposePrevote, nil, 0, r, 0)
	reject(c, PurposePrecommit, &block.Executed.Phases.PrevoteQC, ExperimentalAnchoredHandover, r, 0)
	prevoted, e, err := v.VoteAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover)
	if err != nil || e.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("valid vote after hostile evidence", err)
	}
	badQC := block.Executed.Phases.PrevoteQC
	badQC.Round++
	reject(c, PurposePrecommit, &badQC, ExperimentalAnchoredHandover, prevoted, 1)
	store.mode = "lost-ack"
	next, e, err := v.VoteAdmitted(ctx, h, c, PurposePrecommit, &block.Executed.Phases.PrevoteQC, ExperimentalAnchoredHandover)
	if err != ErrExperimentalFencing || next.Journal.Revision != 0 || len(e.Signature) != 0 {
		t.Fatal("uncertain commit was misclassified", err)
	}
	snapshot, stopped := v.Snapshot()
	current, err := readAnchoredValidator(dir)
	if !stopped || !equalAnchoredValidator(snapshot, prevoted) || err != nil ||
		current.Journal.Revision != 3 || !current.Journal.State.Locked || store.writes != 2 {
		t.Fatal("fail-stop did not preserve ambiguous reservation", err)
	}
	store.mode = "ok"
	if _, e, err := v.VoteAdmitted(ctx, h, c, PurposePrecommit, &block.Executed.Phases.PrevoteQC, ExperimentalAnchoredHandover); err != ErrExperimentalFencing || len(e.Signature) != 0 {
		t.Fatal("stopped session retried")
	}
}
