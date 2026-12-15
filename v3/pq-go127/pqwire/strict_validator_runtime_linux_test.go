//go:build linux

package pqwire

import (
	"context"
	"os"
	"testing"
)

func TestV3StrictValidatorRuntimeActivationAndAdvance(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts, Blocks: f.proposed[:1]}
	first := f.proposed[0].Executed
	hash, err := first.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{Network: first.Header.Network, Height: 1, BlockHash: hash,
		ActiveEpoch: first.Transition.ToEpoch, ActiveRosterRoot: first.Transition.ToRoot}
	key := f.validatorB[0]
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, parent, first.Header.StateRoot)
	if err != nil {
		t.Fatal(err)
	}
	dir, floorDir := t.TempDir(), t.TempDir()
	if os.Chmod(dir, 0o700) != nil || os.Chmod(floorDir, 0o700) != nil ||
		ProvisionExperimentalPendingAnchoredValidator(dir, r, h) != nil ||
		ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, r, h, true) != nil {
		t.Fatal("fresh activation enrollment")
	}
	store := NewExperimentalLocalAnchoredFloorStore(floorDir)
	if _, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, nil); err == nil {
		t.Fatal("missing floor accepted")
	}
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	second := f.proposed[1]
	c := ExperimentalUncommittedV3Proposal{Header: second.Executed.Header, Transfers: second.Executed.Transfers, Proposal: second.Proposal}
	prevote, e, err := v.Vote(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredActivation)
	if err != nil || prevote.Journal.Revision != 2 || e.VerifyCryptographic(parent.Network, parent.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("activation prevote", err)
	}
	// Returned records cannot mutate runtime-owned identity bytes.
	prevote.Journal.ValidatorPublicKey[0] ^= 1
	locked, e, err := v.Vote(ctx, h, c, PurposePrecommit, &second.Executed.Phases.PrevoteQC, ExperimentalAnchoredActivation)
	if err != nil || locked.Journal.Revision != 3 || !locked.Journal.State.Locked ||
		e.VerifyCryptographic(parent.Network, parent.ActiveEpoch, PurposePrecommit) != nil {
		t.Fatal("activation precommit", err)
	}
	h.Blocks = f.proposed
	final, err := v.Advance(ctx, h, f.tip, f.tipStateRoot, ExperimentalAnchoredActivation)
	if err != nil || final.Journal.Revision != 4 || final.Journal.State.Height != 3 ||
		verifyAnchoredFloor(ctx, store, final) != nil {
		t.Fatal("strict activation completion", err)
	}
	snapshot, stopped := v.Snapshot()
	if stopped || !equalAnchoredValidator(snapshot, final) {
		t.Fatal("runtime snapshot mismatch")
	}
}

func TestV3StrictValidatorRuntimeStopsOnAmbiguousFloor(t *testing.T) {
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
	store.mode = "lost-ack"
	if next, e, err := v.Vote(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover); err == nil ||
		next.Journal.Revision != 0 || len(e.Signature) != 0 {
		t.Fatal("uncertain floor released evidence")
	}
	store.mode = "ok"
	if next, e, err := v.Vote(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover); err == nil ||
		next.Journal.Revision != 0 || len(e.Signature) != 0 || store.writes != 1 {
		t.Fatal("stopped runtime retried")
	}
	snapshot, stopped := v.Snapshot()
	if !stopped || !equalAnchoredValidator(snapshot, r) {
		t.Fatal("uncertain successor became acknowledged snapshot")
	}
	current, err := readAnchoredValidator(dir)
	if err != nil || current.Journal.Revision != 2 || verifyAnchoredFloor(ctx, store, current) != nil {
		t.Fatal("ambiguous reservation rolled back", err)
	}
	if _, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, snapshot, store); err == nil {
		t.Fatal("old acknowledged snapshot reopened after ambiguous commit")
	}
}
