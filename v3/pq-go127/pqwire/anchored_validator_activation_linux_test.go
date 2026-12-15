//go:build linux

package pqwire

import (
	"context"
	"os"
	"testing"
)

func TestV3AnchoredNewRosterFirstVotesCompleteHandover(t *testing.T) {
	f := testV3OnlyChain(t)
	ctx := context.Background()
	old := f.proposed[0].Executed
	hash, err := old.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{
		Network: old.Header.Network, Height: 1, BlockHash: hash,
		ActiveEpoch: old.Transition.ToEpoch, ActiveRosterRoot: old.Transition.ToRoot,
	}
	history := ExperimentalValidatorHistory{
		Genesis: f.genesis.cert, Council: f.genesis.council, Validators: f.rosterA,
		Accounts: f.accounts, Blocks: f.proposed[:1],
	}
	candidate := ExperimentalUncommittedV3Proposal{
		Header: f.proposed[1].Executed.Header, Transfers: f.proposed[1].Executed.Transfers,
		Proposal: f.proposed[1].Proposal,
	}
	// Three distinct new-roster identities, independent local journal
	// directories. Only votes from these handles enter the new QCs.
	const count = 3
	var dirs [count]string
	var floors [count]ExperimentalAnchoredValidatorRecord
	var votes []Evidence
	open := func(i int) *ExperimentalAnchoredValidator {
		t.Helper()
		v, err := OpenExperimentalAnchoredValidator(dirs[i], floors[i])
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	oldKey := f.validatorA[0].PublicKey().Bytes()
	oldRecord, err := NewExperimentalAnchoredValidatorRecord(oldKey, f.genesis.pin, parent, old.Header.StateRoot)
	if err != nil {
		t.Fatal(err)
	}
	oldDir := t.TempDir()
	if os.Chmod(oldDir, 0o700) != nil || ProvisionExperimentalPendingAnchoredValidator(oldDir, oldRecord, history) == nil {
		t.Fatal("removed old validator admitted")
	}
	for i := 0; i < count; i++ {
		key := f.validatorB[i]
		dirs[i] = t.TempDir()
		if os.Chmod(dirs[i], 0o700) != nil {
			t.Fatal("directory mode")
		}
		floors[i], err = NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), f.genesis.pin, parent, old.Header.StateRoot)
		if err != nil {
			t.Fatal(err)
		}
		if ProvisionExperimentalAnchoredValidator(dirs[i], floors[i], history) == nil {
			t.Fatal("ordinary provisioning accepted pending parent")
		}
		if err := ProvisionExperimentalPendingAnchoredValidator(dirs[i], floors[i], history); err != nil {
			t.Fatal("genuine next roster admission", err)
		}
		if ProvisionExperimentalPendingAnchoredValidator(dirs[i], floors[i], history) == nil {
			t.Fatal("duplicate provisioning")
		}
		v := open(i)
		if r, e, err := v.SignPrevote(ctx, key, history, candidate); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("implicit fallback to pending vote")
		}
		if r, e, err := v.SignActivationPrevote(ctx, f.validatorA[0], history, candidate); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("old key signed next-roster vote")
		}
		bad := candidate
		bad.Header.ParentHash[0] ^= 1
		bad.Proposal = testSignScheduledV3Proposal(t, bad.Header, f.rosterB, f.validatorB, 2)
		if r, e, err := v.SignActivationPrevote(ctx, key, history, bad); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("wrong parent signed")
		}
		r, e, err := v.SignActivationPrevote(ctx, key, history, candidate)
		if err != nil || r.Journal.Revision != 2 || r.Parent != parent {
			t.Fatal("genuine first prevote", err)
		}
		floors[i] = r
		votes = append(votes, e)
	}
	c := candidate.Header
	prevotes, err := BuildExperimentalPhaseCertificate(PurposePrevote, c.Network, c.Epoch, c.Height, 2, f.tip.BlockHash, c.RosterRoot, f.rosterB, votes)
	if err != nil {
		t.Fatal("new journal prevote quorum", err)
	}
	votes = nil
	for i := 0; i < count; i++ {
		v := open(i)
		bad := clonePhaseCert(prevotes)
		bad.Signers[0].Signature[0] ^= 1
		if r, e, err := v.SignActivationPrecommit(ctx, f.validatorB[i], history, candidate, bad); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
			t.Fatal("forged activation quorum")
		}
		r, e, err := v.SignActivationPrecommit(ctx, f.validatorB[i], history, candidate, prevotes)
		if err != nil || r.Journal.Revision != 3 || !r.Journal.State.Locked {
			t.Fatal("genuine first precommit", err)
		}
		floors[i] = r
		votes = append(votes, e)
	}
	precommits, err := BuildExperimentalPhaseCertificate(PurposePrecommit, c.Network, c.Epoch, c.Height, 2, f.tip.BlockHash, c.RosterRoot, f.rosterB, votes)
	if err != nil {
		t.Fatal("new journal precommit quorum", err)
	}
	// Discard fixture H2 QCs. Replace both with actual locally persisted
	// votes and require the unchanged strict historical verification.
	history.Blocks = append(cloneV3OnlyProposed(history.Blocks), ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: c, Transfers: candidate.Transfers,
			Phases: ExperimentalTwoPhaseCommit{PrevoteQC: prevotes, PrecommitQC: precommits},
		},
		Proposal: candidate.Proposal,
	})
	if err := VerifyPinnedExperimentalV3OnlyChain(history.Genesis, f.genesis.pin, history.Council, history.Validators, history.Accounts, history.Blocks, f.tip, f.tipStateRoot); err != nil {
		t.Fatal("new-roster actual journal votes did not complete strict proof", err)
	}
	for i := 0; i < count; i++ {
		v := open(i)
		badHistory := history
		badHistory.Blocks = cloneV3OnlyProposed(history.Blocks)
		badHistory.Blocks[1].Executed.Phases.PrecommitQC.Signers = badHistory.Blocks[1].Executed.Phases.PrecommitQC.Signers[:2]
		if r, err := v.CompleteActivation(ctx, badHistory, f.tip, f.tipStateRoot); err == nil || r.Journal.Revision != 0 {
			t.Fatal("incomplete new quorum advanced journal")
		}
		if r, err := v.Advance(ctx, history, f.tip, f.tipStateRoot); err == nil || r.Journal.Revision != 0 {
			t.Fatal("ordinary advance silently fell back to activation")
		}
		r, err := v.CompleteActivation(ctx, history, f.tip, f.tipStateRoot)
		if err != nil || r.Journal.Revision != 4 || r.Parent != f.tip || r.Journal.State.Height != 3 ||
			r.Journal.State.Locked || r.PreviousDigest != floors[i].Digest {
			t.Fatal("genuine activation completion", err)
		}
		floors[i] = r
		_ = open(i)
	}
	t.Log("NEW_ROSTER_ZSA3_THREE_JOURNAL_HANDOVER_PASS")
}


func TestV3AnchoredActivationRejectsReprovisioningRetainedValidator(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	roster := append([]Validator(nil), f.rosterB...)
	// The transition is genuine and authorized; membership overlaps.
	// Only the new-key provisioning API must refuse this existing key.
	roster[3].PublicKey = f.validatorA[0].PublicKey().Bytes()
	start, _, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _ := testSignedTransition(t, g.network, 0, 2, f.rosterA, f.validatorA, roster, []int{0, 1, 2})
	signed, tip, _, root := testMakeExecutedBlock(t, start, f.rosterA, f.validatorA, f.accounts, f.proposed[0].Executed.Transfers, &tr)
	header := signed.Signed.Header
	h := ExperimentalValidatorHistory{
		Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts,
		Blocks: []ExperimentalV3OnlyProposedBlock{{
			Executed: ExperimentalPhaseOnlyExecutedBlock{
				Header: header, Transfers: signed.Transfers, Transition: &tr,
				Phases: testTwoPhaseProof(t, header, f.rosterA, f.validatorA, 2),
			},
			Proposal: testSignScheduledV3Proposal(t, header, f.rosterA, f.validatorA, 2),
		}},
	}
	if _, err := VerifyPinnedExperimentalPendingRosterActivation(g.cert, g.pin, g.council, f.rosterA, f.accounts, h.Blocks, tip, root); err != nil {
		t.Fatal("genuine overlapping roster authorization must be valid", err)
	}
	record, err := NewExperimentalAnchoredValidatorRecord(roster[3].PublicKey, g.pin, tip, root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil {
		t.Fatal("directory mode")
	}
	if ProvisionExperimentalPendingAnchoredValidator(dir, record, h) == nil {
		t.Fatal("existing validator identity was reprovisioned")
	}
	if !absentValidatorRecord(dir, anchoredValidatorState) {
		t.Fatal("rejected provisioning wrote a record")
	}
}
