package pqwire

import "testing"

func TestV3PendingRosterActivationIsNotCompletedHandover(t *testing.T) {
	f := testV3OnlyChain(t)
	first := f.proposed[0].Executed
	hash, err := first.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	tr := first.Transition
	parent := ExperimentalCheckpoint{
		Network: first.Header.Network, Height: 1, BlockHash: hash,
		ActiveEpoch: tr.ToEpoch, ActiveRosterRoot: tr.ToRoot,
	}
	root := first.Header.StateRoot
	verify := func(blocks []ExperimentalV3OnlyProposedBlock, parent ExperimentalCheckpoint, root [32]byte) (ExperimentalPendingRosterActivation, error) {
		return VerifyPinnedExperimentalPendingRosterActivation(f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA, f.accounts, blocks, parent, root)
	}
	prefix := f.proposed[:1]
	result, err := verify(prefix, parent, root)
	if err != nil || result.Parent != parent || result.ParentStateRoot != root ||
		result.PreviousEpoch != tr.FromEpoch || result.PreviousRosterRoot != tr.FromRoot ||
		result.ActivationHeight != 2 || result.TransitionDigest != first.Header.TransitionDigest {
		t.Fatal("genuine old-roster authorization refused", err)
	}
	// The strict historical verifier and wallet readback still reject
	// H1 alone, despite genuine OLD proposer and both valid OLD QCs.
	if err := VerifyPinnedExperimentalV3OnlyChain(f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA, f.accounts, prefix, parent, root); err == nil {
		t.Fatal("historical verifier accepted incomplete handover")
	}
	if a, err := VerifyPinnedExperimentalV3OnlyAccount(f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA, f.accounts, prefix, parent, root, f.walletKeys[0].PublicKey().Bytes()); err == nil || a != (ExperimentalVerifiedAccount{}) {
		t.Fatal("wallet readback treated pending activation as complete")
	}
	if err := testVerifyV3Only(f); err != nil {
		t.Fatal("genuine H2 proof no longer completes handover", err)
	}
	refuse := func(blocks []ExperimentalV3OnlyProposedBlock, tip ExperimentalCheckpoint, root [32]byte) {
		t.Helper()
		if got, err := verify(blocks, tip, root); err == nil || got != (ExperimentalPendingRosterActivation{}) {
			t.Fatal("invalid activation accepted")
		}
	}
	refuse(f.proposed, f.tip, f.tipStateRoot) // no terminal transition
	refuse(nil, parent, root)
	wrong := parent
	wrong.ActiveEpoch++
	refuse(prefix, wrong, root)
	wrong = parent
	wrong.ActiveRosterRoot[0] ^= 1
	refuse(prefix, wrong, root)
	wrong = parent
	wrong.BlockHash[0] ^= 1
	refuse(prefix, wrong, root)
	badRoot := root
	badRoot[0] ^= 1
	refuse(prefix, parent, badRoot)
	for _, change := range []func(*ExperimentalV3OnlyProposedBlock){
		func(b *ExperimentalV3OnlyProposedBlock) { b.Proposal.Signature[0] ^= 1 },
		func(b *ExperimentalV3OnlyProposedBlock) { b.Executed.Phases.PrecommitQC.Signers[0].Signature[0] ^= 1 },
		func(b *ExperimentalV3OnlyProposedBlock) {
			b.Executed.Phases.PrevoteQC.Signers = b.Executed.Phases.PrevoteQC.Signers[:2]
		},
		func(b *ExperimentalV3OnlyProposedBlock) { b.Executed.Transfers[0].Amount++ },
		func(b *ExperimentalV3OnlyProposedBlock) {
			b.Executed.Transition.Approvals = b.Executed.Transition.Approvals[:2]
		},
		func(b *ExperimentalV3OnlyProposedBlock) { b.Executed.Transition.ActivationHeight++ },
		func(b *ExperimentalV3OnlyProposedBlock) { b.Executed.Transition.NextRoster[0].Power++ },
	} {
		bad := cloneV3OnlyProposed(prefix)
		change(&bad[0])
		refuse(bad, parent, root)
	}
}

func TestV3PendingRosterActivationRejectsCouncilRoleAlias(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	roster := append([]Validator(nil), f.rosterB...)
	roster[3].PublicKey = g.authorities[0].PublicKey().Bytes()
	start, _, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _ := testSignedTransition(t, g.network, 0, 2, f.rosterA, f.validatorA, roster, []int{0, 1, 2})
	signed, tip, _, root := testMakeExecutedBlock(t, start, f.rosterA, f.validatorA, f.accounts, f.proposed[0].Executed.Transfers, &tr)
	h := signed.Signed.Header
	block := ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h, Transfers: signed.Transfers, Transition: &tr,
			Phases: testTwoPhaseProof(t, h, f.rosterA, f.validatorA, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h, f.rosterA, f.validatorA, 2),
	}
	if got, err := VerifyPinnedExperimentalPendingRosterActivation(g.cert, g.pin, g.council, f.rosterA, f.accounts, []ExperimentalV3OnlyProposedBlock{block}, tip, root); err == nil || got != (ExperimentalPendingRosterActivation{}) {
		t.Fatal("genuinely approved council key admitted to next roster")
	}
}
