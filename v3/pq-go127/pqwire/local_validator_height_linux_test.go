//go:build linux

package pqwire

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestV3LocalValidatorJournalAuthenticatedHeightAdvance(t *testing.T) {
	f := testV3OnlyChain(t)
	ctx := context.Background()
	key := f.validatorB[0]
	pub := key.PublicKey().Bytes()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := NewExperimentalSigningJournalGenesis(pub, f.tip.Network, f.tip.ActiveEpoch, f.tip.Height)
	if err != nil || ProvisionExperimentalLocalValidatorJournal(dir, first) != nil {
		t.Fatal("cannot provision lab H2 journal", err)
	}
	open := func(floor ExperimentalSigningJournalEntry) *ExperimentalLocalValidatorJournal {
		t.Helper()
		j, err := OpenExperimentalLocalValidatorJournal(dir, floor)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	advance := func(j *ExperimentalLocalValidatorJournal, blocks []ExperimentalV3OnlyProposedBlock, tip ExperimentalCheckpoint, root [32]byte) (ExperimentalSigningJournalEntry, error) {
		return j.AdvanceAfterVerifiedV3OnlyBlock(ctx, f.genesis.cert, f.genesis.pin, f.genesis.council,
			f.rosterA, f.accounts, blocks, tip, root)
	}
	refuse := func(j *ExperimentalLocalValidatorJournal, blocks []ExperimentalV3OnlyProposedBlock, tip ExperimentalCheckpoint, root [32]byte) {
		t.Helper()
		if r, err := advance(j, blocks, tip, root); err == nil || r.Revision != 0 || len(r.ValidatorPublicKey) != 0 {
			t.Fatal("unverified height advancement released a record")
		}
	}
	j := open(first)
	refuse(j, f.proposed, f.tip, f.tipStateRoot)
	voted, vote, err := j.SignPrevote(ctx, key, 2, f.tip.BlockHash)
	if err != nil || vote.VerifyCryptographic(f.tip.Network, f.tip.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("H2 prevote", err)
	}
	j = open(voted)
	refuse(j, f.proposed, f.tip, f.tipStateRoot)
	locked, commit, err := j.SignPrecommit(ctx, key, f.proposed[1].Executed.Phases.PrevoteQC, f.tip.ActiveRosterRoot, f.rosterB)
	if err != nil || commit.VerifyCryptographic(f.tip.Network, f.tip.ActiveEpoch, PurposePrecommit) != nil {
		t.Fatal("H2 precommit", err)
	}
	j = open(locked)
	bad := cloneV3OnlyProposed(f.proposed)
	bad[1].Proposal.Signature[0] ^= 1
	refuse(j, bad, f.tip, f.tipStateRoot)
	bad = cloneV3OnlyProposed(f.proposed)
	bad[1].Executed.Phases.PrecommitQC.Signers[0].Signature[0] ^= 1
	refuse(j, bad, f.tip, f.tipStateRoot)
	wrong := f.tip
	wrong.BlockHash[0] ^= 1
	refuse(j, f.proposed, wrong, f.tipStateRoot)
	wrong = f.tip
	wrong.Height++
	refuse(j, f.proposed, wrong, f.tipStateRoot)
	wrong = f.tip
	wrong.ActiveEpoch++
	refuse(j, f.proposed, wrong, f.tipStateRoot)
	badRoot := f.tipStateRoot
	badRoot[0] ^= 1
	refuse(j, f.proposed, f.tip, badRoot)
	before, err := locked.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	h3, err := advance(j, f.proposed, f.tip, f.tipStateRoot)
	if err != nil || h3.Revision != locked.Revision+1 || h3.PreviousDigest != locked.Digest ||
		h3.State.Height != 3 || h3.State.Epoch != f.tip.ActiveEpoch ||
		h3.State.HasPrevote || h3.State.HasPrecommit || h3.State.Locked {
		t.Fatal("valid H2->H3 journal advance", err)
	}
	refuse(j, f.proposed, f.tip, f.tipStateRoot)
	if _, err := OpenExperimentalLocalValidatorJournal(dir, locked); err == nil {
		t.Fatal("old H2 floor reopened after advancement")
	}
	// Construct and sign a genuine next block under the same authenticated
	// committee; prove the new journal is usable, not just a reset.
	accounts, err := verifiedExperimentalV3OnlyAccounts(f.genesis.cert, f.genesis.pin, f.genesis.council,
		f.rosterA, f.accounts, f.proposed, f.tip, f.tipStateRoot)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := testSignNextWalletTransfer(f, f.walletKeys[0], f.walletKeys[2].PublicKey().Bytes(), 13)
	if err != nil {
		t.Fatal(err)
	}
	signed, tip, _, root := testMakeExecutedBlock(t, f.tip, f.rosterB, f.validatorB, accounts, []ExperimentalTransfer{tx}, nil)
	header := signed.Signed.Header
	phases := testTwoPhaseProof(t, header, f.rosterB, f.validatorB, 2)
	blocks := append(cloneV3OnlyProposed(f.proposed), ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: header, Transfers: signed.Transfers, Phases: phases,
		},
		Proposal: testSignScheduledV3Proposal(t, header, f.rosterB, f.validatorB, 2),
	})
	j = open(h3)
	refuse(j, f.proposed, f.tip, f.tipStateRoot)
	voted3, vote3, err := j.SignPrevote(ctx, key, 2, tip.BlockHash)
	if err != nil || vote3.Height != 3 || vote3.VerifyCryptographic(tip.Network, tip.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("H3 prevote", err)
	}
	j = open(voted3)
	locked3, commit3, err := j.SignPrecommit(ctx, key, phases.PrevoteQC, tip.ActiveRosterRoot, f.rosterB)
	if err != nil || commit3.Height != 3 || commit3.VerifyCryptographic(tip.Network, tip.ActiveEpoch, PurposePrecommit) != nil {
		t.Fatal("H3 precommit", err)
	}
	j = open(locked3)
	h4, err := advance(j, blocks, tip, root)
	if err != nil || h4.Revision != h3.Revision+3 || h4.State.Height != 4 ||
		h4.PreviousDigest != locked3.Digest || h4.State.Locked {
		t.Fatal("valid H3->H4 journal advance", err)
	}
	// Restoring the previous height cannot be accepted against the
	// independently retained new floor.
	if err := os.WriteFile(filepath.Join(dir, localValidatorState), before, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalValidatorJournal(dir, h4); err == nil {
		t.Fatal("restored H2 accepted against H4 floor")
	}
}
