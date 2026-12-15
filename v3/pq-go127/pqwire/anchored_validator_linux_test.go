//go:build linux

package pqwire

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestV3AnchoredValidatorAtomicParentAndJournal(t *testing.T) {
	f := testV3OnlyChain(t)
	key := f.validatorB[0]
	ctx := context.Background()
	h := ExperimentalValidatorHistory{Genesis: f.genesis.cert, Council: f.genesis.council, Validators: f.rosterA, Accounts: f.accounts, Blocks: f.proposed}
	late, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), f.genesis.pin, f.tip, f.tipStateRoot)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil {
		t.Fatal("directory mode")
	}
	if ProvisionExperimentalAnchoredValidator(dir, late, h) == nil {
		t.Fatal("ordinary provisioning reset a historical identity")
	}
	if _, err := os.Lstat(filepath.Join(dir, anchoredValidatorState)); !os.IsNotExist(err) {
		t.Fatal("rejected provisioning wrote an anchored record")
	}

	// Enter at the actual pending H1 handover, vote H2, and advance
	// the same record before exercising the H3 atomic journal race.
	old := f.proposed[0].Executed
	hash, err := old.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{
		Network: old.Header.Network, Height: 1, BlockHash: hash,
		ActiveEpoch: old.Transition.ToEpoch, ActiveRosterRoot: old.Transition.ToRoot,
	}
	prefix := h
	prefix.Blocks = f.proposed[:1]
	fresh, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), f.genesis.pin, parent, old.Header.StateRoot)
	if err != nil || ProvisionExperimentalPendingAnchoredValidator(dir, fresh, prefix) != nil {
		t.Fatal("pending provision", err)
	}
	if ProvisionExperimentalPendingAnchoredValidator(dir, fresh, prefix) == nil ||
		ProvisionExperimentalLocalValidatorJournal(dir, fresh.Journal) == nil {
		t.Fatal("duplicate or legacy provisioning accepted")
	}
	second := f.proposed[1]
	c2 := ExperimentalUncommittedV3Proposal{
		Header: second.Executed.Header, Transfers: second.Executed.Transfers, Proposal: second.Proposal,
	}
	activation, err := OpenExperimentalAnchoredValidator(dir, fresh)
	if err != nil {
		t.Fatal(err)
	}
	floor, _, err := activation.SignActivationPrevote(ctx, key, prefix, c2)
	if err != nil {
		t.Fatal("H2 prevote", err)
	}
	activation, err = OpenExperimentalAnchoredValidator(dir, floor)
	if err != nil {
		t.Fatal(err)
	}
	floor, _, err = activation.SignActivationPrecommit(ctx, key, prefix, c2, second.Executed.Phases.PrevoteQC)
	if err != nil {
		t.Fatal("H2 precommit", err)
	}
	activation, err = OpenExperimentalAnchoredValidator(dir, floor)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := activation.CompleteActivation(ctx, h, f.tip, f.tipStateRoot)
	if err != nil || initial.Journal.Revision != 4 {
		t.Fatal("H2 completion", err)
	}
	// A second empty directory is not an excuse to reset the key.
	reset := t.TempDir()
	if os.Chmod(reset, 0o700) != nil || ProvisionExperimentalAnchoredValidator(reset, late, h) == nil {
		t.Fatal("historical identity reprovisioned in a new directory")
	}
	if _, err := os.Lstat(filepath.Join(reset, anchoredValidatorState)); !os.IsNotExist(err) {
		t.Fatal("rejected reset wrote an anchored record")
	}
	open := func(r ExperimentalAnchoredValidatorRecord) *ExperimentalAnchoredValidator {
		t.Helper()
		v, err := OpenExperimentalAnchoredValidator(dir, r)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, err := OpenExperimentalLocalValidatorJournal(dir, initial.Journal); err == nil {
		t.Fatal("legacy open accepted")
	}
	raw, err := initial.MarshalBinary()
	if err != nil || len(raw) != anchoredValidatorWireSize {
		t.Fatal("canonical record size", err)
	}
	if got, err := ParseExperimentalAnchoredValidatorRecord(raw); err != nil || !equalAnchoredValidator(got, initial) {
		t.Fatal("round trip", err)
	}
	for _, at := range []int{0, 5, 4 + ExperimentalSigningJournalWireSize, len(raw) - 33, len(raw) - 1} {
		bad := append([]byte(nil), raw...)
		bad[at] ^= 1
		if _, err := ParseExperimentalAnchoredValidatorRecord(bad); err == nil {
			t.Fatal("altered record accepted", at)
		}
	}
	accounts, err := verifiedExperimentalV3OnlyAccounts(f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA, f.accounts, f.proposed, f.tip, f.tipStateRoot)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := testSignNextWalletTransfer(f, f.walletKeys[0], f.walletKeys[2].PublicKey().Bytes(), 13)
	if err != nil {
		t.Fatal(err)
	}
	signed, tip, _, root := testMakeExecutedBlock(t, f.tip, f.rosterB, f.validatorB, accounts, []ExperimentalTransfer{tx}, nil)
	header := signed.Signed.Header
	candidate := ExperimentalUncommittedV3Proposal{
		Header: header, Transfers: signed.Transfers, Proposal: testSignScheduledV3Proposal(t, header, f.rosterB, f.validatorB, 2),
	}
	phases := testTwoPhaseProof(t, header, f.rosterB, f.validatorB, 2)
	v := open(initial)
	bad := candidate
	bad.Header.ParentHash[0] ^= 1
	bad.Proposal = testSignScheduledV3Proposal(t, bad.Header, f.rosterB, f.validatorB, 2)
	if r, e, err := v.SignPrevote(ctx, key, h, bad); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
		t.Fatal("signed foreign parent")
	}
	// Eight distinct handles compete for the same durable revision.
	const count = 8
	type result struct {
		r   ExperimentalAnchoredValidatorRecord
		e   Evidence
		err error
	}
	results := make(chan result, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		handle := open(initial)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, e, err := handle.SignPrevote(ctx, key, h, candidate)
			results <- result{r, e, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	var voted ExperimentalAnchoredValidatorRecord
	for res := range results {
		if res.err == nil {
			winners++
			voted = res.r
			if res.e.Target != tip.BlockHash || res.e.VerifyCryptographic(tip.Network, tip.ActiveEpoch, PurposePrevote) != nil {
				t.Fatal("bad vote")
			}
		} else if res.r.Journal.Revision != 0 || len(res.e.Signature) != 0 {
			t.Fatal("losing writer released evidence")
		}
	}
	if winners != 1 || voted.Parent != initial.Parent || voted.ParentRoot != initial.ParentRoot ||
		voted.PreviousDigest != initial.Digest || voted.Journal.Revision != initial.Journal.Revision+1 {
		t.Fatal("not exactly one atomic prevote")
	}
	if _, err := OpenExperimentalAnchoredValidator(dir, initial); err == nil {
		t.Fatal("stale record reopened")
	}
	v = open(voted)
	badQC := clonePhaseCert(phases.PrevoteQC)
	badQC.Signers[0].Signature[0] ^= 1
	if r, e, err := v.SignPrecommit(ctx, key, h, candidate, badQC); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
		t.Fatal("forged QC accepted")
	}
	locked, e, err := v.SignPrecommit(ctx, key, h, candidate, phases.PrevoteQC)
	if err != nil || !locked.Journal.State.Locked || locked.Parent != initial.Parent ||
		e.VerifyCryptographic(tip.Network, tip.ActiveEpoch, PurposePrecommit) != nil {
		t.Fatal("valid precommit", err)
	}
	h.Blocks = append(cloneV3OnlyProposed(f.proposed), ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{Header: header, Transfers: signed.Transfers, Phases: phases},
		Proposal: candidate.Proposal,
	})
	v = open(locked)
	wrongRoot := root
	wrongRoot[0] ^= 1
	if r, err := v.Advance(ctx, h, tip, wrongRoot); err == nil || r.Journal.Revision != 0 {
		t.Fatal("false parent state advanced")
	}
	next, err := v.Advance(ctx, h, tip, root)
	if err != nil || next.Parent != tip || next.ParentRoot != root || next.Journal.State.Height != 4 ||
		next.Journal.Revision != initial.Journal.Revision+3 || next.PreviousDigest != locked.Digest || next.Journal.State.Locked ||
		next.Journal.PreviousDigest != locked.Journal.Digest {
		t.Fatal("atomic H3 to H4 parent/lock advance", err)
	}
	_ = open(next)
	// A structurally valid new record with a different parent is not
	// accepted against the exact persisted state even if rehashed.
	other := next
	other.Parent.BlockHash[0] ^= 1
	other.Digest, err = other.commitment()
	if err != nil || other.validate() != nil {
		t.Fatal("alternate structural fixture", err)
	}
	if _, err := OpenExperimentalAnchoredValidator(dir, other); err == nil {
		t.Fatal("alternate parent substituted")
	}
	if os.WriteFile(filepath.Join(dir, anchoredValidatorState), raw, 0o600) != nil {
		t.Fatal("restore fixture")
	}
	if _, err := OpenExperimentalAnchoredValidator(dir, next); err == nil {
		t.Fatal("restored old anchored record accepted")
	}
	if ProvisionExperimentalLocalValidatorJournal(dir, initial.Journal) == nil {
		t.Fatal("legacy reset after restore accepted")
	}
}
