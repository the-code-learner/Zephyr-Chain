//go:build linux

package pqwire

import (
	"context"
	"crypto/mldsa"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestV3LocalValidatorJournalRestartChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_LOCAL_VALIDATOR_TEST_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(os.Getenv("ZEPHYR_LOCAL_VALIDATOR_TEST_FLOOR"))
	if err != nil {
		t.Fatal(err)
	}
	floor, err := ParseExperimentalSigningJournal(raw)
	if err != nil {
		t.Fatal(err)
	}
	j, err := OpenExperimentalLocalValidatorJournal(dir, floor)
	if err != nil {
		t.Fatal(err)
	}
	current, err := j.Load(context.Background(), floor.ValidatorPublicKey)
	if err != nil || !equalLocalValidatorJournal(current, floor) || !current.State.Locked {
		t.Fatal("restart lost exact precommit lock")
	}
}

func TestV3LocalValidatorJournalCASAndRestart(t *testing.T) {
	f := testExecutedFixture(t)
	key := f.validatorA[0]
	pub := key.PublicKey().Bytes()
	ctx := context.Background()
	target, err := f.blocks[0].Signed.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewExperimentalSigningJournalGenesis(pub, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalValidatorJournal(dir, first); err == nil {
		t.Fatal("missing record auto-initialized")
	}
	if err := ProvisionExperimentalLocalValidatorJournal(dir, first); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionExperimentalLocalValidatorJournal(dir, first); err == nil {
		t.Fatal("duplicate provisioning")
	}
	state := filepath.Join(dir, localValidatorState)
	initial, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	j, err := OpenExperimentalLocalValidatorJournal(dir, first)
	if err != nil {
		t.Fatal(err)
	}
	polka := testTwoPhaseProof(t, f.blocks[0].Signed.Header, f.rosterA, f.validatorA, 2).PrevoteQC
	if _, e, err := j.SignPrecommit(ctx, key, polka, f.parent.ActiveRosterRoot, f.rosterA); err == nil || len(e.Signature) != 0 {
		t.Fatal("precommit before local prevote")
	}
	// Eight independently opened handles race different same-round
	// intents for the SAME key. Exactly one durable vote may be released.
	const count = 8
	handles := make([]*ExperimentalLocalValidatorJournal, count)
	for i := range handles {
		handles[i], err = OpenExperimentalLocalValidatorJournal(dir, first)
		if err != nil {
			t.Fatal(err)
		}
	}
	type result struct {
		entry ExperimentalSigningJournalEntry
		vote  Evidence
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, count)
	var wg sync.WaitGroup
	for i, h := range handles {
		wg.Add(1)
		go func(i int, h *ExperimentalLocalValidatorJournal) {
			defer wg.Done()
			<-start
			r, e, err := h.SignPrevote(ctx, key, 1, [32]byte{byte(i + 1)})
			results <- result{r, e, err}
		}(i, h)
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	var floor ExperimentalSigningJournalEntry
	for r := range results {
		if r.err == nil {
			winners++
			floor = r.entry
			if r.vote.VerifyCryptographic(f.network, 7, PurposePrevote) != nil || r.vote.Target != r.entry.State.LastPrevoteTarget {
				t.Fatal("wrong durable vote")
			}
		} else if len(r.vote.Signature) != 0 || r.entry.Revision != 0 {
			t.Fatal("losing writer released evidence")
		}
	}
	if winners != 1 || floor.Revision != 2 || floor.PreviousDigest != first.Digest {
		t.Fatal("same key race did not yield exactly one vote")
	}
	if _, err := OpenExperimentalLocalValidatorJournal(dir, first); err == nil {
		t.Fatal("stale handle reopened")
	}
	j, err = OpenExperimentalLocalValidatorJournal(dir, floor)
	if err != nil {
		t.Fatal(err)
	}
	// Unlocked later-round prevote for the real block then valid QC.
	floor, e, err := j.SignPrevote(ctx, key, 2, target)
	if err != nil || e.VerifyCryptographic(f.network, 7, PurposePrevote) != nil {
		t.Fatal("valid later round refused")
	}
	j, err = OpenExperimentalLocalValidatorJournal(dir, floor)
	if err != nil {
		t.Fatal(err)
	}
	precommitHandle := j
	beforeCommit, err := floor.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	locked, e, err := j.SignPrecommit(ctx, key, polka, f.parent.ActiveRosterRoot, f.rosterA)
	if err != nil || locked.Revision != 4 || e.VerifyCryptographic(f.network, 7, PurposePrecommit) != nil || !locked.State.Locked {
		t.Fatal("precommit lock not durable")
	}
	raw, err := locked.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	floorPath := filepath.Join(t.TempDir(), "independent.zsj3")
	if os.WriteFile(floorPath, raw, 0o600) != nil {
		t.Fatal("fixture floor write")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestV3LocalValidatorJournalRestartChild$")
	cmd.Env = append(os.Environ(), "ZEPHYR_LOCAL_VALIDATOR_TEST_DIR="+dir, "ZEPHYR_LOCAL_VALIDATOR_TEST_FLOOR="+floorPath)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("separate process recovery: %v %s", err, output)
	}
	j, err = OpenExperimentalLocalValidatorJournal(dir, locked)
	if err != nil {
		t.Fatal(err)
	}
	if _, e, err := j.SignPrevote(ctx, key, 3, [32]byte{0xfa}); err == nil || len(e.Signature) != 0 {
		t.Fatal("restart escaped lock")
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if _, e, err := j.SignPrevote(ctx, other, 3, target); err == nil || len(e.Signature) != 0 {
		t.Fatal("foreign key used journal")
	}
	// Even when its original bytes reappear, a consumed in-memory
	// handle must never authorize a second write or vote.
	if err := os.WriteFile(state, beforeCommit, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e, err := precommitHandle.SignPrevote(ctx, key, 3, [32]byte{0xfa}); err == nil || len(e.Signature) != 0 {
		t.Fatal("consumed handle reused after local restore")
	}
	if err := os.WriteFile(state, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalValidatorJournal(dir, locked); err == nil {
		t.Fatal("restored old bytes accepted against independent floor")
	}
	if err := ProvisionExperimentalLocalValidatorJournal(dir, first); err == nil {
		t.Fatal("restored state reset")
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(floorPath, state); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalValidatorJournal(dir, locked); err == nil {
		t.Fatal("symlink accepted")
	}
}
