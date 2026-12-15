//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// A shared linearizable memory test double, deliberately NOT a durable
// external backend. Two separate local journal directories model cloned
// hosts that cannot coordinate through their own filesystem locks.
type testSharedAnchoredFloor struct {
	mu     sync.Mutex
	pin    ExperimentalGenesisPin
	key    []byte
	raw    []byte
	writes int
}

func (s *testSharedAnchoredFloor) Load(ctx context.Context, pin ExperimentalGenesisPin, key []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || pin != s.pin || !bytes.Equal(key, s.key) {
		return nil, ErrExperimentalFencing
	}
	return append([]byte(nil), s.raw...), nil
}

func (s *testSharedAnchoredFloor) CompareAndSwap(ctx context.Context, pin ExperimentalGenesisPin, key, expected, next []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || pin != s.pin || !bytes.Equal(key, s.key) || !bytes.Equal(expected, s.raw) {
		return ErrExperimentalFencing
	}
	prior, err := ParseExperimentalAnchoredValidatorRecord(expected)
	if err != nil {
		return err
	}
	successor, err := ParseExperimentalAnchoredValidatorRecord(next)
	if err != nil || successor.GenesisPin != pin ||
		!bytes.Equal(successor.Journal.ValidatorPublicKey, key) ||
		successor.Journal.Revision != prior.Journal.Revision+1 ||
		successor.PreviousDigest != prior.Digest ||
		successor.Journal.PreviousDigest != prior.Journal.Digest {
		return ErrExperimentalFencing
	}
	s.raw = append([]byte(nil), next...)
	s.writes++
	return nil
}

func TestV3AnchoredIndependentFloorFencesClonedDirectories(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	start, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	block := f.proposed[0]
	// Both alternatives have valid transfers and scheduled proposer
	// signatures for the same height and round, but different targets.
	tx, err := SignExperimentalTransfer(f.walletKeys[0], g.network, 0, 1, 1, 18, f.walletKeys[1].PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alternative, _, _, _ := testMakeExecutedBlock(t, start, f.rosterA, f.validatorA, f.accounts, []ExperimentalTransfer{tx}, block.Executed.Transition)
	candidates := [2]ExperimentalUncommittedV3Proposal{
		{Header: block.Executed.Header, Transfers: block.Executed.Transfers, Transition: block.Executed.Transition, Proposal: block.Proposal},
		{Header: alternative.Signed.Header, Transfers: alternative.Transfers, Transition: block.Executed.Transition,
			Proposal: testSignScheduledV3Proposal(t, alternative.Signed.Header, f.rosterA, f.validatorA, block.Proposal.Round)},
	}
	if candidates[0].Proposal.Target == candidates[1].Proposal.Target {
		t.Fatal("fixture targets are not conflicting")
	}
	key := f.validatorA[0]
	initial, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, start, root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := initial.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	store := &testSharedAnchoredFloor{pin: g.pin, key: key.PublicKey().Bytes(), raw: append([]byte(nil), raw...)}
	var dirs [2]string
	var handles [2]*ExperimentalAnchoredValidator
	for i := range handles {
		dirs[i] = t.TempDir()
		if os.Chmod(dirs[i], 0o700) != nil || ProvisionExperimentalAnchoredValidator(dirs[i], initial, h) != nil {
			t.Fatal("cloned lab provisioning")
		}
		handles[i], err = OpenExperimentalAnchoredValidatorWithFloor(ctx, dirs[i], initial, store)
		if err != nil {
			t.Fatal(err)
		}
	}
	type result struct {
		i    int
		r    ExperimentalAnchoredValidatorRecord
		e    Evidence
		err  error
	}
	ready := make(chan struct{})
	results := make(chan result, 2)
	for i, v := range handles {
		go func(i int, v *ExperimentalAnchoredValidator) {
			<-ready
			r, e, err := v.SignHandoverPrevote(ctx, key, h, candidates[i])
			results <- result{i, r, e, err}
		}(i, v)
	}
	close(ready)
	winner := -1
	var confirmed ExperimentalAnchoredValidatorRecord
	for range handles {
		got := <-results
		if got.err != nil {
			if got.r.Journal.Revision != 0 || len(got.e.Signature) != 0 {
				t.Fatal("CAS loser released evidence")
			}
			continue
		}
		if winner != -1 || got.r.Journal.Revision != 2 || got.e.Target != candidates[got.i].Proposal.Target ||
			got.e.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrevote) != nil {
			t.Fatal("conflicting or invalid vote escaped floor CAS")
		}
		winner, confirmed = got.i, got.r
	}
	if winner == -1 || store.writes != 1 || verifyAnchoredFloor(ctx, store, confirmed) != nil {
		t.Fatal("expected exactly one independently confirmed vote")
	}
	loser := 1 - winner
	// Both local reservations occurred, so the losing local revision
	// cannot be adopted simply because its revision number is current.
	for i := range dirs {
		current, err := readAnchoredValidator(dirs[i])
		if err != nil || current.Journal.Revision != 2 || current.Journal.State.LastPrevoteTarget != candidates[i].Proposal.Target {
			t.Fatal("local reservation missing", i, err)
		}
		if i == loser {
			if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dirs[i], current, store); err == nil {
				t.Fatal("losing same-revision fork reopened")
			}
		}
	}
	// Restoring the winning local file to its exact old bytes does not
	// restore the external floor. The strict opening must fail closed.
	if err := os.WriteFile(filepath.Join(dirs[winner], anchoredValidatorState), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dirs[winner], initial, store); err == nil {
		t.Fatal("restored old local floor reopened")
	}
	if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dirs[winner], confirmed, store); err == nil {
		t.Fatal("external floor silently repaired old disk")
	}
	t.Log("ZSA3_CLONED_DIRECTORY_CAS_FENCING_PASS")
}
