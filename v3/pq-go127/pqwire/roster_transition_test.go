package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"math"
	"testing"
)

func testTransitionRoster(t *testing.T) ([]Validator, []*mldsa.PrivateKey) {
	t.Helper()
	roster := make([]Validator, 4)
	keys := make([]*mldsa.PrivateKey, len(roster))
	for i := range roster {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
		roster[i] = Validator{PublicKey: append([]byte(nil), key.PublicKey().Bytes()...), Power: 1}
	}
	return roster, keys
}

func testSignedTransition(t *testing.T, network [32]byte, fromEpoch, activation uint64, fromRoster []Validator, fromKeys []*mldsa.PrivateKey, nextRoster []Validator, signers []int) (RosterTransition, [32]byte, [32]byte) {
	t.Helper()
	fromRoot, err := RosterCommitment(network, fromEpoch, fromRoster)
	if err != nil {
		t.Fatal(err)
	}
	nextRoot, err := RosterCommitment(network, fromEpoch+1, nextRoster)
	if err != nil {
		t.Fatal(err)
	}
	target, err := RosterTransitionDigest(network, fromEpoch, fromEpoch+1, activation, fromRoot, nextRoot)
	if err != nil {
		t.Fatal(err)
	}
	tr := RosterTransition{
		Network: network, FromEpoch: fromEpoch, ToEpoch: fromEpoch + 1,
		ActivationHeight: activation, FromRoot: fromRoot, ToRoot: nextRoot,
		NextRoster: nextRoster,
	}
	for _, i := range signers {
		approval, err := SignExperimental(fromKeys[i], PurposeRosterTransition, network, fromEpoch, activation, 0, target)
		if err != nil {
			t.Fatal(err)
		}
		tr.Approvals = append(tr.Approvals, approval)
	}
	return tr, fromRoot, nextRoot
}

func TestPQRosterTransitionOldQuorumApprovesNewRoot(t *testing.T) {
	network := [32]byte{1, 2, 9}
	oldRoster, oldKeys := testTransitionRoster(t)
	nextRoster, _ := testTransitionRoster(t)
	tr, root, _ := testSignedTransition(t, network, 7, 100, oldRoster, oldKeys, nextRoster, []int{0, 1, 3})
	if err := VerifyPinnedExperimentalRosterTransition(network, 7, 20, root, oldRoster, tr); err != nil {
		t.Fatalf("real 3/4 old roster failed to authorize transition: %v", err)
	}
	// Reversing next-roster order cannot change a signed canonical root.
	swapped := tr
	swapped.NextRoster = append([]Validator(nil), tr.NextRoster...)
	for i, j := 0, len(swapped.NextRoster)-1; i < j; i, j = i+1, j-1 {
		swapped.NextRoster[i], swapped.NextRoster[j] = swapped.NextRoster[j], swapped.NextRoster[i]
	}
	if err := VerifyPinnedExperimentalRosterTransition(network, 7, 20, root, oldRoster, swapped); err != nil {
		t.Fatalf("roster enumeration order changed commitment: %v", err)
	}
}

func TestPQRosterTransitionRejectsInsufficientOldPowerAndNewCommitteeForgery(t *testing.T) {
	network := [32]byte{3}
	oldRoster, oldKeys := testTransitionRoster(t)
	nextRoster, nextKeys := testTransitionRoster(t)
	tr, root, _ := testSignedTransition(t, network, 4, 10, oldRoster, oldKeys, nextRoster, []int{0, 1})
	if err := VerifyPinnedExperimentalRosterTransition(network, 4, 0, root, oldRoster, tr); !errors.Is(err, ErrRosterTransition) {
		t.Fatalf("2/4 old roster certified: %v", err)
	}
	target, err := RosterTransitionDigest(network, 4, 5, 10, tr.FromRoot, tr.ToRoot)
	if err != nil {
		t.Fatal(err)
	}
	tr.Approvals = nil
	for i := 0; i < 3; i++ {
		approval, err := SignExperimental(nextKeys[i], PurposeRosterTransition, network, 4, 10, 0, target)
		if err != nil {
			t.Fatal(err)
		}
		tr.Approvals = append(tr.Approvals, approval)
	}
	if err := VerifyPinnedExperimentalRosterTransition(network, 4, 0, root, oldRoster, tr); err == nil {
		t.Fatal("new roster self-approved its membership before old authorization")
	}
	tr, _, _ = testSignedTransition(t, network, 4, 10, oldRoster, oldKeys, nextRoster, []int{0, 1, 2})
	tr.Approvals[1] = tr.Approvals[0]
	if err := VerifyPinnedExperimentalRosterTransition(network, 4, 0, root, oldRoster, tr); err == nil {
		t.Fatal("duplicate signature counted twice")
	}
}

func TestPQRosterTransitionRejectsEveryBoundFieldTamperAndVoteDomainConfusion(t *testing.T) {
	network := [32]byte{1, 3}
	oldRoster, keys := testTransitionRoster(t)
	nextRoster, _ := testTransitionRoster(t)
	tr, root, _ := testSignedTransition(t, network, 12, 50, oldRoster, keys, nextRoster, []int{0, 1, 2})
	reject := func(name string, edit func(*RosterTransition)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			x := tr
			x.Approvals = append([]Evidence(nil), tr.Approvals...)
			edit(&x)
			if err := VerifyPinnedExperimentalRosterTransition(network, 12, 20, root, oldRoster, x); err == nil {
				t.Fatal("unauthorized transition accepted")
			}
		})
	}
	reject("wrong network", func(x *RosterTransition) { x.Network[0] ^= 1 })
	reject("wrong previous epoch", func(x *RosterTransition) { x.FromEpoch++ })
	reject("skipped epoch", func(x *RosterTransition) { x.ToEpoch++ })
	reject("activation height", func(x *RosterTransition) { x.ActivationHeight++ })
	reject("rollback or stale height", func(x *RosterTransition) { x.ActivationHeight = 20 })
	reject("old root", func(x *RosterTransition) { x.FromRoot[0] ^= 1 })
	reject("next root", func(x *RosterTransition) { x.ToRoot[0] ^= 1 })
	reject("next roster swapped key", func(x *RosterTransition) {
		x.NextRoster = append([]Validator(nil), x.NextRoster...)
		x.NextRoster[0] = oldRoster[0]
	})
	reject("next roster power changed", func(x *RosterTransition) {
		x.NextRoster = append([]Validator(nil), x.NextRoster...)
		x.NextRoster[0].Power++
	})
	reject("corrupted signature", func(x *RosterTransition) {
		x.Approvals[0].Signature = append([]byte(nil), x.Approvals[0].Signature...)
		x.Approvals[0].Signature[0] ^= 1
	})
	reject("changed signed round", func(x *RosterTransition) { x.Approvals[0].Round++ })
	reject("ordinary vote is not transition", func(x *RosterTransition) {
		target, _ := RosterTransitionDigest(x.Network, x.FromEpoch, x.ToEpoch, x.ActivationHeight, x.FromRoot, x.ToRoot)
		x.Approvals[0], _ = SignExperimental(keys[0], PurposeVote, network, x.FromEpoch, x.ActivationHeight, 0, target)
	})
	reject("empty approvals", func(x *RosterTransition) { x.Approvals = nil })
	reject("old authorization rollforward", func(x *RosterTransition) {
		x.FromRoot = x.ToRoot
	})

	if err := VerifyPinnedExperimentalRosterTransition(network, 12, 20, [32]byte{8}, oldRoster, tr); err == nil {
		t.Fatal("untrusted caller anchor accepted")
	}
}

func TestPQRosterTransitionTwoEpochLineageAndTruncationResistance(t *testing.T) {
	network := [32]byte{4, 1}
	rosterA, keysA := testTransitionRoster(t)
	rosterB, keysB := testTransitionRoster(t)
	rosterC, _ := testTransitionRoster(t)
	t1, rootA, rootB := testSignedTransition(t, network, 9, 100, rosterA, keysA, rosterB, []int{0, 1, 2})
	t2, _, rootC := testSignedTransition(t, network, 10, 150, rosterB, keysB, rosterC, []int{0, 1, 3})
	lineage := []RosterTransition{t1, t2}
	verify := func(ts []RosterTransition, finalEpoch uint64, finalRoot [32]byte) error {
		return VerifyPinnedExperimentalRosterLineage(network, 9, 40, rootA, rosterA, ts, finalEpoch, finalRoot)
	}
	if err := verify(lineage, 11, rootC); err != nil {
		t.Fatalf("authentic two-epoch lineage failed: %v", err)
	}
	if err := verify(lineage[:1], 11, rootC); err == nil {
		t.Fatal("valid signed prefix silently downgraded the externally pinned final epoch")
	}
	if err := verify(lineage, 11, rootB); err == nil {
		t.Fatal("final roster root rollback accepted")
	}
	if err := verify(lineage, 10, rootB); err == nil {
		t.Fatal("extra unrequested transition accepted")
	}
	t2.FromEpoch = 12
	if err := verify([]RosterTransition{t1, t2}, 11, rootC); err == nil {
		t.Fatal("skipped epoch accepted")
	}
	t2.FromEpoch = 10
	t2.ActivationHeight = 100
	if err := verify([]RosterTransition{t1, t2}, 11, rootC); err == nil {
		t.Fatal("same-height transition accepted")
	}
	if err := VerifyPinnedExperimentalRosterLineage(network, 9, 40, rootA, rosterA, nil, 9, rootA); err != nil {
		t.Fatalf("correct external genesis pin should verify zero transitions: %v", err)
	}
	if err := VerifyPinnedExperimentalRosterLineage(network, 9, 40, rootA, rosterA, nil, 10, rootB); err == nil {
		t.Fatal("empty lineage bypassed expected final epoch")
	}
}

func TestPQRosterTransitionDigestSeparatesIdentityAndRejectsOverflow(t *testing.T) {
	network := [32]byte{1}
	rootA, rootB := [32]byte{2}, [32]byte{3}
	base, err := RosterTransitionDigest(network, 6, 7, 40, rootA, rootB)
	if err != nil {
		t.Fatal(err)
	}
	for i, args := range []struct {
		network          [32]byte
		from, to, height uint64
		oldRoot, newRoot [32]byte
	}{
		{[32]byte{9}, 6, 7, 40, rootA, rootB},
		{network, 7, 8, 40, rootA, rootB},
		{network, 6, 7, 41, rootA, rootB},
		{network, 6, 7, 40, [32]byte{5}, rootB},
		{network, 6, 7, 40, rootA, [32]byte{5}},
	} {
		got, err := RosterTransitionDigest(args.network, args.from, args.to, args.height, args.oldRoot, args.newRoot)
		if err != nil || bytes.Equal(got[:], base[:]) {
			t.Fatalf("mutated field %d not bound: %v", i, err)
		}
	}
	for _, tc := range []struct {
		network          [32]byte
		from, to, height uint64
		oldRoot, newRoot [32]byte
	}{
		{[32]byte{}, 6, 7, 40, rootA, rootB},
		{network, 6, 8, 40, rootA, rootB},
		{network, 6, 7, 0, rootA, rootB},
		{network, math.MaxUint64, 0, 40, rootA, rootB},
		{network, 6, 7, 40, [32]byte{}, rootB},
		{network, 6, 7, 40, rootA, [32]byte{}},
	} {
		if _, err := RosterTransitionDigest(tc.network, tc.from, tc.to, tc.height, tc.oldRoot, tc.newRoot); !errors.Is(err, ErrRosterTransition) {
			t.Fatalf("invalid digest inputs accepted: %v", err)
		}
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignExperimental(key, PurposeRosterTransition, network, 1, 40, 1, base); err == nil {
		t.Fatal("roster transition signed a nonzero voting round")
	}
}
