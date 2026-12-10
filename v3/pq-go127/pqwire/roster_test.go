package pqwire

import (
	"errors"
	"math"
	"testing"
)

func TestRosterCommitmentCanonicalOrderAndPinnedQuorum(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	root, err := RosterCommitment(network, 7, roster)
	if err != nil {
		t.Fatal(err)
	}
	if root == ([32]byte{}) {
		t.Fatal("zero roster root")
	}
	reversed := append([]Validator(nil), roster...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	reorderedRoot, err := RosterCommitment(network, 7, reversed)
	if err != nil || reorderedRoot != root {
		t.Fatalf("reorder changed canonical root: %v", err)
	}
	if err := VerifyPinnedExperimentalVoteQuorum(network, 7, 10, 0, target, root, reversed, votes[:5]); err != nil {
		t.Fatalf("authorized 5/7 rejected: %v", err)
	}
	if err := VerifyPinnedExperimentalVoteQuorum(network, 7, 10, 0, target, root, reversed, votes[:4]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("unauthorized 4/7 accepted: %v", err)
	}
}

func TestRosterCommitmentBindsNetworkEpochKeysAndPowers(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	root, err := RosterCommitment(network, 7, roster)
	if err != nil {
		t.Fatal(err)
	}
	modifiedPower := append([]Validator(nil), roster...)
	modifiedPower[0].Power = 2
	modifiedPowerRoot, err := RosterCommitment(network, 7, modifiedPower)
	if err != nil || modifiedPowerRoot == root {
		t.Fatalf("power substitution kept root: %v", err)
	}
	if err := VerifyPinnedExperimentalVoteQuorum(network, 7, 10, 0, target, root, modifiedPower, votes[:5]); !errors.Is(err, ErrRoster) {
		t.Fatalf("power substitution accepted: %v", err)
	}
	if err := VerifyPinnedExperimentalVoteQuorum(network, 8, 10, 0, target, root, roster, votes[:5]); !errors.Is(err, ErrRoster) {
		t.Fatalf("future epoch accepted with old root: %v", err)
	}
	if err := VerifyPinnedExperimentalVoteQuorum(network, 7, 10, 0, target, [32]byte{}, roster, votes[:5]); !errors.Is(err, ErrRoster) {
		t.Fatalf("empty pinned root accepted: %v", err)
	}
	otherNetwork := [32]byte{9}
	if altered, err := RosterCommitment(otherNetwork, 7, roster); err != nil || altered == root {
		t.Fatalf("network substitution kept root: %v", err)
	}
	replacement := append([]Validator(nil), roster...)
	replacement[0].PublicKey = append([]byte(nil), roster[1].PublicKey...)
	if _, err := RosterCommitment(network, 7, replacement); !errors.Is(err, ErrRoster) {
		t.Fatalf("duplicate key accepted: %v", err)
	}
}

func TestRosterCommitmentRejectsMalformedAndOverflow(t *testing.T) {
	network, _, roster, _ := testQuorumFixtures(t)
	if _, err := RosterCommitment([32]byte{}, 1, roster); !errors.Is(err, ErrRoster) {
		t.Fatalf("zero network accepted: %v", err)
	}
	if _, err := RosterCommitment(network, 1, nil); !errors.Is(err, ErrRoster) {
		t.Fatalf("empty roster accepted: %v", err)
	}
	invalid := append([]Validator(nil), roster...)
	invalid[0].Power = 0
	if _, err := RosterCommitment(network, 1, invalid); !errors.Is(err, ErrRoster) {
		t.Fatalf("zero-power accepted: %v", err)
	}
	invalid[0].Power = math.MaxUint64
	if _, err := RosterCommitment(network, 1, invalid); !errors.Is(err, ErrRoster) {
		t.Fatalf("power overflow accepted: %v", err)
	}
	invalid[0].Power = 1
	invalid[0].PublicKey = []byte{1, 2}
	if _, err := RosterCommitment(network, 1, invalid); !errors.Is(err, ErrRoster) {
		t.Fatalf("malformed key accepted: %v", err)
	}
}
