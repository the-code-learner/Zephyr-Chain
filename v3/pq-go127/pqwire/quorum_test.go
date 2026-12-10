package pqwire

import (
	"crypto/mldsa"
	"errors"
	"math"
	"testing"
)

func testQuorumFixtures(t *testing.T) ([32]byte, [32]byte, []Validator, []Evidence) {
	t.Helper()
	network := [32]byte{1, 2}
	target := [32]byte{3, 4}
	roster := make([]Validator, 7)
	votes := make([]Evidence, 7)
	for i := range roster {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		roster[i] = Validator{PublicKey: append([]byte(nil), key.PublicKey().Bytes()...), Power: 1}
		votes[i], err = SignExperimental(key, PurposeVote, network, 7, 10, 0, target)
		if err != nil {
			t.Fatal(err)
		}
	}
	return network, target, roster, votes
}

func TestPQQuorumSevenEqualValidators(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:5]); err != nil {
		t.Fatalf("5/7 should certify: %v", err)
	}
	for count := 1; count <= 4; count++ {
		if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:count]); !errors.Is(err, ErrQuorum) {
			t.Fatalf("%d/7 illegally certified: %v", count, err)
		}
	}
}

func TestPQQuorumWeightRatherThanHeadcount(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	roster[0].Power = 5
	// Total power 11, threshold floor(22/3)+1 = 8.
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:3]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("7/11 illegally certified: %v", err)
	}
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:4]); err != nil {
		t.Fatalf("8/11 failed: %v", err)
	}
}

func TestPQQuorumRejectsDoubleCountForeignKeysAndTampering(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	duplicate := append(append([]Evidence(nil), votes[:4]...), votes[0])
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, duplicate); !errors.Is(err, ErrQuorum) {
		t.Fatalf("duplicate counted: %v", err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := SignExperimental(key, PurposeVote, network, 7, 10, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	withForeign := append(append([]Evidence(nil), votes[:4]...), foreign)
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, withForeign); !errors.Is(err, ErrQuorum) {
		t.Fatalf("unregistered signer counted: %v", err)
	}
	tampered := append([]Evidence(nil), votes[:5]...)
	tampered[0].Signature = append([]byte(nil), tampered[0].Signature...)
	tampered[0].Signature[0] ^= 0x80
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, tampered); !errors.Is(err, ErrQuorum) {
		t.Fatalf("bad signature accepted: %v", err)
	}
}

func TestPQQuorumRejectsWrongNetworkRoundAndTarget(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	if err := VerifyExperimentalVoteQuorum([32]byte{9}, 7, 10, 0, target, roster, votes[:5]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("wrong network accepted: %v", err)
	}
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 1, target, roster, votes[:5]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("wrong round accepted: %v", err)
	}
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, [32]byte{7}, roster, votes[:5]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("wrong target accepted: %v", err)
	}
}

func TestPQQuorumRejectsPowerOverflowAndZero(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	roster[0].Power = math.MaxUint64
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:5]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("overflow roster accepted: %v", err)
	}
	roster[0].Power = 0
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:5]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("zero-power signer accepted: %v", err)
	}
}

func TestPQQuorumRejectsDuplicateRosterKeys(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	roster[1].PublicKey = append([]byte(nil), roster[0].PublicKey...)
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, votes[:5]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("duplicate roster key accepted: %v", err)
	}
}

func TestPQQuorumRejectsVotesFromOtherPurpose(t *testing.T) {
	network, target, roster, votes := testQuorumFixtures(t)
	bad := append([]Evidence(nil), votes[:5]...)
	bad[0].Purpose = PurposeWitness
	if err := VerifyExperimentalVoteQuorum(network, 7, 10, 0, target, roster, bad); !errors.Is(err, ErrQuorum) {
		t.Fatalf("witness signature accepted as vote: %v", err)
	}
}
