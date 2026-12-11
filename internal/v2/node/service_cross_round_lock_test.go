package node

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	v2consensus "github.com/zephyr-chain/zephyr-chain/internal/v2/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/sharding"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

// The ephemeral V2 NewService path intentionally has no durable/HSM custody.
// It must nevertheless NEVER sign two distinct block commitments at the
// same height merely because a peer requested a later consensus round.
// A protected validator also requires the separate durable signing guard.
func TestV2InMemoryServiceRefusesCrossRoundHeightEquivocation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y)
	network := types.NetworkID{0x19}
	set := v2consensus.ValidatorSet{
		Network: network,
		Validators: []v2consensus.Validator{
			{ID: types.ValidatorIDFromPublicKey(public), PublicKey: public, Power: 1},
		},
	}
	root, err := set.Root()
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{
		Key:        key,
		Runtime:    &Runtime{Network: network, Height: 0},
		Validators: set,
		votes:      make(map[voteSlot]v2consensus.Vote),
	}
	header := sharding.GlobalHeader{
		Version: 2, Network: network, Height: 1,
		ValidatorRoot: root, DataRoot: types.Hash{0x51},
	}
	original := v2consensus.Proposal{Header: header, Round: 0}
	// Model the prior proposal-signature reservation: even when no
	// same-height vote exists yet, a second target must be refused.
	originalTarget := v2consensus.HeaderConsensusHash(header)
	if err := s.reserveInMemorySigningTargetLocked(header.Height, originalTarget); err != nil {
		t.Fatalf("cannot reserve verified proposal target before sign: %v", err)
	}
	forgedAfterProposal := original
	forgedAfterProposal.Round = 1
	forgedAfterProposal.Header.DataRoot = types.Hash{0xee}
	if _, err := s.signVoteLocked(forgedAfterProposal); !errors.Is(err, ErrDoubleVote) {
		t.Fatalf("proposal-only signed target may equivocate before first vote: %v", err)
	}
	if len(s.votes) != 0 || s.lastSignedHeight != 1 || s.lastSignedHash != originalTarget {
		t.Fatal("refusal changed reserved target or signed an unauthorized vote")
	}
	first, err := s.signVoteLocked(original)
	if err != nil {
		t.Fatalf("initial valid vote failed: %v", err)
	}
	retry, err := s.signVoteLocked(original)
	if err != nil || retry.HeaderHash != first.HeaderHash ||
		string(retry.Signature) != string(first.Signature) {
		t.Fatalf("same-height same-round idempotent retry changed signature: %v", err)
	}
	// The signer may repeat the SAME committed target in a later round;
	// it must not treat a later round as evidence of safe unlocking.
	later := original
	later.Round = 4
	second, err := s.signVoteLocked(later)
	if err != nil || second.HeaderHash != first.HeaderHash || second.Round != 4 {
		t.Fatalf("same target on later round rejected: %v", err)
	}
	for name, conflict := range map[string]v2consensus.Proposal{
		"same round different block": func() v2consensus.Proposal {
			p := original
			p.Header.DataRoot = types.Hash{0x52}
			return p
		}(),
		"later round different block": func() v2consensus.Proposal {
			p := later
			p.Round = 9
			p.Header.DataRoot = types.Hash{0x77}
			return p
		}(),
		"earlier round different block": func() v2consensus.Proposal {
			p := later
			p.Round = 2
			p.Header.DataRoot = types.Hash{0x33}
			return p
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.signVoteLocked(conflict); !errors.Is(err, ErrDoubleVote) {
				t.Fatalf("same-height equivocation accepted: %v", err)
			}
			if len(s.votes) != 2 || s.lastSignedHash != first.HeaderHash ||
				s.lastSignedHeight != 1 {
				t.Fatalf("refused target altered in-memory signing state")
			}
		})
	}
	// A direct stale or premature internal call is not a valid new
	// signing permission, even if a different height target is requested.
	stale := original
	stale.Header.Height = 0
	if _, err := s.signVoteLocked(stale); !errors.Is(err, ErrDoubleVote) {
		t.Fatalf("stale height unexpectedly signed: %v", err)
	}
	premature := original
	premature.Header.Height = 2
	if _, err := s.signVoteLocked(premature); !errors.Is(err, ErrDoubleVote) {
		t.Fatalf("future height without executed finality unexpectedly signed: %v", err)
	}
	// Independently committed height advancement permits an entirely new
	// block target at H+1. No test fixture may silently advance production.
	s.Runtime.Height = 1
	next := original
	next.Header.Height = 2
	next.Header.DataRoot = types.Hash{0x80}
	next.Round = 0
	third, err := s.signVoteLocked(next)
	if err != nil || third.Height != 2 || third.HeaderHash == first.HeaderHash {
		t.Fatalf("legitimate next-height signing refused: %v", err)
	}
	if _, err := s.signVoteLocked(original); !errors.Is(err, ErrDoubleVote) {
		t.Fatalf("already finalized past height accepted: %v", err)
	}
	// A privileged local rollback of the runtime height must NOT
	// re-authorize any lower-height vote, even if the signer cache
	// still holds a cryptographically authentic copy of the old one.
	s.Runtime.Height = 0
	if _, err := s.signVoteLocked(original); !errors.Is(err, ErrDoubleVote) {
		t.Fatalf("rollback allowed reauthorization of signed H1: %v", err)
	}
	otherAtOne := original
	otherAtOne.Round = 12
	otherAtOne.Header.DataRoot = types.Hash{0xf4}
	if _, err := s.signVoteLocked(otherAtOne); !errors.Is(err, ErrDoubleVote) {
		t.Fatalf("rollback allowed conflicting H1 after H2: %v", err)
	}
}
