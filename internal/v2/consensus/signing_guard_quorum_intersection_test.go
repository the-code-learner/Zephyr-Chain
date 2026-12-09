//go:build linux || darwin

package consensus

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/sharding"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

// A five-of-seven signed QC intersects every competing five-of-seven QC at
// least three validators. With the conservative same-height signer lock,
// honest validators from the first QC cannot authorize a different header
// in any later round, even after their journals are cold-reopened.
//
// This proves a cryptographic quorum-intersection negative in ONE test
// process. It does NOT prove the missing certified BFT unlock/liveness rule
// or independently managed validator hosts and key custody.
func TestDurableSigningGuardSevenValidatorCrossRoundQuorumIntersection(t *testing.T) {
	const height uint64 = 10
	network := types.NetworkID(types.HashBytes("network", []byte("seven-validator-cross-round-lock")))
	type signer struct {
		key   *ecdsa.PrivateKey
		id    types.ValidatorID
		dir   string
		guard *DurableSigningGuard
	}
	var signers [7]signer
	set := ValidatorSet{Network: network}
	for i := range signers {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKey := elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y)
		id := types.ValidatorIDFromPublicKey(publicKey)
		dir := filepath.Join(t.TempDir(), "signer")
		guard, err := OpenDurableSigningGuard(dir, network, id)
		if err != nil {
			t.Fatal(err)
		}
		signers[i] = signer{key: key, id: id, dir: dir, guard: guard}
		set.Validators = append(set.Validators, Validator{ID: id, PublicKey: publicKey, Power: 1})
	}
	defer func() {
		for i := range signers {
			_ = signers[i].guard.Close()
		}
	}()
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := QuorumPower(7); got != 5 {
		t.Fatalf("seven-voter quorum unexpectedly %d instead of 5", got)
	}
	root, err := set.Root()
	if err != nil {
		t.Fatal(err)
	}
	headerA := sharding.GlobalHeader{
		Version: 2, Network: network, Height: height,
		ValidatorRoot:       root,
		ShardCommitmentRoot: types.HashBytes("shards", []byte("same-shards")),
		DataRoot:            types.HashBytes("data", []byte("original-header")),
	}
	headerB := headerA
	headerB.DataRoot = types.HashBytes("data", []byte("conflicting-header"))
	targetA, targetB := HeaderConsensusHash(headerA), HeaderConsensusHash(headerB)
	if targetA == targetB {
		t.Fatal("two incompatible canonical headers had the same consensus hash")
	}
	proposer0, err := set.Proposer(height, 0)
	if err != nil {
		t.Fatal(err)
	}
	proposer1, err := set.Proposer(height, 1)
	if err != nil {
		t.Fatal(err)
	}
	indexOf := func(id types.ValidatorID) int {
		for i := range signers {
			if signers[i].id == id {
				return i
			}
		}
		t.Fatalf("scheduled proposer %x is not in validator roster", id)
		return -1
	}
	// Include BOTH scheduled proposers in the first 5/7 quorum: both
	// legitimate proposal rotations must respect the same locked target.
	locked := map[int]bool{
		indexOf(proposer0.ID): true,
		indexOf(proposer1.ID): true,
	}
	for i := range signers {
		if len(locked) == 5 {
			break
		}
		locked[i] = true
	}
	if len(locked) != 5 {
		t.Fatalf("expected exactly 5 initial locked signers, got %d", len(locked))
	}
	authorize := func(i int, round uint64, target types.Hash) error {
		return signers[i].guard.Authorize(network, signers[i].id, height, round, target)
	}
	signedProposal := func(round uint64, proposer Validator) Proposal {
		t.Helper()
		idx := indexOf(proposer.ID)
		if err := authorize(idx, round, targetA); err != nil {
			t.Fatalf("scheduled proposer %d signing intent: %v", round, err)
		}
		proposal, err := SignProposal(signers[idx].key, headerA, round)
		if err != nil {
			t.Fatal(err)
		}
		if err := set.VerifyProposal(proposal); err != nil {
			t.Fatalf("signed scheduled proposal round %d: %v", round, err)
		}
		return proposal
	}
	signedVote := func(i int, round uint64, hash types.Hash) Vote {
		t.Helper()
		if err := authorize(i, round, hash); err != nil {
			t.Fatalf("validator %d signing intent at round %d: %v", i, round, err)
		}
		vote, err := SignVote(signers[i].key, network, height, round, hash)
		if err != nil {
			t.Fatal(err)
		}
		if err := set.VerifyVote(vote); err != nil {
			t.Fatalf("cryptographic vote %d at round %d: %v", i, round, err)
		}
		return vote
	}
	firstProposal := signedProposal(0, proposer0)
	firstVotes := make([]Vote, 0, 5)
	for i := range signers {
		if locked[i] {
			firstVotes = append(firstVotes, signedVote(i, 0, targetA))
		}
	}
	firstQC, err := set.BuildCertificate(firstProposal, firstVotes)
	if err != nil || len(firstQC.Votes) != 5 {
		t.Fatalf("first authentic 5/7 certificate failed: votes=%d err=%v", len(firstQC.Votes), err)
	}

	// A real process restart loses every in-memory vote cache. The durable
	// journal, not a local map of votes, must still block a new header.
	for i := range signers {
		if !locked[i] {
			continue
		}
		if err := signers[i].guard.Close(); err != nil {
			t.Fatal(err)
		}
		guard, err := OpenDurableSigningGuard(signers[i].dir, network, signers[i].id)
		if err != nil {
			t.Fatalf("reopen validator %d after QC: %v", i, err)
		}
		signers[i].guard = guard
		path := filepath.Join(signers[i].dir, "consensus-signing.journal")
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := authorize(i, 1, targetB); !errors.Is(err, ErrSigningConflict) {
			t.Fatalf("restarted QC signer %d authorized conflicting next-round header: %v", i, err)
		}
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if before.Size() != after.Size() {
			t.Fatalf("rejected conflict appended a durable signing intent for validator %d", i)
		}
	}
	// The legitimate proposer rotates at round 1 without changing the
	// consensus header. This still produces a verifiable authentic QC.
	secondProposal := signedProposal(1, proposer1)
	secondVotes := make([]Vote, 0, 5)
	for i := range signers {
		if locked[i] {
			secondVotes = append(secondVotes, signedVote(i, 1, targetA))
		}
	}
	secondQC, err := set.BuildCertificate(secondProposal, secondVotes)
	if err != nil || len(secondQC.Votes) != 5 {
		t.Fatalf("same-header higher-round 5/7 QC failed: votes=%d err=%v", len(secondQC.Votes), err)
	}
	if firstQC.Round != 0 || secondQC.Round != 1 || firstQC.HeaderHash != secondQC.HeaderHash {
		t.Fatal("same-header round rotation did not retain the certified target")
	}

	// Only the two validators NOT committed to A may honestly sign B.
	// Their signatures are genuine; B still has strictly insufficient
	// voting power for a competing 5/7 certificate.
	competingVotes := make([]Vote, 0, 2)
	for i := range signers {
		if !locked[i] {
			competingVotes = append(competingVotes, signedVote(i, 1, targetB))
		}
	}
	if len(competingVotes) != 2 {
		t.Fatalf("expected 2 uncommitted validators, got %d", len(competingVotes))
	}
	competingQC := Certificate{
		Network: network, Height: height, Round: 1,
		HeaderHash: targetB, Votes: competingVotes,
	}
	if err := set.VerifyCertificate(competingQC); !errors.Is(err, ErrInsufficientPower) {
		t.Fatalf("2/7 authentic changed-header votes formed competing QC: %v", err)
	}
	// Reusing a real A signature with a changed target or changed round
	// must also fail cryptographic verification, not just quorum weight.
	retargeted := secondVotes[0]
	retargeted.HeaderHash = targetB
	competingQC.Votes = append(competingQC.Votes, retargeted)
	if err := set.VerifyCertificate(competingQC); !errors.Is(err, ErrCertificate) {
		t.Fatalf("retargeted authentic signature formed competing QC: %v", err)
	}
	replayed := firstVotes[0]
	replayed.Round = 1
	replayed.HeaderHash = targetB
	competingQC.Votes[len(competingQC.Votes)-1] = replayed
	if err := set.VerifyCertificate(competingQC); !errors.Is(err, ErrCertificate) {
		t.Fatalf("old-round retargeted signature formed competing QC: %v", err)
	}
	for i := range signers {
		if !locked[i] {
			continue
		}
		if err := authorize(i, 2, targetB); !errors.Is(err, ErrSigningConflict) {
			t.Fatalf("validator %d unlocked B at third round without proof: %v", i, err)
		}
		if err := authorize(i, 0, targetA); !errors.Is(err, ErrSigningConflict) {
			t.Fatalf("validator %d signed earlier round after advance: %v", i, err)
		}
		// Different headers are again permitted at the NEXT height.
		if err := signers[i].guard.Authorize(network, signers[i].id, height+1, 0, targetB); err != nil {
			t.Fatalf("validator %d unable to advance to new height: %v", i, err)
		}
	}
}
