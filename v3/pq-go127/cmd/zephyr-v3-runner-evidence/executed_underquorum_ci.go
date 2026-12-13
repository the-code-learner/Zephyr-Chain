package main

// Source-run-scoped, PUBLIC, two-original-GitHub-VM PREVOTE proof.
// This cannot prove a WAN network partition, process custody, physical
// operator independence or a remotely nonrollbackable signing journal.
import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const executedUnderquorumProtocol = "zephyr/v3/ci/original-gh-two-of-four-executed-prevotes/1"

type executedGHUnderquorumProof struct {
	Protocol                   string
	SourceSHA                  string
	RunID                      string
	Attempt                    string
	CandidateHash              [32]byte
	ActiveRosterRoot           [32]byte
	OriginalSlots              []int
	OriginalSignedBoots        []pqwire.GHRunnerSignedBoot
	OriginalSignedVotes        [][]byte
	InsufficientTwoOfFour      bool
	IndependentGenesisVerified bool
	IndependentCustodyVerified bool
	RealWANPartitionVerified   bool
	MainnetAuthorized          bool
}

// This calculation rechecks the full real scheduled-original-proposer
// executed H1 candidate and four SIGNED original runner boot/roster claims,
// then verifies the exact two original PREVOTEs against their own keys.
// Both the coordinator and sixth independent GH verifier recompute the
// *same* report from public signed bytes, never trusting a Boolean in JSON.
func buildExecutedGHUnderquorumProof(
	c challenge, candidate executedManifest, target [32]byte, dir string,
) (executedGHUnderquorumProof, error) {
	if dir == "" {
		return executedGHUnderquorumProof{}, errRunnerEvidence
	}
	roster, root, err := verifyExecutedBoots(c, candidate.Boots)
	if err != nil || len(roster) != 4 ||
		candidate.Candidate.Header.RosterRoot != root {
		return executedGHUnderquorumProof{}, errRunnerEvidence
	}
	votes := make([]pqwire.Evidence, 0, 2)
	wires := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		raw, err := readLiveWire(dir, "exec-prevote", i)
		if err != nil {
			return executedGHUnderquorumProof{}, errRunnerEvidence
		}
		vote, err := pqwire.ParseBinary(raw)
		if err != nil || vote.Purpose != pqwire.PurposePrevote ||
			vote.Network != c.network() || vote.Epoch != 0 ||
			vote.Height != 1 || vote.Round != 0 || vote.Target != target ||
			!bytes.Equal(vote.PublicKey, candidate.Boots[i].PublicKey) ||
			vote.VerifyCryptographic(c.network(), 0, pqwire.PurposePrevote) != nil {
			return executedGHUnderquorumProof{}, errRunnerEvidence
		}
		votes = append(votes, vote)
		wires = append(wires, raw)
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, c.network(), 0, 1, 0, target, root,
		roster, votes,
	); err == nil {
		return executedGHUnderquorumProof{}, errRunnerEvidence
	}
	return executedGHUnderquorumProof{
		Protocol:  executedUnderquorumProtocol,
		SourceSHA: c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		CandidateHash: target, ActiveRosterRoot: root,
		OriginalSlots:       []int{0, 1},
		OriginalSignedBoots: []pqwire.GHRunnerSignedBoot{candidate.Boots[0], candidate.Boots[1]},
		OriginalSignedVotes: wires, InsufficientTwoOfFour: true,
		IndependentGenesisVerified: false, IndependentCustodyVerified: false,
		RealWANPartitionVerified: false, MainnetAuthorized: false,
	}, nil
}

func runExecutedGHUnderquorum(
	c challenge, mode, candidatePath, dir, prior, output string,
) error {
	if candidatePath == "" || dir == "" || output == "" ||
		(mode != "exec-underquorum" && mode != "exec-verify-underquorum") ||
		(mode == "exec-underquorum" && prior != "") ||
		(mode == "exec-verify-underquorum" && prior == "") {
		return errRunnerEvidence
	}
	manifest, target, err := readExecutedManifest(c, candidatePath, true)
	if err != nil {
		return errRunnerEvidence
	}
	proof, err := buildExecutedGHUnderquorumProof(c, manifest, target, dir)
	if err != nil {
		return errRunnerEvidence
	}
	if mode == "exec-underquorum" {
		// This branch is ONLY for the fifth CI coordinator while the two
		// remaining original-key runner jobs are blocked on the proof.
		// Once their artifacts arrive, the snapshot must not be redone.
		for i := 2; i < 4; i++ {
			if _, err := os.Lstat(filepath.Join(dir, "exec-prevote-"+string(rune('0'+i))+".zpq3")); !errors.Is(err, os.ErrNotExist) {
				return errRunnerEvidence
			}
		}
	} else {
		var existing executedGHUnderquorumProof
		if readExecutedJSON(prior, 128<<10, &existing) != nil ||
			!reflect.DeepEqual(existing, proof) {
			return errRunnerEvidence
		}
	}
	return writeJSON(output, proof)
}
