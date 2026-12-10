package pqwire

import (
	"crypto/mldsa"
	"errors"
	"math"
	"testing"
)

type experimentalChainFixture struct {
	network [32]byte
	parent  ExperimentalCheckpoint
	tip     ExperimentalCheckpoint
	rosterA []Validator
	rosterB []Validator
	keysA   []*mldsa.PrivateKey
	keysB   []*mldsa.PrivateKey
	blocks  []ExperimentalBlockEvidence
}

// The helper deliberately uses REAL ML-DSA-65 signatures and builds the
// indexed certificate through the normal independently pinned roster gate.
func testCertifiedExperimentalHeader(
	t *testing.T, parent ExperimentalCheckpoint, roster []Validator,
	keys []*mldsa.PrivateKey, round uint64, stateRoot [32]byte,
	transition *RosterTransition,
) (ExperimentalBlockEvidence, ExperimentalCheckpoint) {
	t.Helper()
	header := ExperimentalBlockHeader{
		Network: parent.Network, Epoch: parent.ActiveEpoch,
		Height: parent.Height + 1, ParentHash: parent.BlockHash,
		StateRoot: stateRoot, RosterRoot: parent.ActiveRosterRoot,
	}
	if transition != nil {
		digest, err := RosterTransitionDigest(
			parent.Network, parent.ActiveEpoch, transition.ToEpoch,
			transition.ActivationHeight, parent.ActiveRosterRoot, transition.ToRoot,
		)
		if err != nil {
			t.Fatal(err)
		}
		header.TransitionDigest = digest
	}
	blockHash, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	votes := make([]Evidence, 0, 3)
	for _, i := range []int{0, 1, 2} {
		vote, err := SignExperimental(
			keys[i], PurposeVote, parent.Network, parent.ActiveEpoch,
			header.Height, round, blockHash,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	qc, err := BuildExperimentalVoteCertificate(
		parent.Network, parent.ActiveEpoch, header.Height, round,
		blockHash, parent.ActiveRosterRoot, roster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	next := parent
	next.Height = header.Height
	next.BlockHash = blockHash
	if transition != nil {
		next.ActiveEpoch = transition.ToEpoch
		next.ActiveRosterRoot = transition.ToRoot
	}
	return ExperimentalBlockEvidence{Header: header, VoteQC: qc, Transition: transition}, next
}

func testExperimentalChainFixture(t *testing.T) experimentalChainFixture {
	t.Helper()
	network := [32]byte{0x21, 0x22}
	rosterA, keysA := testTransitionRoster(t)
	rosterB, keysB := testTransitionRoster(t)
	rootA, err := RosterCommitment(network, 7, rosterA)
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{
		Network: network, Height: 9, BlockHash: [32]byte{0x93},
		ActiveEpoch: 7, ActiveRosterRoot: rootA,
	}
	// The old committee's height-10 block authorizes the new keys effective
	// at HEIGHT 11, never for voting at the height-10 header itself.
	tr, _, _ := testSignedTransition(t, network, 7, 11, rosterA, keysA, rosterB, []int{0, 1, 2})
	block10, post10 := testCertifiedExperimentalHeader(
		t, parent, rosterA, keysA, 3, [32]byte{0xa1}, &tr,
	)
	block11, post11 := testCertifiedExperimentalHeader(
		t, post10, rosterB, keysB, 0, [32]byte{0xb2}, nil,
	)
	return experimentalChainFixture{
		network: network, parent: parent, tip: post11,
		rosterA: rosterA, rosterB: rosterB, keysA: keysA, keysB: keysB,
		blocks: []ExperimentalBlockEvidence{block10, block11},
	}
}

// Clone signatures and the outer roster transition for per-test tampering:
// tests must not mutate the fixture shared across subtests.
func cloneExperimentalBlocks(src []ExperimentalBlockEvidence) []ExperimentalBlockEvidence {
	out := append([]ExperimentalBlockEvidence(nil), src...)
	for i := range out {
		qc := out[i].VoteQC
		qc.Signers = append([]IndexedVote(nil), qc.Signers...)
		for j := range qc.Signers {
			qc.Signers[j].Signature = append([]byte(nil), qc.Signers[j].Signature...)
		}
		out[i].VoteQC = qc
		if src[i].Transition != nil {
			x := *src[i].Transition
			x.NextRoster = append([]Validator(nil), x.NextRoster...)
			x.Approvals = append([]Evidence(nil), x.Approvals...)
			for j := range x.Approvals {
				x.Approvals[j].Signature = append([]byte(nil), x.Approvals[j].Signature...)
				x.Approvals[j].PublicKey = append([]byte(nil), x.Approvals[j].PublicKey...)
			}
			out[i].Transition = &x
		}
	}
	return out
}

func TestPQAnchoredTwoBlockOldQuorumActivationAndNewEpochQC(t *testing.T) {
	f := testExperimentalChainFixture(t)
	if err := VerifyPinnedExperimentalBlockChain(f.parent, f.rosterA, f.blocks, f.tip); err != nil {
		t.Fatalf("authentic old-to-new epoch block QC chain rejected: %v", err)
	}
	if f.blocks[0].Header.Epoch != 7 || f.blocks[1].Header.Epoch != 8 {
		t.Fatal("new roster did not become active only at height after old QC")
	}
	if f.tip.ActiveEpoch != 8 || f.tip.ActiveRosterRoot != f.blocks[0].Transition.ToRoot {
		t.Fatal("post-transition expected tip failed to follow new roster")
	}
	// Consensus round is in each signed vote but is not part of the block
	// identity: re-proposal of the SAME header cannot alter its hash.
	h := f.blocks[0].Header
	before, err := h.Commitment()
	if err != nil || before != f.blocks[0].VoteQC.Target {
		t.Fatalf("signed header target mismatch: %v", err)
	}
}

func TestPQAnchoredTransitionNeedsNextEpochSignedHandoverQC(t *testing.T) {
	f := testExperimentalChainFixture(t)
	// Even a self-consistent expected next-block root cannot turn an
	// OLD-committee approval alone into a completed cross-epoch chain.
	// At least one real QC signed by the new authorized committee is required.
	unconfirmed := ExperimentalCheckpoint{
		Network: f.network, Height: 10,
		BlockHash:   f.blocks[0].VoteQC.Target,
		ActiveEpoch: 8, ActiveRosterRoot: f.blocks[0].Transition.ToRoot,
	}
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA, f.blocks[:1], unconfirmed,
	); !errors.Is(err, ErrExperimentalBlockChain) {
		t.Fatalf("unconfirmed terminal handover accepted: %v", err)
	}
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA, f.blocks, f.tip,
	); err != nil {
		t.Fatalf("new-roster QC at next height should confirm handover: %v", err)
	}
}

func TestPQAnchoredThreeBlockTwoEpochTransitions(t *testing.T) {
	f := testExperimentalChainFixture(t)
	rosterC, keysC := testTransitionRoster(t)
	tr, _, _ := testSignedTransition(t, f.network, 8, 12, f.rosterB, f.keysB, rosterC, []int{0, 1, 2})
	firstPost := ExperimentalCheckpoint{
		Network: f.network, Height: 10, BlockHash: f.blocks[0].VoteQC.Target,
		ActiveEpoch: 8, ActiveRosterRoot: f.blocks[0].Transition.ToRoot,
	}
	block11, post11 := testCertifiedExperimentalHeader(
		t, firstPost, f.rosterB, f.keysB, 4, [32]byte{0x41}, &tr,
	)
	block12, post12 := testCertifiedExperimentalHeader(
		t, post11, rosterC, keysC, 0, [32]byte{0x42}, nil,
	)
	blocks := []ExperimentalBlockEvidence{f.blocks[0], block11, block12}
	if err := VerifyPinnedExperimentalBlockChain(f.parent, f.rosterA, blocks, post12); err != nil {
		t.Fatalf("two successive real signed roster epochs rejected: %v", err)
	}
	if post12.ActiveEpoch != 9 {
		t.Fatal("unexpected final active epoch")
	}
	// No silent prefix acceptance, even if the old block certificates are
	// valid and the presented prefix has its own plausible checkpoint.
	if err := VerifyPinnedExperimentalBlockChain(f.parent, f.rosterA, blocks[:2], post12); err == nil {
		t.Fatal("truncated multi-epoch proof accepted against pinned final checkpoint")
	}
}

func TestPQAnchoredNoTransitionRetainsExactOriginalRoster(t *testing.T) {
	f := testExperimentalChainFixture(t)
	first, post10 := testCertifiedExperimentalHeader(
		t, f.parent, f.rosterA, f.keysA, 2, [32]byte{0xc1}, nil,
	)
	second, post11 := testCertifiedExperimentalHeader(
		t, post10, f.rosterA, f.keysA, 5, [32]byte{0xc2}, nil,
	)
	if post11.ActiveEpoch != f.parent.ActiveEpoch ||
		post11.ActiveRosterRoot != f.parent.ActiveRosterRoot {
		t.Fatal("ordinary blocks unexpectedly rotated the validator roster")
	}
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA, []ExperimentalBlockEvidence{first, second}, post11,
	); err != nil {
		t.Fatalf("same-epoch real ML-DSA voting chain failed: %v", err)
	}
}

func TestPQAnchoredRejectsWitnessSignatureMasqueradingAsVote(t *testing.T) {
	f := testExperimentalChainFixture(t)
	proofs := cloneExperimentalBlocks(f.blocks)
	// Witness shares the same wire primitive but NOT the same domain:
	// a real witness signature cannot substitute for a validator vote.
	witness, err := SignExperimental(
		f.keysA[0], PurposeWitness, f.network, 7,
		proofs[0].Header.Height, 0, proofs[0].VoteQC.Target,
	)
	if err != nil {
		t.Fatal(err)
	}
	proofs[0].VoteQC.Signers[0].Signature = witness.Signature
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA, proofs, f.tip,
	); !errors.Is(err, ErrExperimentalBlockChain) {
		t.Fatalf("witness domain accepted as vote: %v", err)
	}
}

func TestPQAnchoredBlockRejectsHeaderQuorumAndTransitionForgery(t *testing.T) {
	f := testExperimentalChainFixture(t)
	reject := func(name string, edit func(*[]ExperimentalBlockEvidence)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			blocks := cloneExperimentalBlocks(f.blocks)
			edit(&blocks)
			if err := VerifyPinnedExperimentalBlockChain(f.parent, f.rosterA, blocks, f.tip); !errors.Is(err, ErrExperimentalBlockChain) {
				t.Fatalf("accepted forged block/roster chain: %v", err)
			}
		})
	}
	reject("modified state root despite valid signatures", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Header.StateRoot[0] ^= 1
	})
	reject("wrong previous block hash", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Header.ParentHash[0] ^= 1
	})
	reject("relabel old block as new epoch", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Header.Epoch++
	})
	reject("relabel new block as old epoch", func(p *[]ExperimentalBlockEvidence) {
		(*p)[1].Header.Epoch--
	})
	reject("new committee cannot self-certify old epoch block", func(p *[]ExperimentalBlockEvidence) {
		newRoot, err := RosterCommitment(f.network, 8, f.rosterB)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := (*p)[0].Header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		var votes []Evidence
		for i := 0; i < 3; i++ {
			vote, err := SignExperimental(f.keysB[i], PurposeVote, f.network, 8, 10, 3, hash)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, vote)
		}
		foreign, err := BuildExperimentalVoteCertificate(f.network, 8, 10, 3, hash, newRoot, f.rosterB, votes)
		if err != nil {
			t.Fatal(err)
		}
		(*p)[0].VoteQC = foreign
	})
	reject("two of four signed votes not quorum", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].VoteQC.Signers = (*p)[0].VoteQC.Signers[:2]
	})
	reject("tamper old signer signature", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].VoteQC.Signers[0].Signature[0] ^= 1
	})
	reject("tamper new signer signature", func(p *[]ExperimentalBlockEvidence) {
		(*p)[1].VoteQC.Signers[0].Signature[0] ^= 1
	})
	reject("replace signed round", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].VoteQC.Round++
	})
	reject("replace QC target", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].VoteQC.Target[0] ^= 1
	})
	reject("replace QC roster root", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].VoteQC.RosterRoot[0] ^= 1
	})
	reject("remove transition but retain digest", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition = nil
	})
	reject("remove transition digest but retain approvals", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Header.TransitionDigest = [32]byte{}
	})
	reject("substitute destination roster", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.NextRoster[0].Power++
	})
	reject("two of four old-roster transition approvals not quorum", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.Approvals = (*p)[0].Transition.Approvals[:2]
	})
	reject("tamper old-quorum transition approval", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.Approvals[0].Signature[0] ^= 1
	})
	reject("duplicate old-quorum approval", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.Approvals[1] = (*p)[0].Transition.Approvals[0]
	})
	reject("early activation at same block", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.ActivationHeight = 10
	})
	reject("deferred unknown activation", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.ActivationHeight = 12
	})
	reject("change next roster root", func(p *[]ExperimentalBlockEvidence) {
		(*p)[0].Transition.ToRoot[0] ^= 1
	})
	reject("insert unexplained transition digest", func(p *[]ExperimentalBlockEvidence) {
		(*p)[1].Header.TransitionDigest[0] = 8
	})
	reject("skip height", func(p *[]ExperimentalBlockEvidence) {
		(*p)[1].Header.Height = 12
	})
	reject("replay height", func(p *[]ExperimentalBlockEvidence) {
		(*p)[1] = (*p)[0]
	})
	reject("omit signed prefix", func(p *[]ExperimentalBlockEvidence) {
		*p = (*p)[1:]
	})
	reject("omit signed tail", func(p *[]ExperimentalBlockEvidence) {
		*p = (*p)[:1]
	})
	reject("empty proof", func(p *[]ExperimentalBlockEvidence) {
		*p = nil
	})
}

func TestPQAnchoredBlockRejectsForgedExternalCheckpoints(t *testing.T) {
	f := testExperimentalChainFixture(t)
	checkRejected := func(name string, parent, tip ExperimentalCheckpoint, roster []Validator) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if err := VerifyPinnedExperimentalBlockChain(parent, roster, f.blocks, tip); err == nil {
				t.Fatal("accepted untrusted/mismatched pinned checkpoint")
			}
		})
	}
	parent := f.parent
	parent.BlockHash[0] ^= 1
	checkRejected("different genesis ancestor hash", parent, f.tip, f.rosterA)
	parent = f.parent
	parent.ActiveRosterRoot[0] ^= 1
	checkRejected("different old committee root", parent, f.tip, f.rosterA)
	parent = f.parent
	parent.ActiveEpoch++
	checkRejected("wrong anchored epoch", parent, f.tip, f.rosterA)
	parent = f.parent
	parent.Height++
	checkRejected("wrong parent height", parent, f.tip, f.rosterA)
	tip := f.tip
	tip.BlockHash[0] ^= 1
	checkRejected("wrong expected tip hash", f.parent, tip, f.rosterA)
	tip = f.tip
	tip.ActiveRosterRoot[0] ^= 1
	checkRejected("wrong expected tip committee", f.parent, tip, f.rosterA)
	tip = f.tip
	tip.ActiveEpoch--
	checkRejected("downgraded expected tip epoch", f.parent, tip, f.rosterA)
	tip = f.tip
	tip.Height--
	checkRejected("truncated expected height", f.parent, tip, f.rosterA)
	checkRejected("old roster replaced without matching root", f.parent, f.tip, f.rosterB)
}

func TestPQAnchoredBlockRejectsUnboundedOrOverflowingHistory(t *testing.T) {
	f := testExperimentalChainFixture(t)
	long := make([]ExperimentalBlockEvidence, MaxExperimentalChainBlocks+1)
	for i := range long {
		long[i] = f.blocks[0]
	}
	if err := VerifyPinnedExperimentalBlockChain(f.parent, f.rosterA, long, f.tip); !errors.Is(err, ErrExperimentalBlockChain) {
		t.Fatalf("oversized history accepted: %v", err)
	}
	// Two untrusted, duplicate-filled huge certificates should be rejected
	// by the aggregate work budget without checking thousands of signatures.
	large := cloneExperimentalBlocks(f.blocks)
	large[0].VoteQC.Signers = make([]IndexedVote, 3000)
	large[1].VoteQC.Signers = make([]IndexedVote, 3000)
	if err := VerifyPinnedExperimentalBlockChain(f.parent, f.rosterA, large, f.tip); !errors.Is(err, ErrExperimentalBlockChain) {
		t.Fatalf("aggregate signature budget bypassed: %v", err)
	}
	parent := f.parent
	parent.Height = math.MaxUint64
	if err := VerifyPinnedExperimentalBlockChain(parent, f.rosterA, f.blocks, f.tip); !errors.Is(err, ErrExperimentalBlockChain) {
		t.Fatalf("overflowing parent height accepted: %v", err)
	}
	zero := f.blocks[0].Header
	zero.StateRoot = [32]byte{}
	if _, err := zero.Commitment(); !errors.Is(err, ErrExperimentalBlockChain) {
		t.Fatalf("empty state commitment accepted: %v", err)
	}
}
