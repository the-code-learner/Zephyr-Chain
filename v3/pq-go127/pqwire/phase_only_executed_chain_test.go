package pqwire

import (
	"bytes"
	"errors"
	"testing"
)

func testPhaseOnlyBlocks(prior []ExperimentalTwoPhaseExecutedBlock) []ExperimentalPhaseOnlyExecutedBlock {
	out := make([]ExperimentalPhaseOnlyExecutedBlock, len(prior))
	for i, block := range prior {
		out[i] = ExperimentalPhaseOnlyExecutedBlock{
			Header:     block.Executed.Signed.Header,
			Transfers:  block.Executed.Transfers,
			Transition: block.Executed.Signed.Transition,
			Phases:     block.Phases,
		}
	}
	return out
}

func testVerifyPhaseOnlyFixture(f testExecutedChainFixture, b []ExperimentalPhaseOnlyExecutedBlock) error {
	return VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		f.parent, f.parentRoot, f.accounts, f.rosterA,
		b, f.tip, f.tipRoot,
	)
}

func TestV3PhaseOnlyExecutedChainNeedsNoLegacyGenericVoteQC(t *testing.T) {
	f, legacy := testTwoPhaseExecutedFixture(t)
	// The phase-only proof structure does not even have a generic-vote
	// certificate member. Only two independently signed BFT phases count.
	blocks := testPhaseOnlyBlocks(legacy)
	if err := testVerifyPhaseOnlyFixture(f, blocks); err != nil {
		t.Fatalf("real ML-DSA PREVOTE/PRECOMMIT + executed H+1 handover refused: %v", err)
	}
	if len(blocks) != 2 || blocks[0].Header.Epoch != 7 ||
		blocks[1].Header.Epoch != 8 || blocks[0].Transition == nil ||
		blocks[1].Transition != nil {
		t.Fatal("fixture did not enforce OLD epoch H to NEW epoch H+1")
	}
	legacy[0].Executed.Signed.VoteQC.Signers = nil
	if err := testVerifyTwoPhaseExecutedFixture(f, legacy); !errors.Is(err, ErrExperimentalTwoPhaseChain) {
		t.Fatalf("old generic-QC verifier incorrectly stopped requiring generic votes: %v", err)
	}
	if err := testVerifyPhaseOnlyFixture(f, testPhaseOnlyBlocks(legacy)); err != nil {
		t.Fatalf("new phase-only verifier accidentally relied on generic vote evidence: %v", err)
	}
	// Source verifier must not mutate supplied externally pinned accounts.
	if f.accounts[0].Balance != 100 || f.accounts[0].Nonce != 0 {
		t.Fatal("verification mutated original account snapshot")
	}
}

func TestV3PhaseOnlyExecutedChainRefusesAdversarialLineage(t *testing.T) {
	f, source := testTwoPhaseExecutedFixture(t)
	reject := func(name string, edit func(*[]ExperimentalPhaseOnlyExecutedBlock, *testExecutedChainFixture)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			x := f
			x.accounts = append([]ExperimentalAccount(nil), f.accounts...)
			blocks := testPhaseOnlyBlocks(cloneTwoPhaseExecutedBlocks(source))
			edit(&blocks, &x)
			if err := testVerifyPhaseOnlyFixture(x, blocks); !errors.Is(err, ErrExperimentalPhaseOnlyChain) {
				t.Fatalf("unsafe V3 phase-only proof accepted (or unexpected error): %v", err)
			}
		})
	}
	reject("wrong old-roster PRECOMMIT signature", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrecommitQC.Signers[0].Signature[0] ^= 0x80
	})
	reject("new committee tries to reuse old QC", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrecommitQC = clonePhaseCert((*b)[0].Phases.PrecommitQC)
	})
	reject("PREVOTE substituted as PRECOMMIT", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrecommitQC = clonePhaseCert((*b)[0].Phases.PrevoteQC)
		(*b)[0].Phases.PrecommitQC.Phase = PurposePrecommit
	})
	reject("two independent phases at different rounds", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrevoteQC.Round++
	})
	reject("2 of 4 is not two-thirds", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrevoteQC.Signers = (*b)[1].Phases.PrevoteQC.Signers[:2]
	})
	reject("missing precommit", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrecommitQC.Signers = nil
	})
	reject("new roster activated at OLD height", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Header.Epoch++
	})
	reject("forged old roster transition approval", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Transition.Approvals[0].Signature = bytes.Repeat([]byte{1}, SignatureSize)
	})
	reject("transition activation earlier than H+1", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Transition.ActivationHeight--
	})
	reject("transition silently omitted", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Transition = nil
	})
	reject("old roster transition in terminal block", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Transition = (*b)[0].Transition
	})
	reject("hidden extra signed transaction", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Transfers = append((*b)[0].Transfers, (*b)[0].Transfers[0])
	})
	reject("transfer nonce replay", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Transfers[0].Nonce++
	})
	reject("changed committed state root", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Header.StateRoot[0] ^= 1
	})
	reject("changed parent block", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Header.ParentHash[0] ^= 1
	})
	reject("wrong independently pinned genesis state", func(_ *[]ExperimentalPhaseOnlyExecutedBlock, x *testExecutedChainFixture) {
		x.parentRoot[0] ^= 1
	})
	reject("wrong independently pinned tip block", func(_ *[]ExperimentalPhaseOnlyExecutedBlock, x *testExecutedChainFixture) {
		x.tip.BlockHash[0] ^= 1
	})
	reject("wrong independently pinned tip state", func(_ *[]ExperimentalPhaseOnlyExecutedBlock, x *testExecutedChainFixture) {
		x.tipRoot[0] ^= 1
	})
	reject("missing new-epoch proof after transition", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		*b = (*b)[:1]
	})
	reject("oversized PREVOTE signature work", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrevoteQC.Signers = make([]IndexedVote, MaxExperimentalChainSignatures+1)
	})
	reject("oversized per-block transfers", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Transfers = make([]ExperimentalTransfer, MaxExperimentalTransfersPerBlock+1)
	})
	reject("oversized aggregate transfer work", func(b *[]ExperimentalPhaseOnlyExecutedBlock, _ *testExecutedChainFixture) {
		first := (*b)[0]
		first.Transfers = make([]ExperimentalTransfer, MaxExperimentalTransfersPerBlock)
		long := make([]ExperimentalPhaseOnlyExecutedBlock, 9)
		for i := range long {
			long[i] = first
		}
		*b = long
	})

	// Even a genuinely signed, BOTH-phases quorum can approve a fabricated
	// state root. It must NOT pass deterministic execution, even when the
	// attacker supplies a matching purported terminal block checkpoint.
	reject("real three-of-four signed two-phase QC with false state", func(b *[]ExperimentalPhaseOnlyExecutedBlock, x *testExecutedChainFixture) {
		h := (*b)[0].Header
		h.StateRoot = [32]byte{0xfc, 0x99}
		h.TransitionDigest = [32]byte{}
		hash, err := h.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		(*b)[0].Header = h
		(*b)[0].Phases = testTwoPhaseProof(t, h, x.rosterA, x.validatorA, 2)
		(*b)[0].Transition = nil
		*b = (*b)[:1]
		x.tip.Height = h.Height
		x.tip.BlockHash = hash
		x.tip.ActiveEpoch = h.Epoch
		x.tip.ActiveRosterRoot = h.RosterRoot
		_, computed, err := ExecuteExperimentalTransfers(h.Network, h.Epoch, h.Height, x.accounts, (*b)[0].Transfers)
		if err != nil {
			t.Fatal(err)
		}
		x.tipRoot = computed // independent honest execution root, not h.StateRoot
	})
}
