package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"
)

func testTwoPhaseExecutedFixture(t *testing.T) (testExecutedChainFixture, []ExperimentalTwoPhaseExecutedBlock) {
	t.Helper()
	f := testExecutedFixture(t)
	blocks := make([]ExperimentalTwoPhaseExecutedBlock, len(f.blocks))
	for i := range f.blocks {
		roster, keys := f.rosterA, f.validatorA
		if i > 0 {
			roster, keys = f.rosterB, f.validatorB
		}
		blocks[i] = ExperimentalTwoPhaseExecutedBlock{
			Executed: f.blocks[i],
			Phases:   testTwoPhaseProof(t, f.blocks[i].Signed.Header, roster, keys, 2),
		}
	}
	return f, blocks
}

func testVerifyTwoPhaseExecutedFixture(f testExecutedChainFixture, blocks []ExperimentalTwoPhaseExecutedBlock) error {
	return VerifyPinnedExperimentalTwoPhaseExecutedChain(
		f.parent, f.parentRoot,
		f.accounts, f.rosterA, blocks,
		f.tip, f.tipRoot,
	)
}

func cloneTwoPhaseExecutedBlocks(src []ExperimentalTwoPhaseExecutedBlock) []ExperimentalTwoPhaseExecutedBlock {
	signed := make([]ExperimentalExecutedBlockEvidence, len(src))
	for i := range src {
		signed[i] = src[i].Executed
	}
	executed := cloneExecutedBlocks(signed)
	blocks := make([]ExperimentalTwoPhaseExecutedBlock, len(src))
	for i := range src {
		blocks[i] = ExperimentalTwoPhaseExecutedBlock{
			Executed: executed[i],
			Phases: ExperimentalTwoPhaseCommit{
				PrevoteQC:   clonePhaseCert(src[i].Phases.PrevoteQC),
				PrecommitQC: clonePhaseCert(src[i].Phases.PrecommitQC),
			},
		}
	}
	return blocks
}

func TestV3TwoPhaseExecutedChainCrossEpochRealThreeOfFourMLDSA(t *testing.T) {
	f, blocks := testTwoPhaseExecutedFixture(t)
	if err := testVerifyTwoPhaseExecutedFixture(f, blocks); err != nil {
		t.Fatalf("genuine two-phase + signed execution + next-roster QC refused: %v", err)
	}
	for i, block := range blocks {
		root := f.rosterA
		if i > 0 {
			root = f.rosterB
		}
		if err := VerifyPinnedExperimentalTwoPhaseCommit(
			block.Phases, block.Executed.Signed.Header,
			block.Executed.Signed.Header.RosterRoot, root,
		); err != nil {
			t.Fatalf("genuine block %d phase committee refused: %v", i, err)
		}
	}
}

func TestV3TwoPhaseExecutedChainAttacksFailBeforeRelease(t *testing.T) {
	f, fixture := testTwoPhaseExecutedFixture(t)
	reject := func(name string, edit func(*[]ExperimentalTwoPhaseExecutedBlock, *testExecutedChainFixture)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			x := f
			x.accounts = append([]ExperimentalAccount(nil), f.accounts...)
			blocks := cloneTwoPhaseExecutedBlocks(fixture)
			edit(&blocks, &x)
			if err := testVerifyTwoPhaseExecutedFixture(x, blocks); !errors.Is(err, ErrExperimentalTwoPhaseChain) {
				t.Fatalf("unsafe phase/execution ancestry accepted: %v", err)
			}
		})
	}
	reject("wrong old roster precommit signer", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrecommitQC.Signers[0].Signature[0] ^= 0xa5
	})
	reject("old phase QC replayed as new epoch QC", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrecommitQC = clonePhaseCert((*b)[0].Phases.PrecommitQC)
	})
	reject("next-epoch PREVOTE altered to old epoch", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrevoteQC.Epoch = 7
	})
	reject("next-epoch PRECOMMIT altered roster", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrecommitQC.RosterRoot = f.parent.ActiveRosterRoot
	})
	reject("phase purposes swapped", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrevoteQC.Phase = PurposePrecommit
		(*b)[0].Phases.PrecommitQC.Phase = PurposePrevote
	})
	reject("real PREVOTE QC substituted for PRECOMMIT QC", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrecommitQC = clonePhaseCert((*b)[0].Phases.PrevoteQC)
		(*b)[0].Phases.PrecommitQC.Phase = PurposePrecommit
	})
	reject("phase round mismatch", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrevoteQC.Round++
	})
	reject("insufficient 2 of 4 power", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[1].Phases.PrevoteQC.Signers = (*b)[1].Phases.PrevoteQC.Signers[:2]
	})
	reject("erased precommit entirely", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Phases.PrecommitQC.Signers = nil
	})
	reject("ordinary vote evidence erased", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Executed.Signed.VoteQC.Signers = nil
	})
	reject("wrong final independently pinned tip", func(_ *[]ExperimentalTwoPhaseExecutedBlock, x *testExecutedChainFixture) {
		x.tip.BlockHash[0] ^= 1
	})
	reject("wrong final independently pinned accounts state root", func(_ *[]ExperimentalTwoPhaseExecutedBlock, x *testExecutedChainFixture) {
		x.tipRoot[0] ^= 1
	})
	reject("unauthorized hidden transfer changed signed body", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Executed.Transfers[0].Amount++
	})
	reject("changed signed state root", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Executed.Signed.Header.StateRoot[0] ^= 1
	})
	reject("new committee tries to vote for old block", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		h := (*b)[0].Executed.Signed.Header
		t := testPhaseQC(t, PurposePrecommit, h, f.rosterA, f.validatorA, 4, []int{0, 1, 2})
		(*b)[0].Phases.PrecommitQC = t // honest but mismatched round
	})
	reject("untrusted roster activation on current height", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		(*b)[0].Executed.Signed.Transition.ActivationHeight = 10
	})
	reject("truncated witness of next-epoch activation", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		*b = (*b)[:1]
	})
	reject("oversized aggregate phase signature proofs", func(b *[]ExperimentalTwoPhaseExecutedBlock, _ *testExecutedChainFixture) {
		signers := make([]IndexedVote, MaxExperimentalChainSignatures+1)
		(*b)[0].Phases.PrevoteQC.Signers = signers
	})
	// A hypothetical malicious issuer might obtain REAL phase signatures
	// on a fabricated account state root, but execution must still reject
	// its otherwise authentic >2/3 dual-phase and generic vote QCs.
	reject("real three of four votes approve a false state root", func(b *[]ExperimentalTwoPhaseExecutedBlock, x *testExecutedChainFixture) {
		one := (*b)[0].Executed.Signed.Header
		one.StateRoot = [32]byte{0xfc, 0x22}
		one.TransitionDigest = [32]byte{}
		oneHash, err := one.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		validators := x.validatorA
		votes := make([]Evidence, 0, 3)
		for i := 0; i < 3; i++ {
			vote, err := SignExperimental(validators[i], PurposeVote, one.Network, one.Epoch, one.Height, 2, oneHash)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, vote)
		}
		qc, err := BuildExperimentalVoteCertificate(one.Network, one.Epoch, one.Height, 2, oneHash, one.RosterRoot, x.rosterA, votes)
		if err != nil {
			t.Fatal(err)
		}
		proof := testTwoPhaseProof(t, one, x.rosterA, validators, 2)
		(*b)[0].Executed.Signed.Header = one
		(*b)[0].Executed.Signed.VoteQC = qc
		(*b)[0].Executed.Signed.Transition = nil
		(*b)[0].Phases = proof
		*b = (*b)[:1]
		x.tip.Height = 10
		x.tip.BlockHash = oneHash
		x.tip.ActiveEpoch = 7
		x.tip.ActiveRosterRoot = one.RosterRoot
		// The signer may choose a claimed final root, but the externally
		// pinned value below is actually computed from honest execution.
		_, actual, err := ExecuteExperimentalTransfers(one.Network, one.Epoch, one.Height, x.accounts, (*b)[0].Executed.Transfers)
		if err != nil {
			t.Fatal(err)
		}
		x.tipRoot = actual
	})
}

func FuzzV3PhaseCertificateCanonicalWire(f *testing.F) {
	f.Add([]byte("ZPC3"))
	f.Add([]byte("ZQC3"))
	f.Add(make([]byte, phaseCertificateHeaderSize))
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		f.Fatal(err)
	}
	// A syntactically valid single-signer certificate is enough to seed
	// parser/serializer canonicality fuzz; no trusted roster is implied.
	net := [32]byte{7}
	target := [32]byte{3}
	root := [32]byte{8}
	e, err := SignExperimental(key, PurposePrevote, net, 4, 9, 2, target)
	if err != nil {
		f.Fatal(err)
	}
	valid := ExperimentalPhaseCertificate{
		Phase: PurposePrevote, Network: net, Epoch: 4, Height: 9,
		Round: 2, Target: target, RosterRoot: root,
		Signers: []IndexedVote{{Index: 0, Signature: e.Signature}},
	}
	wire, err := valid.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := ParseExperimentalPhaseCertificate(raw)
		if err != nil {
			if !errors.Is(err, ErrExperimentalPhase) {
				t.Fatalf("unexpected parsing error: %v", err)
			}
			return
		}
		again, err := got.MarshalBinary()
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("non-canonical accepted phase encoding: %v", err)
		}
		second, err := ParseExperimentalPhaseCertificate(again)
		if err != nil {
			t.Fatalf("canonical round-trip rejected: %v", err)
		}
		if second.Phase != got.Phase || second.Target != got.Target ||
			second.Round != got.Round || len(second.Signers) != len(got.Signers) {
			t.Fatal("wire canonical round trip silently altered signed fields")
		}
	})
}
