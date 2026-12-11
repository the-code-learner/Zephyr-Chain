package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"math"
	"sync"
	"testing"
)

// The ONLY provider in this file is an in-process mock. It separately
// pins expected parent/tip/root pairs before receiving height-advance
// requests, re-verifies genuine ML-DSA phase QCs and executed state,
// and uses a mutex to mimic CAS ordering. It has NO crash durability,
// independent custody, physical fencing or protection against snapshots.
type testHeightTrustedPin struct {
	parent     ExperimentalCheckpoint
	parentRoot [32]byte
	tip        ExperimentalCheckpoint
	tipRoot    [32]byte
	rosterRoot [32]byte
}

type testHeightAdvanceJournal struct {
	*testFencedJournal
	trusted      map[uint64]testHeightTrustedPin
	forceLostAck bool
	heightCAS    int
}

func (j *testHeightAdvanceJournal) CompareAndSwapVerifiedHeight(
	ctx context.Context,
	key []byte,
	expectedRevision uint64,
	expectedDigest [32]byte,
	next ExperimentalSigningJournalEntry,
	proof ExperimentalFencedHeightEvidence,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errTestCAS
	}
	pin, exists := j.trusted[proof.Parent.Height]
	if !exists ||
		proof.Parent != pin.parent || proof.ParentStateRoot != pin.parentRoot ||
		proof.Tip != pin.tip || proof.TipStateRoot != pin.tipRoot ||
		proof.Parent.ActiveRosterRoot != pin.rosterRoot ||
		proof.Block.Transition != nil || proof.Block.Header.TransitionDigest != ([32]byte{}) {
		return errTestCAS
	}
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		pin.parent, pin.parentRoot, proof.ParentAccounts,
		proof.ActiveRoster, []ExperimentalPhaseOnlyExecutedBlock{proof.Block},
		pin.tip, pin.tipRoot,
	); err != nil {
		return errTestCAS
	}
	// Source-only mutex CAS: the outer mock also checks that a race with
	// same-height signing cannot cross the height transition.
	j.mu.Lock()
	defer j.mu.Unlock()
	j.heightCAS++
	current, ok := j.entries[string(key)]
	if !ok || j.disableCAS || current.Validate() != nil ||
		next.Validate() != nil ||
		!bytes.Equal(current.ValidatorPublicKey, key) ||
		!bytes.Equal(next.ValidatorPublicKey, key) ||
		current.Revision != expectedRevision ||
		current.Digest != expectedDigest ||
		current.Revision == math.MaxUint64 ||
		next.Revision != current.Revision+1 ||
		next.PreviousDigest != current.Digest ||
		next.State.Network != current.State.Network ||
		next.State.Epoch != current.State.Epoch ||
		next.State.Height != current.State.Height+1 ||
		current.State.Height != pin.tip.Height ||
		current.State.Network != pin.tip.Network ||
		!current.State.Locked || !current.State.HasPrecommit ||
		current.State.LockedTarget != pin.tip.BlockHash ||
		next.State.validateShape() != nil ||
		next.State.HasPrevote || next.State.HasPrecommit || next.State.Locked {
		return errTestCAS
	}
	j.entries[string(key)] = cloneSigningJournal(next)
	if j.forceLostAck {
		return errTestCAS
	}
	return nil
}

func testHeightAdvanceSigner(t *testing.T, f testExecutedChainFixture) (
	*ExperimentalFencedSigner, *testHeightAdvanceJournal,
	ExperimentalFencedHeightEvidence, ExperimentalFencedHeightEvidence,
) {
	t.Helper()
	ctx := context.Background()
	// Explicitly NO roster transitions in this height-fencing adapter:
	// the same 4 genuinely different FIPS204 validators sign H10,H11.
	b10, tip10, a10, root10 := testMakeExecutedBlock(
		t, f.parent, f.rosterA, f.validatorA, f.accounts, nil, nil,
	)
	b11, tip11, _, root11 := testMakeExecutedBlock(
		t, tip10, f.rosterA, f.validatorA, a10, nil, nil,
	)
	p10 := ExperimentalFencedHeightEvidence{
		Parent: f.parent, ParentStateRoot: f.parentRoot,
		ParentAccounts: f.accounts, ActiveRoster: f.rosterA,
		Block: ExperimentalPhaseOnlyExecutedBlock{Header: b10.Signed.Header},
		Tip:   tip10, TipStateRoot: root10,
	}
	p11 := ExperimentalFencedHeightEvidence{
		Parent: tip10, ParentStateRoot: root10,
		ParentAccounts: a10, ActiveRoster: f.rosterA,
		Block: ExperimentalPhaseOnlyExecutedBlock{Header: b11.Signed.Header},
		Tip:   tip11, TipStateRoot: root11,
	}
	j := &testHeightAdvanceJournal{
		testFencedJournal: newTestFencedJournal(),
		trusted: map[uint64]testHeightTrustedPin{
			9: {parent: f.parent, parentRoot: f.parentRoot,
				tip: tip10, tipRoot: root10, rosterRoot: f.parent.ActiveRosterRoot},
			10: {parent: tip10, parentRoot: root10,
				tip: tip11, tipRoot: root11, rosterRoot: tip10.ActiveRosterRoot},
		},
	}
	genesis, err := NewExperimentalSigningJournalGenesis(
		f.validatorA[0].PublicKey().Bytes(), f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.provisionTrustedTestOnly(genesis); err != nil {
		t.Fatal(err)
	}
	s, err := NewExperimentalFencedSigner(f.validatorA[0], j, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	// Before any locks exist, an otherwise well-formed submitted proof
	// MUST NOT advance the signer journal or reinitialize at H+1.
	if _, err := s.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p10); !errors.Is(err, ErrExperimentalHeightAdvance) {
		t.Fatalf("height advanced before signed PRECOMMIT intent: %v", err)
	}
	return s, j, p10, p11
}

func testSignFencedCandidatePhases(
	t *testing.T,
	s *ExperimentalFencedSigner,
	keys []*mldsa.PrivateKey,
	roster []Validator,
	proof *ExperimentalFencedHeightEvidence,
) {
	t.Helper()
	ctx := context.Background()
	h := proof.Block.Header
	target, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	prevote, err := s.SignPrevote(ctx, 2, target)
	if err != nil {
		t.Fatalf("fenced ML-DSA prevote H%d failed: %v", h.Height, err)
	}
	votes := []Evidence{prevote}
	for i := 1; i < 3; i++ {
		v, err := SignExperimental(keys[i], PurposePrevote,
			h.Network, h.Epoch, h.Height, 2, target)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, v)
	}
	preQC, err := BuildExperimentalPhaseCertificate(
		PurposePrevote, h.Network, h.Epoch, h.Height, 2,
		target, h.RosterRoot, roster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	precommit, err := s.SignPrecommit(ctx, preQC, h.RosterRoot, roster)
	if err != nil {
		t.Fatalf("fenced ML-DSA precommit H%d failed: %v", h.Height, err)
	}
	commits := []Evidence{precommit}
	for i := 1; i < 3; i++ {
		v, err := SignExperimental(keys[i], PurposePrecommit,
			h.Network, h.Epoch, h.Height, 2, target)
		if err != nil {
			t.Fatal(err)
		}
		commits = append(commits, v)
	}
	commitQC, err := BuildExperimentalPhaseCertificate(
		PurposePrecommit, h.Network, h.Epoch, h.Height, 2,
		target, h.RosterRoot, roster, commits,
	)
	if err != nil {
		t.Fatal(err)
	}
	proof.Block.Phases = ExperimentalTwoPhaseCommit{
		PrevoteQC: preQC, PrecommitQC: commitQC,
	}
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		proof.Parent, proof.ParentStateRoot, proof.ParentAccounts,
		proof.ActiveRoster, []ExperimentalPhaseOnlyExecutedBlock{proof.Block},
		proof.Tip, proof.TipStateRoot,
	); err != nil {
		t.Fatalf("local lab cannot prove 3/4 executed H%d phases: %v", h.Height, err)
	}
}

func TestV3FencedJournalMultiheightWithRealPQQuorumsAndStaleSignerRefusal(t *testing.T) {
	f := testExecutedFixture(t)
	s10, journal, p10, p11 := testHeightAdvanceSigner(t, f)
	ctx := context.Background()
	testSignFencedCandidatePhases(t, s10, f.validatorA, f.rosterA, &p10)
	state10, err := journal.Load(ctx, s10.publicKey)
	if err != nil || state10.Revision != 3 || state10.State.Height != 10 ||
		!state10.State.HasPrecommit || !state10.State.Locked {
		t.Fatalf("height ten has no committed signing lock: %v", err)
	}
	s11, err := s10.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p10)
	if err != nil {
		t.Fatalf("genuine executed H10 QC did not unlock H11 via atomic CAS: %v", err)
	}
	after10, err := journal.Load(ctx, s10.publicKey)
	if err != nil || after10.State.Height != 11 || after10.Revision != 4 ||
		after10.PreviousDigest != state10.Digest ||
		after10.State.HasPrevote || after10.State.HasPrecommit ||
		after10.State.Locked {
		t.Fatalf("revision stream reset or old locks leaked into H11: %v", err)
	}
	if _, err := s10.SignPrevote(ctx, 9, [32]byte{0xfe}); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("old signer signed after H11 atomic high-water advance: %v", err)
	}
	if _, err := s10.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p10); !errors.Is(err, ErrExperimentalHeightAdvance) {
		t.Fatalf("replayed executed H10 QC advanced more than once: %v", err)
	}
	if _, err := NewExperimentalFencedSigner(
		f.validatorA[0], journal, f.network, 7, 10,
	); err != nil {
		t.Fatal(err)
	} else {
		// Constructor does not sign or bypass state validation: Load
		// from remote state on each signature must still refuse rollback.
		stale, _ := NewExperimentalFencedSigner(f.validatorA[0], journal, f.network, 7, 10)
		if _, err := stale.SignPrevote(ctx, 3, p10.Tip.BlockHash); !errors.Is(err, ErrExperimentalFencing) {
			t.Fatalf("restarted signer recreated cleared old height: %v", err)
		}
	}
	// A new process sharing a protected signer identity must read the
	// SAME remote revision and may vote only for currently active H11.
	restarted11, err := NewExperimentalFencedSigner(
		f.validatorA[0], journal, f.network, 7, 11,
	)
	if err != nil {
		t.Fatal(err)
	}
	testSignFencedCandidatePhases(t, restarted11, f.validatorA, f.rosterA, &p11)
	s12, err := restarted11.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p11)
	if err != nil || s12.height != 12 {
		t.Fatalf("second genuine consecutive QC failed height advancement: %v", err)
	}
	after11, err := journal.Load(ctx, s10.publicKey)
	if err != nil || after11.Revision != 7 ||
		after11.State.Height != 12 || after11.PreviousDigest == ([32]byte{}) ||
		after11.PreviousDigest == after10.Digest {
		t.Fatalf("H10/H11 never formed continuous non-reset ZSJ3 revision chain: %v", err)
	}
	if _, err := s11.SignPrevote(ctx, 4, p11.Tip.BlockHash); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("old H11 process escaped fresh H12 remote height fence: %v", err)
	}
	if journal.heightCAS != 2 {
		t.Fatalf("expected exactly two independently verified height CAS: %d", journal.heightCAS)
	}
}

func TestV3FencedAdvanceRejectsHostileEvidenceAndMissingRemoteFencing(t *testing.T) {
	f := testExecutedFixture(t)
	s, journal, valid, _ := testHeightAdvanceSigner(t, f)
	ctx := context.Background()
	testSignFencedCandidatePhases(t, s, f.validatorA, f.rosterA, &valid)
	base, err := journal.Load(ctx, s.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(name string, modify func(*ExperimentalFencedHeightEvidence)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			p := valid
			p.Block.Phases.PrevoteQC = clonePhaseCert(valid.Block.Phases.PrevoteQC)
			p.Block.Phases.PrecommitQC = clonePhaseCert(valid.Block.Phases.PrecommitQC)
			p.Block.Phases.PrevoteQC.Signers = append([]IndexedVote(nil), p.Block.Phases.PrevoteQC.Signers...)
			p.Block.Phases.PrecommitQC.Signers = append([]IndexedVote(nil), p.Block.Phases.PrecommitQC.Signers...)
			p.ParentAccounts = append([]ExperimentalAccount(nil), valid.ParentAccounts...)
			modify(&p)
			if _, err := s.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p); !errors.Is(err, ErrExperimentalHeightAdvance) {
				t.Fatalf("untrusted height proof advanced signing authority: %v", err)
			}
			after, err := journal.Load(ctx, s.publicKey)
			if err != nil || after.Revision != base.Revision || after.Digest != base.Digest {
				t.Fatal("invalid transition changed protected signing state")
			}
		})
	}
	reject("wrong independently provisioned parent checkpoint", func(p *ExperimentalFencedHeightEvidence) {
		p.Parent.BlockHash[0] ^= 0x80
	})
	reject("wrong independently pinned parent account root", func(p *ExperimentalFencedHeightEvidence) {
		p.ParentStateRoot[0] ^= 1
	})
	reject("changed signed PRECOMMIT signature", func(p *ExperimentalFencedHeightEvidence) {
		p.Block.Phases.PrecommitQC.Signers[0].Signature = bytes.Repeat([]byte{0x42}, SignatureSize)
	})
	reject("missing PREVOTE quorum", func(p *ExperimentalFencedHeightEvidence) {
		p.Block.Phases.PrevoteQC.Signers = p.Block.Phases.PrevoteQC.Signers[:2]
	})
	reject("changed signed target", func(p *ExperimentalFencedHeightEvidence) {
		p.Tip.BlockHash[0] ^= 1
	})
	reject("false state root", func(p *ExperimentalFencedHeightEvidence) {
		p.TipStateRoot[0] ^= 1
	})
	reject("same-phase reflected PREVOTE", func(p *ExperimentalFencedHeightEvidence) {
		p.Block.Phases.PrecommitQC = p.Block.Phases.PrevoteQC
	})
	reject("malicious synthetic roster transition", func(p *ExperimentalFencedHeightEvidence) {
		p.Block.Header.TransitionDigest[0] = 1
	})
	reject("new committee without handover", func(p *ExperimentalFencedHeightEvidence) {
		p.Tip.ActiveEpoch++
	})
	reject("skip height", func(p *ExperimentalFencedHeightEvidence) {
		p.Tip.Height++
	})
	reject("tampered account state", func(p *ExperimentalFencedHeightEvidence) {
		p.ParentAccounts[0].Balance++
	})
	// A CAS backend implementing only same-height reservations cannot
	// silently authorize H+1 even if all the FIPS204 proofs are valid.
	noAdvance, err := NewExperimentalFencedSigner(
		f.validatorA[0], journal.testFencedJournal, f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noAdvance.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, valid); !errors.Is(err, ErrExperimentalHeightAdvance) {
		t.Fatalf("signer accepted unauthenticated backend height reset: %v", err)
	}
	journal.mu.Lock()
	journal.disableCAS = true
	journal.mu.Unlock()
	if _, err := s.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, valid); !errors.Is(err, ErrExperimentalHeightAdvance) {
		t.Fatalf("failed remote height CAS released old lock: %v", err)
	}
	journal.mu.Lock()
	journal.disableCAS = false
	journal.forceLostAck = true
	journal.mu.Unlock()
	// Ambiguous CAS result burns the old height: it may have persisted,
	// but must NEVER return a signer that can sign without readback.
	if _, err := s.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, valid); !errors.Is(err, ErrExperimentalHeightAdvance) {
		t.Fatalf("lost CAS acknowledgement released signing authority: %v", err)
	}
	after, err := journal.Load(ctx, s.publicKey)
	if err != nil || after.State.Height != 11 || after.Revision != base.Revision+1 {
		t.Fatalf("simulated write-then-lost-ack did not persist H11: %v", err)
	}
	if _, err := s.SignPrevote(ctx, 3, valid.Tip.BlockHash); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("ambiguous H11 transition allowed stale H10 private signer: %v", err)
	}
}
