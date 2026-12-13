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

// A mutex test double with independent lab-only parent/ledger pins.
// No remote key custody, persistence or anti-snapshot guarantees.
type testCandidateTrustedParent struct {
	parent     ExperimentalCheckpoint
	stateRoot  [32]byte
	rosterRoot [32]byte
}

type testVerifiedCandidateJournal struct {
	*testHeightAdvanceJournal
	pins    map[uint64]testCandidateTrustedParent
	loseAck bool
}

func (j *testVerifiedCandidateJournal) CompareAndSwapVerifiedCandidatePhase(
	ctx context.Context,
	key []byte,
	expectedRevision uint64,
	expectedDigest [32]byte,
	next ExperimentalSigningJournalEntry,
	phase Purpose,
	candidate ExperimentalProposedCandidate,
	prevoteQC *ExperimentalPhaseCertificate,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errTestCAS
	}
	pin, ok := j.pins[candidate.Header.Height]
	if !ok || candidate.Parent != pin.parent ||
		candidate.ParentStateRoot != pin.stateRoot ||
		candidate.Parent.ActiveRosterRoot != pin.rosterRoot {
		return errTestCAS
	}
	target, err := VerifyPinnedExperimentalCandidateForPrevote(candidate)
	if err != nil {
		return errTestCAS
	}
	// The provider independently revalidates the COMPLETE signer roster,
	// scheduled FIPS204 proposer and real executed body before atomic CAS.
	j.mu.Lock()
	defer j.mu.Unlock()
	current, exists := j.entries[string(key)]
	if !exists || j.disableCAS || current.Validate() != nil ||
		next.Validate() != nil ||
		!bytes.Equal(current.ValidatorPublicKey, key) ||
		!bytes.Equal(next.ValidatorPublicKey, key) ||
		current.Revision != expectedRevision ||
		current.Digest != expectedDigest ||
		current.Revision == math.MaxUint64 ||
		next.Revision != current.Revision+1 ||
		next.PreviousDigest != current.Digest ||
		next.State.Network != candidate.Header.Network ||
		next.State.Epoch != candidate.Header.Epoch ||
		next.State.Height != candidate.Header.Height {
		return errTestCAS
	}
	var expectedState ExperimentalConservativeLock
	switch phase {
	case PurposePrevote:
		if prevoteQC != nil {
			return errTestCAS
		}
		expectedState, err = AuthorizeExperimentalPrevoteIntent(
			current.State, candidate.Proposal.Round, target,
		)
	case PurposePrecommit:
		if prevoteQC == nil {
			return errTestCAS
		}
		expectedState, err = AuthorizeExperimentalPrecommitIntent(
			current.State, *prevoteQC, pin.rosterRoot, candidate.ActiveRoster,
		)
	default:
		return errTestCAS
	}
	if err != nil || next.State != expectedState ||
		experimentalMonotonicLockTransition(current.State, next.State) != nil {
		return errTestCAS
	}
	j.entries[string(key)] = cloneSigningJournal(next)
	if j.loseAck {
		return errTestCAS
	}
	return nil
}

func testVerifiedCandidateFixture(t *testing.T) (
	testExecutedChainFixture, *testVerifiedCandidateJournal,
	*ExperimentalVerifiedCandidateSigner,
	ExperimentalProposedCandidate, ExperimentalProposedCandidate,
	ExperimentalFencedHeightEvidence, ExperimentalFencedHeightEvidence,
) {
	t.Helper()
	f := testExecutedFixture(t)
	_, heightJournal, p10, p11 := testHeightAdvanceSigner(t, f)
	j := &testVerifiedCandidateJournal{
		testHeightAdvanceJournal: heightJournal,
		pins: map[uint64]testCandidateTrustedParent{
			10: {parent: p10.Parent, stateRoot: p10.ParentStateRoot,
				rosterRoot: p10.Parent.ActiveRosterRoot},
			11: {parent: p11.Parent, stateRoot: p11.ParentStateRoot,
				rosterRoot: p11.Parent.ActiveRosterRoot},
		},
	}
	s, err := NewExperimentalVerifiedCandidateSigner(
		f.validatorA[0], j, f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	makeCandidate := func(p ExperimentalFencedHeightEvidence) ExperimentalProposedCandidate {
		return ExperimentalProposedCandidate{
			Parent: p.Parent, ParentStateRoot: p.ParentStateRoot,
			ParentAccounts: p.ParentAccounts, ActiveRoster: p.ActiveRoster,
			Header: p.Block.Header, Transfers: p.Block.Transfers,
			Proposal: testSignScheduledV3Proposal(
				t, p.Block.Header, p.ActiveRoster, f.validatorA, 2,
			),
		}
	}
	return f, j, s, makeCandidate(p10), makeCandidate(p11), p10, p11
}

func testExecutedVerifiedCandidateTwoPhase(
	t *testing.T,
	s *ExperimentalVerifiedCandidateSigner,
	candidate ExperimentalProposedCandidate,
	validators []*mldsa.PrivateKey,
) ExperimentalTwoPhaseCommit {
	t.Helper()
	ctx := context.Background()
	h := candidate.Header
	target, err := VerifyPinnedExperimentalCandidateForPrevote(candidate)
	if err != nil {
		t.Fatal(err)
	}
	prevote, err := s.SignVerifiedPrevote(ctx, candidate)
	if err != nil || prevote.Purpose != PurposePrevote ||
		prevote.Target != target || prevote.VerifyCryptographic(h.Network, h.Epoch, PurposePrevote) != nil {
		t.Fatalf("genuine executed candidate refused by verified signer: %v", err)
	}
	prevotes := []Evidence{prevote}
	for i := 1; i < 3; i++ {
		v, err := SignExperimental(validators[i], PurposePrevote,
			h.Network, h.Epoch, h.Height, candidate.Proposal.Round, target)
		if err != nil {
			t.Fatal(err)
		}
		prevotes = append(prevotes, v)
	}
	preQC, err := BuildExperimentalPhaseCertificate(
		PurposePrevote, h.Network, h.Epoch, h.Height,
		candidate.Proposal.Round, target, h.RosterRoot, candidate.ActiveRoster,
		prevotes,
	)
	if err != nil {
		t.Fatal(err)
	}
	precommit, err := s.SignVerifiedPrecommit(ctx, candidate, preQC)
	if err != nil || precommit.Purpose != PurposePrecommit ||
		precommit.Target != target ||
		precommit.VerifyCryptographic(h.Network, h.Epoch, PurposePrecommit) != nil {
		t.Fatalf("authenticated proposer failed verified PRECOMMIT: %v", err)
	}
	commits := []Evidence{precommit}
	for i := 1; i < 3; i++ {
		v, err := SignExperimental(validators[i], PurposePrecommit,
			h.Network, h.Epoch, h.Height, candidate.Proposal.Round, target)
		if err != nil {
			t.Fatal(err)
		}
		commits = append(commits, v)
	}
	commitQC, err := BuildExperimentalPhaseCertificate(
		PurposePrecommit, h.Network, h.Epoch, h.Height,
		candidate.Proposal.Round, target, h.RosterRoot, candidate.ActiveRoster,
		commits,
	)
	if err != nil {
		t.Fatal(err)
	}
	return ExperimentalTwoPhaseCommit{PrevoteQC: preQC, PrecommitQC: commitQC}
}

func TestV3VerifiedProposalSignerExecutedH10H11AndContinuingFencing(t *testing.T) {
	f, j, s10, c10, c11, p10, p11 := testVerifiedCandidateFixture(t)
	ctx := context.Background()
	phases10 := testExecutedVerifiedCandidateTwoPhase(t, s10, c10, f.validatorA)
	p10.Block.Phases = phases10
	s11, err := s10.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p10)
	if err != nil || s11.height != 11 {
		t.Fatalf("verified proposer at H10 did not atomically release H11: %v", err)
	}
	if _, err := s10.SignVerifiedPrevote(ctx, c10); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("stale verified signer still signed H10 after H11 fencing: %v", err)
	}
	phases11 := testExecutedVerifiedCandidateTwoPhase(t, s11, c11, f.validatorA)
	p11.Block.Phases = phases11
	s12, err := s11.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p11)
	if err != nil || s12.height != 12 {
		t.Fatalf("verified proposer at H11 did not atomically release H12: %v", err)
	}
	entry, err := j.Load(ctx, s10.publicKey)
	if err != nil || entry.Revision != 7 ||
		entry.State.Height != 12 || entry.State.Locked ||
		entry.PreviousDigest == ([32]byte{}) {
		t.Fatalf("verified H10/H11 signing broke nonreset ZSJ3 revision chain: %v", err)
	}
	if _, err := s11.SignVerifiedPrevote(ctx, c11); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("stale verified H11 signer bypassed monotonic H12: %v", err)
	}
}

func TestV3VerifiedProposalRefusesFakedProposerExecutionAndPinsBeforeCAS(t *testing.T) {
	f, j, s, good, _, _, _ := testVerifiedCandidateFixture(t)
	ctx := context.Background()
	start, err := j.Load(ctx, s.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(name string, edit func(*ExperimentalProposedCandidate)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			p := good
			p.ParentAccounts = append([]ExperimentalAccount(nil), good.ParentAccounts...)
			p.ActiveRoster = append([]Validator(nil), good.ActiveRoster...)
			p.Transfers = append([]ExperimentalTransfer(nil), good.Transfers...)
			p.Proposal.PublicKey = append([]byte(nil), good.Proposal.PublicKey...)
			p.Proposal.Signature = append([]byte(nil), good.Proposal.Signature...)
			edit(&p)
			if _, err := s.SignVerifiedPrevote(ctx, p); !errors.Is(err, ErrExperimentalProposalAdmission) {
				t.Fatalf("unauthorized proposal minted a genuine ML-DSA PREVOTE: %v", err)
			}
			current, err := j.Load(ctx, s.publicKey)
			if err != nil || current.Digest != start.Digest || current.Revision != start.Revision {
				t.Fatal("unauthorized proposal modified monotonic remote signer")
			}
		})
	}
	reject("wrong independently provisioned parent checkpoint", func(p *ExperimentalProposedCandidate) {
		p.Parent.BlockHash[0] ^= 0x80
	})
	reject("attacker supplies its own parent account root", func(p *ExperimentalProposedCandidate) {
		p.ParentAccounts[0].Balance++
		root, err := ExperimentalAccountsRoot(p.Header.Network, p.ParentAccounts)
		if err != nil {
			t.Fatal(err)
		}
		p.ParentStateRoot = root // independent provider pin remains old
	})
	reject("wrong parent snapshot for fixed authenticated root", func(p *ExperimentalProposedCandidate) {
		p.ParentAccounts[0].Balance++
	})
	reject("false account state despite real proposer signature", func(p *ExperimentalProposedCandidate) {
		p.Header.StateRoot[0] ^= 0x80
		p.Proposal = testSignScheduledV3Proposal(t, p.Header, f.rosterA, f.validatorA, 2)
	})
	reject("altered exact ordered transfer commitment", func(p *ExperimentalProposedCandidate) {
		p.Header.TransfersRoot[0] ^= 1
		p.Proposal = testSignScheduledV3Proposal(t, p.Header, f.rosterA, f.validatorA, 2)
	})
	reject("old proposer signature replay against other target", func(p *ExperimentalProposedCandidate) {
		p.Header.ParentHash[0] ^= 1
	})
	reject("signed proposed block from unselected validator", func(p *ExperimentalProposedCandidate) {
		selected := string(p.Proposal.PublicKey)
		target, err := p.Header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range f.validatorA {
			if string(k.PublicKey().Bytes()) != selected {
				p.Proposal, err = SignExperimental(
					k, PurposeProposal, p.Header.Network, p.Header.Epoch,
					p.Header.Height, 2, target,
				)
				if err != nil {
					t.Fatal(err)
				}
				break
			}
		}
	})
	reject("PREVOTE reflected as PROPOSAL", func(p *ExperimentalProposedCandidate) {
		p.Proposal.Purpose = PurposePrevote
	})
	reject("forged scheduled proposer signature", func(p *ExperimentalProposedCandidate) {
		p.Proposal.Signature[0] ^= 0x80
	})
	reject("P256 sized classical proposed signature", func(p *ExperimentalProposedCandidate) {
		p.Proposal.Signature = make([]byte, 64)
	})
	reject("wrong network", func(p *ExperimentalProposedCandidate) {
		p.Header.Network[0] ^= 1
	})
	reject("wrong epoch", func(p *ExperimentalProposedCandidate) {
		p.Header.Epoch++
	})
	reject("missing roster membership", func(p *ExperimentalProposedCandidate) {
		p.ActiveRoster = p.ActiveRoster[:2]
	})
	reject("unsupported roster transition", func(p *ExperimentalProposedCandidate) {
		p.Header.TransitionDigest[0] = 1
	})
	reject("wrong height", func(p *ExperimentalProposedCandidate) {
		p.Header.Height++
	})
	reject("missing executed body", func(p *ExperimentalProposedCandidate) {
		p.Header.TransfersRoot = [32]byte{}
	})
	// A genuine signature on the right block cannot PRECOMMIT without
	// a real >2/3 local-round PREVOTE quorum.
	if _, err := s.SignVerifiedPrecommit(ctx, good, ExperimentalPhaseCertificate{}); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("verified-only signer PRECOMMITTED without real quorum: %v", err)
	}
}

func TestV3VerifiedProposalSignerCASFailureLostAckAndRestart(t *testing.T) {
	_, j, s, good, _, _, _ := testVerifiedCandidateFixture(t)
	ctx := context.Background()
	j.mu.Lock()
	j.disableCAS = true
	j.mu.Unlock()
	if _, err := s.SignVerifiedPrevote(ctx, good); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("failed CAS returned a signature: %v", err)
	}
	entry, err := j.Load(ctx, s.publicKey)
	if err != nil || entry.Revision != 1 {
		t.Fatal("failed CAS still mutated revision")
	}
	j.mu.Lock()
	j.disableCAS = false
	j.loseAck = true
	j.mu.Unlock()
	if _, err := s.SignVerifiedPrevote(ctx, good); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("lost CAS acknowledgement returned a signature: %v", err)
	}
	entry, err = j.Load(ctx, s.publicKey)
	if err != nil || entry.Revision != 2 || !entry.State.HasPrevote {
		t.Fatal("ambiguous CAS failed to burn signing intent")
	}
	j.mu.Lock()
	j.loseAck = false
	j.mu.Unlock()
	restarted, err := NewExperimentalVerifiedCandidateSigner(
		s.privateKey, j, s.network, s.epoch, s.height,
	)
	if err != nil {
		t.Fatal(err)
	}
	// A lost CAS acknowledgement burns the *entire* original round.
	// Re-signing the same target after restart would mint a second
	// genuine ML-DSA signature for a previously reserved intent.
	if _, err := restarted.SignVerifiedPrevote(ctx, good); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("same-target replay after ambiguous CAS returned a second signature: %v", err)
	}
	entry, err = j.Load(ctx, s.publicKey)
	if err != nil || entry.Revision != 2 {
		t.Fatal("same-round restart replay changed the reserved CAS revision")
	}
	// Same-round different target still forbidden after restart, even
	// if the scheduled proposer genuinely signs a different valid block.
	conflict := good
	conflict.Header.TransfersRoot[0] ^= 1
	if _, err := restarted.SignVerifiedPrevote(ctx, conflict); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("forged competing signed body accepted: %v", err)
	}
}

func TestV3VerifiedProposalSignerConcurrentIdenticalKeyConflictingCandidates(t *testing.T) {
	f, j, s, a, _, _, _ := testVerifiedCandidateFixture(t)
	// Another genuinely valid block on the same height and round:
	// different executed transfer body, computed state and proposer
	// signature. Both are legitimate candidates before voting; the
	// protected journal must not authorize both conflicting targets.
	tx, err := SignExperimentalTransfer(
		f.users[0], f.network, 7, 10, 1, 1, f.users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	b := a
	b.Transfers = []ExperimentalTransfer{tx}
	b.Header.TransfersRoot, err = ExperimentalTransfersRoot(
		f.network, 7, 10, b.Transfers,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, b.Header.StateRoot, err = ExecuteExperimentalTransfers(
		f.network, 7, 10, b.ParentAccounts, b.Transfers,
	)
	if err != nil {
		t.Fatal(err)
	}
	b.Proposal = testSignScheduledV3Proposal(t, b.Header, b.ActiveRoster, f.validatorA, 2)
	aTarget, err := VerifyPinnedExperimentalCandidateForPrevote(a)
	if err != nil {
		t.Fatal(err)
	}
	bTarget, err := VerifyPinnedExperimentalCandidateForPrevote(b)
	if err != nil || aTarget == bTarget {
		t.Fatal("competing candidates were not genuinely independently executed")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan Evidence, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			candidate := a
			if i%2 == 1 {
				candidate = b
			}
			e, err := s.SignVerifiedPrevote(context.Background(), candidate)
			if err == nil {
				results <- e
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	count := 0
	var winner [32]byte
	for v := range results {
		if count == 0 {
			winner = v.Target
		}
		if v.Target != winner || v.VerifyCryptographic(f.network, 7, PurposePrevote) != nil {
			t.Fatal("same protected ML-DSA key equivocated at same round")
		}
		count++
	}
	if count == 0 {
		t.Fatal("no independently executed valid proposer obtained any authorized prevote")
	}
	entry, err := j.Load(context.Background(), s.publicKey)
	if err != nil || entry.State.LastPrevoteTarget != winner ||
		entry.State.LastPrevoteRound != 2 {
		t.Fatal("journal and genuine signed winning value disagree")
	}
}
