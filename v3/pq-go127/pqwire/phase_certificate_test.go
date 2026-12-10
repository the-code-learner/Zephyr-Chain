package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"math"
	"sort"
	"testing"
)

func testPhaseQC(
	t *testing.T, phase Purpose, header ExperimentalBlockHeader,
	roster []Validator, keys []*mldsa.PrivateKey, round uint64, signers []int,
) ExperimentalPhaseCertificate {
	t.Helper()
	target, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	votes := make([]Evidence, 0, len(signers))
	for _, i := range signers {
		e, err := SignExperimental(
			keys[i], phase, header.Network, header.Epoch,
			header.Height, round, target,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, e)
	}
	c, err := BuildExperimentalPhaseCertificate(
		phase, header.Network, header.Epoch, header.Height,
		round, target, header.RosterRoot, roster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testTwoPhaseProof(
	t *testing.T, header ExperimentalBlockHeader,
	roster []Validator, keys []*mldsa.PrivateKey, round uint64,
) ExperimentalTwoPhaseCommit {
	t.Helper()
	return ExperimentalTwoPhaseCommit{
		PrevoteQC:   testPhaseQC(t, PurposePrevote, header, roster, keys, round, []int{0, 1, 2}),
		PrecommitQC: testPhaseQC(t, PurposePrecommit, header, roster, keys, round, []int{0, 1, 2}),
	}
}

func clonePhaseCert(c ExperimentalPhaseCertificate) ExperimentalPhaseCertificate {
	next := c
	next.Signers = append([]IndexedVote(nil), c.Signers...)
	for i := range next.Signers {
		next.Signers[i].Signature = append([]byte(nil), c.Signers[i].Signature...)
	}
	return next
}

func TestV3RealMLDSATwoPhaseQuorumsAndCanonicalWire(t *testing.T) {
	f := testExecutedFixture(t)
	h := f.blocks[0].Signed.Header
	p := testTwoPhaseProof(t, h, f.rosterA, f.validatorA, 2)
	if err := VerifyPinnedExperimentalTwoPhaseCommit(p, h, h.RosterRoot, f.rosterA); err != nil {
		t.Fatalf("genuine >2/3 separate prevote/precommit rejected: %v", err)
	}
	for name, c := range map[string]ExperimentalPhaseCertificate{
		"prevote":   p.PrevoteQC,
		"precommit": p.PrecommitQC,
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := c.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) != phaseCertificateHeaderSize+3*certificateEntrySize ||
				!bytes.Equal(raw[:4], phaseCertificateMagic[:]) {
				t.Fatal("invalid fixed-width ZPC3 framing")
			}
			parsed, err := ParseExperimentalPhaseCertificate(raw)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := parsed.MarshalBinary()
			if err != nil || !bytes.Equal(wire, raw) {
				t.Fatal("non-canonical phase wire after parse")
			}
			ph := parsed.Phase
			target, err := h.Commitment()
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyPinnedExperimentalPhaseCertificate(
				parsed, ph, h.Network, h.Epoch, h.Height, c.Round,
				target, h.RosterRoot, f.rosterA,
			); err != nil {
				t.Fatalf("parsed real ML-DSA certificate refused: %v", err)
			}
			// A ZPC3 phase certificate must never be treated as ZQC3,
			// and a ZQC3 legacy vote certificate must not parse as phase.
			if _, err := ParseVoteCertificate(raw); err == nil {
				t.Fatal("prevote/precommit certificate downgraded to ordinary ZQC3")
			}
			original := clonePhaseCert(c)
			for _, candidate := range [][]byte{
				raw[:len(raw)-1], append(append([]byte(nil), raw...), 0x55),
				append([]byte("ZQC3"), raw[4:]...),
			} {
				if _, err := ParseExperimentalPhaseCertificate(candidate); !errors.Is(err, ErrExperimentalPhase) {
					t.Fatalf("noncanonical phase wire accepted: %v", err)
				}
			}
			badTag := append([]byte(nil), raw...)
			badTag[4] = byte(PurposeVote)
			if _, err := ParseExperimentalPhaseCertificate(badTag); err == nil {
				t.Fatal("ordinary vote purpose accepted as prevote or precommit")
			}
			duplicate := clonePhaseCert(original)
			duplicate.Signers[1].Index = duplicate.Signers[0].Index
			if _, err := duplicate.MarshalBinary(); err == nil {
				t.Fatal("duplicate canonical index serialized")
			}
			reordered := clonePhaseCert(original)
			reordered.Signers[0], reordered.Signers[1] = reordered.Signers[1], reordered.Signers[0]
			if _, err := reordered.MarshalBinary(); err == nil {
				t.Fatal("out-of-order canonical indices serialized")
			}
			truncatedSig := clonePhaseCert(original)
			truncatedSig.Signers[0].Signature = truncatedSig.Signers[0].Signature[:64]
			if _, err := truncatedSig.MarshalBinary(); err == nil {
				t.Fatal("P-256 signature length serialized as ML-DSA-65")
			}
		})
	}
}

func TestV3PhaseQuorumRejectsSubstitutionForgeryInsufficientPower(t *testing.T) {
	f := testExecutedFixture(t)
	h := f.blocks[0].Signed.Header
	p := testTwoPhaseProof(t, h, f.rosterA, f.validatorA, 2)
	reject := func(name string, edit func(*ExperimentalTwoPhaseCommit, *ExperimentalBlockHeader, *[32]byte, *[]Validator)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			proof := ExperimentalTwoPhaseCommit{
				PrevoteQC:   clonePhaseCert(p.PrevoteQC),
				PrecommitQC: clonePhaseCert(p.PrecommitQC),
			}
			header := h
			root := h.RosterRoot
			roster := append([]Validator(nil), f.rosterA...)
			edit(&proof, &header, &root, &roster)
			if err := VerifyPinnedExperimentalTwoPhaseCommit(proof, header, root, roster); !errors.Is(err, ErrExperimentalPhase) {
				t.Fatalf("unsafe two-phase proof accepted: %v", err)
			}
		})
	}
	reject("one missing precommit signature 2 of 4", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Signers = p.PrecommitQC.Signers[:2]
	})
	reject("one missing prevote signature 2 of 4", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrevoteQC.Signers = p.PrevoteQC.Signers[:2]
	})
	reject("precommit QC purpose downgraded to prevote", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Phase = PurposePrevote
	})
	reject("prevote QC purpose downgraded to ordinary vote", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrevoteQC.Phase = PurposeVote
	})
	reject("signed precommit round mismatch", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Round = 3
	})
	reject("signed prevote epoch mismatch", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrevoteQC.Epoch++
	})
	reject("signed precommit network mismatch", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Network[0] ^= 1
	})
	reject("signed precommit height mismatch", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Height++
	})
	reject("signed target mismatch", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Target[0] ^= 1
	})
	reject("header state changed", func(_ *ExperimentalTwoPhaseCommit, h *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		h.StateRoot[0] ^= 1
	})
	reject("header body changed", func(_ *ExperimentalTwoPhaseCommit, h *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		h.TransfersRoot[0] ^= 1
	})
	reject("untrusted root pin changed", func(_ *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, root *[32]byte, _ *[]Validator) {
		root[0] ^= 1
	})
	reject("roster voting power changed", func(_ *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, roster *[]Validator) {
		(*roster)[0].Power++
	})
	reject("foreign committee signer index", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrevoteQC.Signers[2].Index = 99
	})
	reject("duplicate signer index", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Signers[1].Index = p.PrecommitQC.Signers[0].Index
	})
	reject("corrupted precommit signature", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrecommitQC.Signers[0].Signature[0] ^= 1
	})
	reject("P256 ECDSA signature substituted", func(p *ExperimentalTwoPhaseCommit, _ *ExperimentalBlockHeader, _ *[32]byte, _ *[]Validator) {
		p.PrevoteQC.Signers[0].Signature = make([]byte, 64)
	})
	// A genuine PREVOTE signature over an identical block hash cannot
	// be counted as a PRECOMMIT, even if it is an authorized committee key.
	target, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	rawPrevote, err := SignExperimental(
		f.validatorA[0], PurposePrevote, h.Network, h.Epoch,
		h.Height, 2, target,
	)
	if err != nil {
		t.Fatal(err)
	}
	fake := p
	fake.PrecommitQC = clonePhaseCert(p.PrecommitQC)
	for i, v := range f.rosterA {
		if bytes.Equal(v.PublicKey, rawPrevote.PublicKey) {
			// IndexedVote indices are sorted by public key, not caller order.
			for j, signer := range fake.PrecommitQC.Signers {
				ordered := append([]Validator(nil), f.rosterA...)
				// find selected signer by ordered key without needing a
				// client-trusted index from the hostile wire.
				sortValidatorsForTest(ordered)
				if int(signer.Index) < len(ordered) &&
					bytes.Equal(ordered[signer.Index].PublicKey, v.PublicKey) {
					fake.PrecommitQC.Signers[j].Signature = rawPrevote.Signature
					break
				}
			}
			_ = i
			break
		}
	}
	if err := VerifyPinnedExperimentalTwoPhaseCommit(fake, h, h.RosterRoot, f.rosterA); err == nil {
		t.Fatal("genuine prevote signature reused as precommit with same target")
	}
	// The phase builder also refuses to turn real old generic PurposeVote
	// signatures into a phase-specific PRECOMMIT quorum.
	vote := f.blocks[0].Signed.VoteQC
	voteBytes, err := vote.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseExperimentalPhaseCertificate(voteBytes); err == nil {
		t.Fatal("ZQC3 vote proof parsed as domain-isolated PRECOMMIT")
	}
}

func sortValidatorsForTest(v []Validator) {
	sort.Slice(v, func(i, j int) bool {
		return bytes.Compare(v[i].PublicKey, v[j].PublicKey) < 0
	})
}

func TestV3ConservativeLockRefusesDoubleSignsAndFalseUnlock(t *testing.T) {
	f := testExecutedFixture(t)
	h := f.blocks[0].Signed.Header
	target, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	p := testTwoPhaseProof(t, h, f.rosterA, f.validatorA, 2)
	initial, err := NewExperimentalConservativeLock(f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AuthorizeExperimentalPrecommitIntent(initial, p.PrevoteQC, h.RosterRoot, f.rosterA); err == nil {
		t.Fatal("precommit allowed before local prevote intent")
	}
	prevoted, err := AuthorizeExperimentalPrevoteIntent(initial, 2, target)
	if err != nil {
		t.Fatal(err)
	}
	if prevoted.HasPrecommit || prevoted.Locked {
		t.Fatal("prevote alone acquired lock or committed")
	}
	// An authentic 2/4 prevote certificate is NOT enough for a precommit.
	insufficient := clonePhaseCert(p.PrevoteQC)
	insufficient.Signers = insufficient.Signers[:2]
	if _, err := AuthorizeExperimentalPrecommitIntent(prevoted, insufficient, h.RosterRoot, f.rosterA); err == nil {
		t.Fatal("2/4 prevotes authorized a precommit")
	}
	if _, err := AuthorizeExperimentalPrecommitIntent(prevoted, p.PrecommitQC, h.RosterRoot, f.rosterA); err == nil {
		t.Fatal("precommit QC substituted for prerequisite prevote QC")
	}
	locked, err := AuthorizeExperimentalPrecommitIntent(prevoted, p.PrevoteQC, h.RosterRoot, f.rosterA)
	if err != nil {
		t.Fatal(err)
	}
	if !locked.Locked || !locked.HasPrecommit || locked.LockedTarget != target ||
		locked.LockedRound != 2 || locked.LastPrecommitRound != 2 {
		t.Fatalf("unexpected conservative locked state: %+v", locked)
	}
	if again, err := AuthorizeExperimentalPrecommitIntent(locked, p.PrevoteQC, h.RosterRoot, f.rosterA); err != nil || again != locked {
		t.Fatalf("idempotent same-round/same-target lock rejected: %v", err)
	}
	for name, attempt := range map[string]func() error{
		"conflicting same-round prevote": func() error {
			_, err := AuthorizeExperimentalPrevoteIntent(locked, 2, [32]byte{0xff})
			return err
		},
		"conflicting later-round prevote": func() error {
			_, err := AuthorizeExperimentalPrevoteIntent(locked, 3, [32]byte{0xff})
			return err
		},
		"rollback older prevote round": func() error {
			_, err := AuthorizeExperimentalPrevoteIntent(locked, 1, target)
			return err
		},
		"wrong externally pinned committee root": func() error {
			_, err := AuthorizeExperimentalPrecommitIntent(prevoted, p.PrevoteQC, [32]byte{2}, f.rosterA)
			return err
		},
		"wrong client epoch": func() error {
			old := prevoted
			old.Epoch++
			_, err := AuthorizeExperimentalPrecommitIntent(old, p.PrevoteQC, h.RosterRoot, f.rosterA)
			return err
		},
		"corrupt lock target": func() error {
			old := locked
			old.LockedTarget = [32]byte{}
			_, err := AuthorizeExperimentalPrevoteIntent(old, 3, target)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := attempt(); !errors.Is(err, ErrExperimentalLock) {
				t.Fatalf("unsafe signing intent was authorized: %v", err)
			}
		})
	}
	// A later-round PREVOTE of the SAME locked block can still be signed;
	// a fresh >2/3 same-round prevote QC then justifies another precommit.
	round3, err := AuthorizeExperimentalPrevoteIntent(locked, 3, target)
	if err != nil {
		t.Fatal(err)
	}
	p3 := testTwoPhaseProof(t, h, f.rosterA, f.validatorA, 3)
	next, err := AuthorizeExperimentalPrecommitIntent(round3, p3.PrevoteQC, h.RosterRoot, f.rosterA)
	if err != nil || !next.Locked || next.LockedTarget != target || next.LastPrecommitRound != 3 {
		t.Fatalf("safe same-value higher round was not authorized: %v", err)
	}
	// A new height requires a matching independently authenticated
	// finalizedTip: the helper itself does not prove that tip.
	if _, err := AdvanceExperimentalConservativeHeight(locked, f.tip, 11); err == nil {
		t.Fatal("wrong finalized tip height advanced lock")
	}
	claimedFinal := ExperimentalCheckpoint{
		Network: f.network, Height: 10, BlockHash: target,
		ActiveEpoch: 8, ActiveRosterRoot: f.blocks[0].Signed.Transition.ToRoot,
	}
	if _, err := AdvanceExperimentalConservativeHeight(locked, claimedFinal, 10); err == nil {
		t.Fatal("height rollback accepted")
	}
	if _, err := AdvanceExperimentalConservativeHeight(locked, claimedFinal, 0); err == nil {
		t.Fatal("height-zero rollback accepted")
	}
	advanced, err := AdvanceExperimentalConservativeHeight(locked, claimedFinal, 11)
	if err != nil || advanced.Height != 11 || advanced.Epoch != 8 || advanced.Locked {
		t.Fatalf("externally asserted next-height initialization refused: %v", err)
	}
	// A new in-memory lock can be fabricated by any malicious operator.
	// This is explicitly why EXTERNAL nonrollbackable state remains P0.
	memoryReset, _ := NewExperimentalConservativeLock(f.network, 7, 10)
	if memoryReset.Locked {
		t.Fatal("unexpected persistent lock; this helper does not fence any signer")
	}
	if _, err := NewExperimentalConservativeLock([32]byte{}, 7, 10); err == nil {
		t.Fatal("zero network accepted")
	}
	if _, err := NewExperimentalConservativeLock(f.network, 7, 0); err == nil {
		t.Fatal("zero height accepted")
	}
	if _, err := AuthorizeExperimentalPrevoteIntent(initial, math.MaxUint64, [32]byte{}); err == nil {
		t.Fatal("zero block hash accepted")
	}
}
