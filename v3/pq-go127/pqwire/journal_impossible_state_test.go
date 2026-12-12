package pqwire

import (
	"context"
	"errors"
	"testing"
)

// A correct ZSJ3 digest proves only byte integrity, not that an imported
// signing state is a possible state of the conservative BFT vote machine.
// Regression: reject impossible snapshots before a new CAS or ML-DSA sign.
func TestV3JournalRejectsDigestCorrectImpossibleLockedStates(t *testing.T) {
	f := testExecutedFixture(t)
	genesis, err := NewExperimentalSigningJournalGenesis(
		f.validatorA[0].PublicKey().Bytes(), f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	target := [32]byte{0x11}
	prevote, err := AuthorizeExperimentalPrevoteIntent(genesis.State, 2, target)
	if err != nil {
		t.Fatal(err)
	}
	afterPrevote, err := experimentalNextJournal(genesis, prevote)
	if err != nil {
		t.Fatal(err)
	}
	// Source-only state-shape fixture: this is not a PREVOTE quorum proof.
	// Phase-certificate authenticity is separately checked by the signer.
	committedState := prevote
	committedState.HasPrecommit = true
	committedState.LastPrecommitRound = 2
	committedState.LastPrecommitTarget = target
	committedState.Locked = true
	committedState.LockedRound = 2
	committedState.LockedTarget = target
	committed, err := experimentalNextJournal(afterPrevote, committedState)
	if err != nil {
		t.Fatal(err)
	}
	nextRound, err := AuthorizeExperimentalPrevoteIntent(committedState, 3, target)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := experimentalNextJournal(committed, nextRound)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := valid.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseExperimentalSigningJournal(raw); err != nil || parsed.Digest != valid.Digest {
		t.Fatalf("legitimate same-target later round should roundtrip: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*ExperimentalConservativeLock)
	}{
		{
			name: "precommit in future round relative to latest prevote",
			mutate: func(s *ExperimentalConservativeLock) {
				s.LastPrecommitRound = 4
			},
		},
		{
			name: "later prevote contradicts permanent precommit lock",
			mutate: func(s *ExperimentalConservativeLock) {
				s.LastPrevoteTarget = [32]byte{0x22}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			forged := valid
			tc.mutate(&forged.State)
			// A restored snapshot can carry a consistent new digest:
			// integrity alone must not make contradictory lock state valid.
			forged.Digest = experimentalJournalDigest(forged)
			if err := forged.Validate(); !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("impossible hash-consistent ZSJ3 state accepted: %v", err)
			}
			if _, err := forged.MarshalBinary(); !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("impossible journal marshaled as valid: %v", err)
			}
			wire := append(experimentalSigningJournalPayload(forged), forged.Digest[:]...)
			if _, err := ParseExperimentalSigningJournal(wire); !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("impossible journal parsed as valid: %v", err)
			}
			if _, err := experimentalNextJournal(valid, forged.State); !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("impossible journal accepted for next reservation: %v", err)
			}
		})
	}
}

func TestV3JournalFirstRevisionNeverContainsSignedIntent(t *testing.T) {
	f := testExecutedFixture(t)
	genesis, err := NewExperimentalSigningJournalGenesis(
		f.validatorA[0].PublicKey().Bytes(), f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := genesis.Validate(); err != nil {
		t.Fatalf("empty provisioned genesis refused: %v", err)
	}
	forged := genesis
	forged.State.HasPrevote = true
	forged.State.LastPrevoteRound = 2
	forged.State.LastPrevoteTarget = [32]byte{0x31}
	forged.Digest = experimentalJournalDigest(forged)
	if err := forged.Validate(); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("first revision carried an already-signed intent: %v", err)
	}
	wire := append(experimentalSigningJournalPayload(forged), forged.Digest[:]...)
	if _, err := ParseExperimentalSigningJournal(wire); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("forged first revision accepted as provisioned genesis: %v", err)
	}
	if _, err := forged.MarshalBinary(); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("forged first revision marshaled: %v", err)
	}
	// A signer must reject an untrusted, digest-consistent snapshot before
	// asking the provider to reserve an intent or producing a signature.
	signer, backend := testFencedSigner(t, f.validatorA[0], f.network, 7, 10)
	backend.mu.Lock()
	backend.entries[string(signer.publicKey)] = forged
	backend.mu.Unlock()
	if _, err := signer.SignPrevote(context.Background(), 3, [32]byte{0x31}); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("signer accepted forged genesis intent: %v", err)
	}
	backend.mu.Lock()
	casCalls := backend.casCalls
	backend.mu.Unlock()
	if casCalls != 0 {
		t.Fatalf("forged genesis reached CAS: %d calls", casCalls)
	}
}
