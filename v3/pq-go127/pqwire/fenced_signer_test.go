package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
)

// The mock serializes CAS under a mutex and is used ONLY to test the
// application-side algorithm. It is not crash-durable, anti-rollback,
// independently authenticated, cross-host, HSM or production-capable.
type testFencedJournal struct {
	mu              sync.Mutex
	entries         map[string]ExperimentalSigningJournalEntry
	disableCAS      bool
	ackLostAfterCAS bool
	staleReadback   bool
	staleSnapshot   ExperimentalSigningJournalEntry
	loadFailures    bool
	loadCalls       int
	casCalls        int
}

var errTestCAS = errors.New("injected stale CAS / uncertain persistence")

func newTestFencedJournal() *testFencedJournal {
	return &testFencedJournal{entries: map[string]ExperimentalSigningJournalEntry{}}
}

func cloneSigningJournal(e ExperimentalSigningJournalEntry) ExperimentalSigningJournalEntry {
	out := e
	out.ValidatorPublicKey = append([]byte(nil), e.ValidatorPublicKey...)
	return out
}

func (j *testFencedJournal) provisionTrustedTestOnly(e ExperimentalSigningJournalEntry) error {
	if e.Validate() != nil {
		return ErrExperimentalFencing
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.entries[string(e.ValidatorPublicKey)]; ok {
		return ErrExperimentalFencing
	}
	j.entries[string(e.ValidatorPublicKey)] = cloneSigningJournal(e)
	return nil
}

func (j *testFencedJournal) Load(ctx context.Context, key []byte) (ExperimentalSigningJournalEntry, error) {
	if ctx.Err() != nil {
		return ExperimentalSigningJournalEntry{}, ctx.Err()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.loadCalls++
	if j.loadFailures {
		return ExperimentalSigningJournalEntry{}, errTestCAS
	}
	e, ok := j.entries[string(key)]
	if !ok {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	if j.staleReadback && j.loadCalls%2 == 0 {
		return cloneSigningJournal(j.staleSnapshot), nil
	}
	return cloneSigningJournal(e), nil
}

func (j *testFencedJournal) CompareAndSwap(
	ctx context.Context, key []byte, expectedRevision uint64,
	expectedDigest [32]byte, next ExperimentalSigningJournalEntry,
) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.casCalls++
	if j.disableCAS {
		return errTestCAS
	}
	current, ok := j.entries[string(key)]
	if !ok || current.Validate() != nil || next.Validate() != nil ||
		!bytes.Equal(current.ValidatorPublicKey, key) ||
		!bytes.Equal(next.ValidatorPublicKey, key) ||
		current.Revision != expectedRevision ||
		current.Digest != expectedDigest ||
		current.Revision == math.MaxUint64 ||
		next.Revision != current.Revision+1 ||
		next.PreviousDigest != current.Digest ||
		next.State.Network != current.State.Network ||
		next.State.Epoch != current.State.Epoch ||
		next.State.Height != current.State.Height ||
		experimentalMonotonicLockTransition(current.State, next.State) != nil {
		return errTestCAS
	}
	j.entries[string(key)] = cloneSigningJournal(next)
	if j.ackLostAfterCAS {
		return errTestCAS
	}
	return nil
}

func testFencedSigner(
	t *testing.T, key *mldsa.PrivateKey, network [32]byte, epoch, height uint64,
) (*ExperimentalFencedSigner, *testFencedJournal) {
	t.Helper()
	journal := newTestFencedJournal()
	genesis, err := NewExperimentalSigningJournalGenesis(key.PublicKey().Bytes(), network, epoch, height)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.provisionTrustedTestOnly(genesis); err != nil {
		t.Fatal(err)
	}
	signer, err := NewExperimentalFencedSigner(key, journal, network, epoch, height)
	if err != nil {
		t.Fatal(err)
	}
	return signer, journal
}

func TestV3FencedJournalCanonicalRoundTripAndTamper(t *testing.T) {
	f := testExecutedFixture(t)
	key := f.validatorA[0]
	journal, err := NewExperimentalSigningJournalGenesis(key.PublicKey().Bytes(), f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := journal.MarshalBinary()
	if err != nil || len(raw) != ExperimentalSigningJournalWireSize {
		t.Fatalf("wrong canonical ZSJ3 length: %d %v", len(raw), err)
	}
	parsed, err := ParseExperimentalSigningJournal(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(again, raw) ||
		parsed.Revision != 1 || parsed.Digest != journal.Digest ||
		!bytes.Equal(parsed.ValidatorPublicKey, key.PublicKey().Bytes()) {
		t.Fatalf("round-trip changed journal: %v", err)
	}
	mutations := [][]byte{
		nil, raw[:len(raw)-1], append(append([]byte(nil), raw...), 0xff),
		append([]byte("ZSJ2"), raw[4:]...),
	}
	for i := 0; i < len(raw); i++ {
		bad := append([]byte(nil), raw...)
		bad[i] ^= 0x80
		mutations = append(mutations, bad)
	}
	for i, bad := range mutations {
		if _, err := ParseExperimentalSigningJournal(bad); !errors.Is(err, ErrExperimentalFencing) {
			t.Fatalf("bad journal variant %d passed parsing: %v", i, err)
		}
	}
	state := journal.State
	state.HasPrevote = true
	state.LastPrevoteRound = 3
	state.LastPrevoteTarget = [32]byte{0x19}
	next, err := experimentalNextJournal(journal, state)
	if err != nil || next.Revision != 2 ||
		next.PreviousDigest != journal.Digest || next.Digest == journal.Digest {
		t.Fatalf("hash-chain monotonic update failed: %v", err)
	}
	nextRaw, err := next.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := ParseExperimentalSigningJournal(nextRaw)
	if err != nil || reloaded.Digest != next.Digest || reloaded.State != state {
		t.Fatalf("second journal revision failed canonical parse: %v", err)
	}
	wrongRevision := next
	wrongRevision.Revision = 1
	wrongRevision.Digest = experimentalJournalDigest(wrongRevision)
	if wrongRevision.Validate() == nil {
		t.Fatal("genesis revision with nonzero previous hash accepted")
	}
	corrupt := next
	corrupt.PreviousDigest = [32]byte{}
	corrupt.Digest = experimentalJournalDigest(corrupt)
	if corrupt.Validate() == nil {
		t.Fatal("non-genesis revision without previous hash accepted")
	}
	wrongSigner := journal
	wrongSigner.ValidatorPublicKey = make([]byte, 65)
	wrongSigner.Digest = experimentalJournalDigest(wrongSigner)
	if wrongSigner.Validate() == nil {
		t.Fatal("P-256 public key accepted as V3 validator journal")
	}
	repeated := next
	repeated.Revision = math.MaxUint64
	repeated.Digest = experimentalJournalDigest(repeated)
	if _, err := experimentalNextJournal(repeated, state); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatal("monotonic revision overflow was accepted")
	}
}

func TestV3FencedSignPrevotePrecommitPersistsBeforeRealSignature(t *testing.T) {
	f := testExecutedFixture(t)
	s, j := testFencedSigner(t, f.validatorA[0], f.network, 7, 10)
	ctx := context.Background()
	target, err := f.blocks[0].Signed.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	// The signer may not auto-initialize a fresh state from an empty
	// backend; otherwise deleting its record would erase signed locks.
	absent, err := NewExperimentalFencedSigner(
		f.validatorA[0], newTestFencedJournal(), f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := absent.SignPrevote(ctx, 2, target); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("absent remote high-water state initialized automatically: %v", err)
	}
	if _, err := s.SignPrecommit(ctx, testTwoPhaseProof(t, f.blocks[0].Signed.Header, f.rosterA, f.validatorA, 2).PrevoteQC, f.parent.ActiveRosterRoot, f.rosterA); err == nil {
		t.Fatal("precommit signed without local prevote reservation")
	}
	e, err := s.SignPrevote(ctx, 2, target)
	if err != nil || e.Purpose != PurposePrevote ||
		e.VerifyCryptographic(f.network, 7, PurposePrevote) != nil {
		t.Fatalf("real fenced ML-DSA PREVOTE failed: %v", err)
	}
	current, err := j.Load(ctx, e.PublicKey)
	if err != nil || current.Revision != 2 ||
		!current.State.HasPrevote || current.State.HasPrecommit {
		t.Fatalf("prevote did not reserve remote revision FIRST: %v", err)
	}
	polka := testTwoPhaseProof(t, f.blocks[0].Signed.Header, f.rosterA, f.validatorA, 2).PrevoteQC
	v, err := s.SignPrecommit(ctx, polka, f.parent.ActiveRosterRoot, f.rosterA)
	if err != nil || v.Purpose != PurposePrecommit ||
		v.VerifyCryptographic(f.network, 7, PurposePrecommit) != nil {
		t.Fatalf("real fenced ML-DSA PRECOMMIT failed: %v", err)
	}
	current, err = j.Load(ctx, e.PublicKey)
	if err != nil || current.Revision != 3 ||
		!current.State.Locked || current.State.LockedTarget != target ||
		!current.State.HasPrecommit {
		t.Fatalf("precommit lock was not remotely reserved FIRST: %v", err)
	}
	restarted, err := NewExperimentalFencedSigner(
		f.validatorA[0], j, f.network, 7, 10,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.SignPrevote(ctx, 3, [32]byte{0xfa}); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("same key after simulated signer restart escaped recorded lock: %v", err)
	}
	// Same signed block at a later round remains permitted.
	same, err := restarted.SignPrevote(ctx, 3, target)
	if err != nil || same.Purpose != PurposePrevote {
		t.Fatalf("safe same-value higher round rejected: %v", err)
	}
	polka3 := testTwoPhaseProof(t, f.blocks[0].Signed.Header, f.rosterA, f.validatorA, 3).PrevoteQC
	safe, err := restarted.SignPrecommit(ctx, polka3, f.parent.ActiveRosterRoot, f.rosterA)
	if err != nil || safe.VerifyCryptographic(f.network, 7, PurposePrecommit) != nil {
		t.Fatalf("safe repeated precommit after round3 failed: %v", err)
	}
	j.mu.Lock()
	if j.entries[string(e.PublicKey)].Revision != 5 {
		t.Fatalf("expected 1 genesis+4 reserved intents, got revision %d", j.entries[string(e.PublicKey)].Revision)
	}
	j.mu.Unlock()
}

func TestV3FencedSignerRejectsRollbackWrongIdentityAndUntrustedPolka(t *testing.T) {
	f := testExecutedFixture(t)
	s, j := testFencedSigner(t, f.validatorA[0], f.network, 7, 10)
	ctx := context.Background()
	target, _ := f.blocks[0].Signed.Header.Commitment()
	polka := testTwoPhaseProof(t, f.blocks[0].Signed.Header, f.rosterA, f.validatorA, 2).PrevoteQC
	reject := func(name string, action func() error) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			j.mu.Lock()
			baseline := cloneSigningJournal(j.entries[string(s.publicKey)])
			j.mu.Unlock()
			if err := action(); !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("unsafe attempted signature accepted: %v", err)
			}
			j.mu.Lock()
			after := cloneSigningJournal(j.entries[string(s.publicKey)])
			j.mu.Unlock()
			if baseline.Digest != after.Digest {
				t.Fatal("failed validation modified authorized high-water record")
			}
		})
	}
	reject("wrong network", func() error {
		x, err := NewExperimentalFencedSigner(f.validatorA[0], j, [32]byte{0xfa}, 7, 10)
		if err != nil {
			return err
		}
		_, err = x.SignPrevote(ctx, 2, target)
		return err
	})
	reject("wrong epoch", func() error {
		x, err := NewExperimentalFencedSigner(f.validatorA[0], j, f.network, 8, 10)
		if err != nil {
			return err
		}
		_, err = x.SignPrevote(ctx, 2, target)
		return err
	})
	reject("rollback height", func() error {
		x, err := NewExperimentalFencedSigner(f.validatorA[0], j, f.network, 7, 9)
		if err != nil {
			return err
		}
		_, err = x.SignPrevote(ctx, 2, target)
		return err
	})
	reject("untrusted roster pin", func() error {
		_, err := s.SignPrecommit(ctx, polka, [32]byte{0x55}, f.rosterA)
		return err
	})
	reject("wrong round polka", func() error {
		q := clonePhaseCert(polka)
		q.Round = 3
		_, err := s.SignPrecommit(ctx, q, f.parent.ActiveRosterRoot, f.rosterA)
		return err
	})
	reject("wrong height polka", func() error {
		q := clonePhaseCert(polka)
		q.Height++
		_, err := s.SignPrecommit(ctx, q, f.parent.ActiveRosterRoot, f.rosterA)
		return err
	})
	reject("foreign old generic vote", func() error {
		q := clonePhaseCert(polka)
		q.Phase = PurposeVote
		_, err := s.SignPrecommit(ctx, q, f.parent.ActiveRosterRoot, f.rosterA)
		return err
	})
	reject("P256 signature in prevote certificate", func() error {
		q := clonePhaseCert(polka)
		q.Signers[0].Signature = make([]byte, 64)
		_, err := s.SignPrecommit(ctx, q, f.parent.ActiveRosterRoot, f.rosterA)
		return err
	})
	reject("zero candidate block", func() error {
		_, err := s.SignPrevote(ctx, 2, [32]byte{})
		return err
	})
	reject("cancelled context", func() error {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := s.SignPrevote(ctx, 2, target)
		return err
	})
	// A monotonic journal does not automatically initialize a higher
	// height. Only an independently authenticated finalized BFT runtime
	// may move the existing stored record to the next height.
	reject("future height without checkpoint", func() error {
		x, err := NewExperimentalFencedSigner(f.validatorA[0], j, f.network, 7, 11)
		if err != nil {
			return err
		}
		_, err = x.SignPrevote(ctx, 2, target)
		return err
	})
	// Conflicting same-round vote from two independent process objects
	// (same key + backend) is rejected after the first persisted intent.
	if _, err := s.SignPrevote(ctx, 2, target); err != nil {
		t.Fatal(err)
	}
	reject("same round conflicting target", func() error {
		other, err := NewExperimentalFencedSigner(f.validatorA[0], j, f.network, 7, 10)
		if err != nil {
			return err
		}
		_, err = other.SignPrevote(ctx, 2, [32]byte{0xd5})
		return err
	})
}

func TestV3FencedSignerCASFailureUncertainAckAndStaleReadback(t *testing.T) {
	f := testExecutedFixture(t)
	ctx := context.Background()
	target, _ := f.blocks[0].Signed.Header.Commitment()
	s, j := testFencedSigner(t, f.validatorA[0], f.network, 7, 10)
	// A temporary remote journal read outage MUST fail closed; unlike
	// a fresh local in-memory lock, it must never bootstrap new state.
	j.mu.Lock()
	j.loadFailures = true
	j.mu.Unlock()
	if _, err := s.SignPrevote(ctx, 2, target); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("remote journal read outage bypassed fence: %v", err)
	}
	j.mu.Lock()
	j.loadFailures = false
	if j.entries[string(s.publicKey)].Revision != 1 {
		t.Fatal("remote read outage modified the high-water journal")
	}
	j.disableCAS = true
	j.mu.Unlock()
	if _, err := s.SignPrevote(ctx, 2, target); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("failed CAS generated ML-DSA vote: %v", err)
	}
	j.mu.Lock()
	if j.entries[string(s.publicKey)].Revision != 1 {
		t.Fatal("CAS prewrite failure advanced state")
	}
	j.disableCAS = false
	j.ackLostAfterCAS = true
	j.mu.Unlock()
	if _, err := s.SignPrevote(ctx, 2, target); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("ambiguous CAS acknowledgement generated signature: %v", err)
	}
	j.mu.Lock()
	if j.entries[string(s.publicKey)].Revision != 2 {
		t.Fatal("injected write-then-lost-ack did not advance journal")
	}
	j.ackLostAfterCAS = false
	j.mu.Unlock()
	// Recovery re-reads independently persisted same-target reservation:
	// it may reauthorize ONLY the same target under a later monotonic CAS.
	e, err := s.SignPrevote(ctx, 2, target)
	if err != nil || e.VerifyCryptographic(f.network, 7, PurposePrevote) != nil {
		t.Fatalf("retry of already safely reserved target refused: %v", err)
	}
	j.mu.Lock()
	j.staleSnapshot = cloneSigningJournal(j.entries[string(s.publicKey)])
	j.staleReadback = true
	// Next Load() is call 4? Call counters are deliberately controlled to
	// make next pre-reserve Load current and post-reserve Load stale.
	j.loadCalls = 0
	j.mu.Unlock()
	if _, err := s.SignPrevote(ctx, 3, target); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("stale readback generated ML-DSA signature: %v", err)
	}
	j.mu.Lock()
	actual := cloneSigningJournal(j.entries[string(s.publicKey)])
	j.staleReadback = false
	j.mu.Unlock()
	if actual.Revision != 4 {
		t.Fatalf("write already succeeded but readback was stale: revision %d", actual.Revision)
	}
	// Returning the actually stored value allows only same-target
	// monotonic retry. A conflict at the earlier round must not sign.
	if _, err := s.SignPrevote(ctx, 3, [32]byte{0xef}); !errors.Is(err, ErrExperimentalFencing) {
		t.Fatalf("stale readback bypassed conflicting-target journal: %v", err)
	}
}

func TestV3FencedSignerConcurrentSameKeyCannotEquivocate(t *testing.T) {
	f := testExecutedFixture(t)
	s, j := testFencedSigner(t, f.validatorA[0], f.network, 7, 10)
	const attempts = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	var succeeded atomic.Int64
	var rejected atomic.Int64
	for i := 0; i < attempts; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			other, err := NewExperimentalFencedSigner(
				f.validatorA[0], j, f.network, 7, 10,
			)
			if err != nil {
				t.Error(err)
				return
			}
			<-start
			target := [32]byte{byte(i + 1)}
			vote, err := other.SignPrevote(context.Background(), 1, target)
			if err == nil {
				if vote.Purpose != PurposePrevote || vote.Target != target ||
					vote.VerifyCryptographic(f.network, 7, PurposePrevote) != nil {
					t.Errorf("invalid signed vote from concurrently fenced signer %d", i)
				}
				succeeded.Add(1)
			} else if errors.Is(err, ErrExperimentalFencing) {
				rejected.Add(1)
			} else {
				t.Errorf("unexpected fencing error %d: %v", i, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if succeeded.Load() != 1 || rejected.Load() != attempts-1 {
		t.Fatalf("concurrent double-sign allowed: %d success, %d rejected",
			succeeded.Load(), rejected.Load())
	}
	j.mu.Lock()
	record := cloneSigningJournal(j.entries[string(s.publicKey)])
	j.mu.Unlock()
	if record.Revision != 2 || !record.State.HasPrevote ||
		record.State.LastPrevoteRound != 1 {
		t.Fatalf("concurrent CAS did not reserve exactly one intent: %+v", record.State)
	}
}

// Hash-linked records are not sufficient to prevent a forged reset:
// both the pure state machine AND the test CAS mock reject locally
// non-monotonic transitions with correct-looking revision/digest bytes.
func TestV3FencedJournalRejectsRevisionsThatEraseSigningHistory(t *testing.T) {
	f := testExecutedFixture(t)
	s, j := testFencedSigner(t, f.validatorA[0], f.network, 7, 10)
	ctx := context.Background()
	target, err := f.blocks[0].Signed.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	first, err := j.Load(ctx, s.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	prevote, err := AuthorizeExperimentalPrevoteIntent(first.State, 2, target)
	if err != nil {
		t.Fatal(err)
	}
	voteRecord, err := experimentalNextJournal(first, prevote)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.CompareAndSwap(ctx, s.publicKey, first.Revision, first.Digest, voteRecord); err != nil {
		t.Fatal(err)
	}
	if _, err := experimentalNextJournal(voteRecord, first.State); err == nil {
		t.Fatal("journal allowed replay of unsigned genesis after a signed prevote")
	}
	polka := testTwoPhaseProof(t, f.blocks[0].Signed.Header, f.rosterA, f.validatorA, 2).PrevoteQC
	locked, err := AuthorizeExperimentalPrecommitIntent(prevote, polka, f.parent.ActiveRosterRoot, f.rosterA)
	if err != nil {
		t.Fatal(err)
	}
	lockedRecord, err := experimentalNextJournal(voteRecord, locked)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.CompareAndSwap(ctx, s.publicKey, voteRecord.Revision, voteRecord.Digest, lockedRecord); err != nil {
		t.Fatal(err)
	}
	for name, nextState := range map[string]ExperimentalConservativeLock{
		"clear prevote":        first.State,
		"clear precommit lock": prevote,
		"change locked target": func() ExperimentalConservativeLock {
			x := locked
			x.LockedTarget = [32]byte{0xfa}
			return x
		}(),
		"backdate prevote round": func() ExperimentalConservativeLock {
			x := locked
			x.LastPrevoteRound = 1
			return x
		}(),
		"forge higher round alternative target": func() ExperimentalConservativeLock {
			x := locked
			x.LastPrevoteRound = 3
			x.LastPrevoteTarget = [32]byte{0xfb}
			return x
		}(),
		"remove current precommit": func() ExperimentalConservativeLock {
			x := locked
			x.HasPrecommit = false
			x.LastPrecommitRound = 0
			x.LastPrecommitTarget = [32]byte{}
			x.Locked = false
			x.LockedRound = 0
			x.LockedTarget = [32]byte{}
			return x
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := experimentalNextJournal(lockedRecord, nextState); !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("local antirollback transition accepted: %v", err)
			}
			// A malicious caller that bypasses the state transition
			// helper and recomputes a perfectly valid digest is still
			// refused by the atomic backend's transition invariants.
			forged := cloneSigningJournal(lockedRecord)
			forged.Revision++
			forged.PreviousDigest = lockedRecord.Digest
			forged.State = nextState
			forged.Digest = experimentalJournalDigest(forged)
			if err := j.CompareAndSwap(
				ctx, s.publicKey, lockedRecord.Revision,
				lockedRecord.Digest, forged,
			); err == nil {
				t.Fatal("hash-consistent malicious CAS erased recorded vote/lock")
			}
		})
	}
	current, err := j.Load(ctx, s.publicKey)
	if err != nil || current.Digest != lockedRecord.Digest || current.Revision != 3 {
		t.Fatalf("remote high-water state changed after refused resets: %v", err)
	}
}

func FuzzV3FencedJournalCanonicalWire(f *testing.F) {
	f.Add([]byte("ZSJ3"))
	f.Add([]byte("ZSJ2"))
	f.Add(make([]byte, ExperimentalSigningJournalWireSize))
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		f.Fatal(err)
	}
	e, err := NewExperimentalSigningJournalGenesis(
		key.PublicKey().Bytes(), [32]byte{0x41}, 7, 10,
	)
	if err != nil {
		f.Fatal(err)
	}
	raw, err := e.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := ParseExperimentalSigningJournal(raw)
		if err != nil {
			if !errors.Is(err, ErrExperimentalFencing) {
				t.Fatalf("unexpected hash-chain parser failure: %v", err)
			}
			return
		}
		again, err := got.MarshalBinary()
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("non-canonical accepted signing journal: %v", err)
		}
		second, err := ParseExperimentalSigningJournal(again)
		if err != nil || second.Digest != got.Digest ||
			second.State != got.State ||
			second.Revision != got.Revision {
			t.Fatal("canonical signer journal round-trip altered signed intent")
		}
	})
}
