package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

var ErrExperimentalFencing = errors.New("unverified or non-atomic experimental validator signing journal")

const (
	experimentalSigningJournalDomain = "zephyr/v3/experimental/fenced-signing-journal/1"
	signingJournalPayloadSize        = 4 + PublicKeySize + 8 + 32 +
		32 + 8 + 8 + 1 + 8 + 32 + 1 + 8 + 32 + 1 + 8 + 32
	ExperimentalSigningJournalWireSize = signingJournalPayloadSize + 32
)

var signingJournalMagic = [4]byte{'Z', 'S', 'J', '3'}

// ExperimentalSigningJournalEntry is a fixed-width, versioned,
// hash-chained *SOURCE-ONLY* pre-sign intent record. A hash chain is NOT
// anti-rollback storage: an attacker restoring old bytes also restores
// their valid digest. Only an independently authenticated, globally
// monotonic remote CAS/fencing service can enforce the revision floor.
//
// Entries bind the FULL ML-DSA-65 validator key, every consensus domain,
// all local vote/precommit locks, and the previous revision digest.
type ExperimentalSigningJournalEntry struct {
	ValidatorPublicKey []byte
	Revision           uint64
	PreviousDigest     [32]byte
	State              ExperimentalConservativeLock
	Digest             [32]byte
}

// experimentalSigningJournalPayload is fully canonical, fixed-width, and
// domain-separated. This format is experimental and not backward compatible
// with any V2 persistent state or previous V3 prototype.
func experimentalSigningJournalPayload(e ExperimentalSigningJournalEntry) []byte {
	out := make([]byte, 0, signingJournalPayloadSize)
	out = append(out, signingJournalMagic[:]...)
	out = append(out, e.ValidatorPublicKey...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], e.Revision)
	out = append(out, n[:]...)
	out = append(out, e.PreviousDigest[:]...)
	out = append(out, e.State.Network[:]...)
	binary.BigEndian.PutUint64(n[:], e.State.Epoch)
	out = append(out, n[:]...)
	binary.BigEndian.PutUint64(n[:], e.State.Height)
	out = append(out, n[:]...)
	if e.State.HasPrevote {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	binary.BigEndian.PutUint64(n[:], e.State.LastPrevoteRound)
	out = append(out, n[:]...)
	out = append(out, e.State.LastPrevoteTarget[:]...)
	if e.State.HasPrecommit {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	binary.BigEndian.PutUint64(n[:], e.State.LastPrecommitRound)
	out = append(out, n[:]...)
	out = append(out, e.State.LastPrecommitTarget[:]...)
	if e.State.Locked {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	binary.BigEndian.PutUint64(n[:], e.State.LockedRound)
	out = append(out, n[:]...)
	out = append(out, e.State.LockedTarget[:]...)
	return out
}

func experimentalJournalDigest(e ExperimentalSigningJournalEntry) [32]byte {
	payload := experimentalSigningJournalPayload(e)
	h := sha256.New()
	h.Write([]byte(experimentalSigningJournalDomain))
	h.Write([]byte{0})
	h.Write(payload)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (e ExperimentalSigningJournalEntry) Validate() error {
	if e.Revision == 0 || len(e.ValidatorPublicKey) != PublicKeySize ||
		e.State.validateShape() != nil ||
		// Revision one is *only* the untouched provisioned genesis entry.
		// It must never carry an already-signed intent: otherwise a restored
		// synthetic "genesis" snapshot could masquerade as prior custody.
		(e.Revision == 1 && (e.PreviousDigest != ([32]byte{}) ||
			e.State.HasPrevote || e.State.HasPrecommit || e.State.Locked)) ||
		(e.Revision > 1 && e.PreviousDigest == ([32]byte{})) {
		return ErrExperimentalFencing
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), e.ValidatorPublicKey); err != nil {
		return ErrExperimentalFencing
	}
	if experimentalJournalDigest(e) != e.Digest {
		return ErrExperimentalFencing
	}
	return nil
}

// NewExperimentalSigningJournalGenesis constructs a proposed first state.
// This is NOT a durable provisioning operation. A trusted operator MUST
// provision it into an independently protected monotonic backend exactly
// once, reject later reset/re-initialization, and independently pin its
// identity, network, epoch, height, and revision floor.
func NewExperimentalSigningJournalGenesis(
	validatorPublicKey []byte, network [32]byte, epoch, height uint64,
) (ExperimentalSigningJournalEntry, error) {
	state, err := NewExperimentalConservativeLock(network, epoch, height)
	if err != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	e := ExperimentalSigningJournalEntry{
		ValidatorPublicKey: append([]byte(nil), validatorPublicKey...),
		Revision:           1, State: state,
	}
	e.Digest = experimentalJournalDigest(e)
	if err := e.Validate(); err != nil {
		return ExperimentalSigningJournalEntry{}, err
	}
	return e, nil
}

// MarshalBinary produces a strict, hash-verified ZSJ3 record including
// the complete full-size ML-DSA public key and all lock fields.
func (e ExperimentalSigningJournalEntry) MarshalBinary() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	raw := experimentalSigningJournalPayload(e)
	raw = append(raw, e.Digest[:]...)
	return raw, nil
}

// ParseExperimentalSigningJournal rejects wrong magic, length, flags,
// malformed ML-DSA public keys, invalid lock shape and modified digest.
func ParseExperimentalSigningJournal(raw []byte) (ExperimentalSigningJournalEntry, error) {
	if len(raw) != ExperimentalSigningJournalWireSize ||
		!bytes.Equal(raw[:4], signingJournalMagic[:]) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	e := ExperimentalSigningJournalEntry{}
	index := 4
	e.ValidatorPublicKey = append([]byte(nil), raw[index:index+PublicKeySize]...)
	index += PublicKeySize
	e.Revision = binary.BigEndian.Uint64(raw[index : index+8])
	index += 8
	copy(e.PreviousDigest[:], raw[index:index+32])
	index += 32
	copy(e.State.Network[:], raw[index:index+32])
	index += 32
	e.State.Epoch = binary.BigEndian.Uint64(raw[index : index+8])
	index += 8
	e.State.Height = binary.BigEndian.Uint64(raw[index : index+8])
	index += 8
	for field := 0; field < 3; field++ {
		flag := raw[index]
		if flag > 1 {
			return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
		}
		index++
		r := binary.BigEndian.Uint64(raw[index : index+8])
		index += 8
		var target [32]byte
		copy(target[:], raw[index:index+32])
		index += 32
		switch field {
		case 0:
			e.State.HasPrevote = flag == 1
			e.State.LastPrevoteRound = r
			e.State.LastPrevoteTarget = target
		case 1:
			e.State.HasPrecommit = flag == 1
			e.State.LastPrecommitRound = r
			e.State.LastPrecommitTarget = target
		case 2:
			e.State.Locked = flag == 1
			e.State.LockedRound = r
			e.State.LockedTarget = target
		}
	}
	copy(e.Digest[:], raw[index:index+32])
	if err := e.Validate(); err != nil {
		return ExperimentalSigningJournalEntry{}, err
	}
	return e, nil
}

// experimentalMonotonicLockTransition additionally rejects any local
// journal rollback or silent lock clearing even if somebody presents a
// syntactically valid newly hash-chained record. This guard checks the
// transition shape; real authorization of a PRECOMMIT's prevote quorum
// remains the protected signer's responsibility and requires external
// authenticated committee trust.
func experimentalMonotonicLockTransition(
	current, next ExperimentalConservativeLock,
) error {
	if current.validateShape() != nil || next.validateShape() != nil ||
		current.Network != next.Network || current.Epoch != next.Epoch ||
		current.Height != next.Height {
		return ErrExperimentalFencing
	}
	if current.HasPrevote &&
		(!next.HasPrevote || next.LastPrevoteRound < current.LastPrevoteRound ||
			(next.LastPrevoteRound == current.LastPrevoteRound &&
				next.LastPrevoteTarget != current.LastPrevoteTarget)) {
		return ErrExperimentalFencing
	}
	if current.HasPrecommit &&
		(!next.HasPrecommit || next.LastPrecommitRound < current.LastPrecommitRound ||
			next.LastPrecommitTarget != current.LastPrecommitTarget) {
		return ErrExperimentalFencing
	}
	if current.Locked &&
		(!next.Locked || next.LockedRound != current.LockedRound ||
			next.LockedTarget != current.LockedTarget ||
			(next.HasPrevote && next.LastPrevoteTarget != current.LockedTarget)) {
		return ErrExperimentalFencing
	}
	// The first precommit must have an existing same-round, same-target
	// local prevote; the lock's target and acquisition round are frozen.
	if !current.HasPrecommit && next.HasPrecommit {
		if !current.HasPrevote || !next.Locked ||
			next.LastPrevoteRound != current.LastPrevoteRound ||
			next.LastPrevoteTarget != current.LastPrevoteTarget ||
			next.LockedRound != next.LastPrecommitRound ||
			next.LastPrecommitRound != current.LastPrevoteRound ||
			next.LastPrecommitTarget != current.LastPrevoteTarget ||
			next.LockedTarget != current.LastPrevoteTarget {
			return ErrExperimentalFencing
		}
	}
	// A later-round precommit must still match the latest local
	// prevote at exactly that round, not an earlier vote or proposal.
	if next.HasPrecommit &&
		(next.LastPrecommitRound > next.LastPrevoteRound ||
			(next.LastPrecommitRound == next.LastPrevoteRound &&
				next.LastPrecommitTarget != next.LastPrevoteTarget)) {
		return ErrExperimentalFencing
	}
	return nil
}

func experimentalNextJournal(
	current ExperimentalSigningJournalEntry, nextState ExperimentalConservativeLock,
) (ExperimentalSigningJournalEntry, error) {
	if current.Validate() != nil ||
		experimentalMonotonicLockTransition(current.State, nextState) != nil ||
		current.Revision == math.MaxUint64 ||
		nextState.Network != current.State.Network ||
		nextState.Epoch != current.State.Epoch ||
		nextState.Height != current.State.Height {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	next := ExperimentalSigningJournalEntry{
		ValidatorPublicKey: append([]byte(nil), current.ValidatorPublicKey...),
		Revision:           current.Revision + 1,
		PreviousDigest:     current.Digest,
		State:              nextState,
	}
	next.Digest = experimentalJournalDigest(next)
	if err := next.Validate(); err != nil {
		return ExperimentalSigningJournalEntry{}, err
	}
	return next, nil
}

// ExperimentalMonotonicJournal is a HIGH-TRUST remote backend contract,
// NOT a provided implementation. All validators/hosts sharing one
// signing identity MUST use the same authoritative linearizable service.
//
// REQUIRED provider semantics:
//   - Load is linearizable; no cached, stale or restored revision;
//   - CompareAndSwap durably records the NEXT complete bytes before
//     returning success (including sync/fencing on every replica);
//   - exactly one CAS wins for a given expected (revision, digest);
//   - monotonic high-water revision survives backup restore, failover,
//     crashes, concurrent clients, regions, cloned instances and key rotation;
//   - no caller may erase/reinitialize a provisioned validator identity;
//   - authenticated operator/key identity, nonce-safe provisioning,
//     independent revision floor and anti-rollback custody are external.
//
// A mutex-based mock satisfies thread serialization only and is NOT an
// acceptable real backend. An ordinary local file/WAL with fsync is also
// insufficient to defeat VM snapshot rollbacks or multi-host writers.
type ExperimentalMonotonicJournal interface {
	Load(ctx context.Context, validatorPublicKey []byte) (ExperimentalSigningJournalEntry, error)
	CompareAndSwap(
		ctx context.Context,
		validatorPublicKey []byte,
		expectedRevision uint64,
		expectedDigest [32]byte,
		next ExperimentalSigningJournalEntry,
	) error
}

// ExperimentalFencedSigner is an OFFLINE laboratory adapter which
// reserves every PREVOTE/PRECOMMIT intent in the external journal,
// confirms a linearizable readback, and only THEN calls real ML-DSA-65
// signing. Its software private key is NOT HSM-sealed: callers who can
// access a copy may bypass it. Production signing must move this entire
// operation into a protected backend with exclusive key custody.
type ExperimentalFencedSigner struct {
	privateKey *mldsa.PrivateKey
	publicKey  []byte
	journal    ExperimentalMonotonicJournal
	network    [32]byte
	epoch      uint64
	height     uint64
}

// NewExperimentalFencedSigner never initializes an empty or rolled-back
// journal: its provisioned validator entry MUST already exist remotely.
func NewExperimentalFencedSigner(
	privateKey *mldsa.PrivateKey,
	journal ExperimentalMonotonicJournal,
	network [32]byte, epoch, height uint64,
) (*ExperimentalFencedSigner, error) {
	if privateKey == nil || journal == nil || network == ([32]byte{}) || height == 0 {
		return nil, ErrExperimentalFencing
	}
	key := privateKey.PublicKey().Bytes()
	if len(key) != PublicKeySize {
		return nil, ErrExperimentalFencing
	}
	return &ExperimentalFencedSigner{
		privateKey: privateKey,
		publicKey:  append([]byte(nil), key...),
		journal:    journal, network: network, epoch: epoch, height: height,
	}, nil
}

func (s *ExperimentalFencedSigner) reserve(
	ctx context.Context, phase Purpose, round uint64, target [32]byte,
	prevotes *ExperimentalPhaseCertificate, expectedRoot [32]byte, roster []Validator,
) error {
	if s == nil || s.privateKey == nil || s.journal == nil ||
		ctx == nil || ctx.Err() != nil || target == ([32]byte{}) ||
		(phase != PurposePrevote && phase != PurposePrecommit) {
		return ErrExperimentalFencing
	}
	// Fail-closed: a journal read error or missing record cannot cause
	// NewExperimentalSigningJournalGenesis to be called automatically.
	current, err := s.journal.Load(ctx, append([]byte(nil), s.publicKey...))
	if err != nil || current.Validate() != nil ||
		!bytes.Equal(current.ValidatorPublicKey, s.publicKey) ||
		current.State.Network != s.network || current.State.Epoch != s.epoch ||
		current.State.Height != s.height {
		return ErrExperimentalFencing
	}
	var nextState ExperimentalConservativeLock
	switch phase {
	case PurposePrevote:
		if prevotes != nil {
			return ErrExperimentalFencing
		}
		nextState, err = AuthorizeExperimentalPrevoteIntent(current.State, round, target)
	case PurposePrecommit:
		if prevotes == nil || prevotes.Phase != PurposePrevote ||
			prevotes.Round != round || prevotes.Target != target {
			return ErrExperimentalFencing
		}
		nextState, err = AuthorizeExperimentalPrecommitIntent(
			current.State, *prevotes, expectedRoot, roster,
		)
	}
	if err != nil {
		return ErrExperimentalFencing
	}
	next, err := experimentalNextJournal(current, nextState)
	if err != nil {
		return ErrExperimentalFencing
	}
	// Exactly one competing signer can reserve the next revision.
	// NO SIGNATURE is generated before a successful durable CAS.
	if err := s.journal.CompareAndSwap(
		ctx, append([]byte(nil), s.publicKey...),
		current.Revision, current.Digest, next,
	); err != nil {
		return fmt.Errorf("%w: atomic signing intent refused: %v", ErrExperimentalFencing, err)
	}
	// An ambiguous CAS acknowledgement and a failed/stale readback are
	// both fail-closed. Remote backend MUST provide linearizable reads.
	if ctx.Err() != nil {
		return ErrExperimentalFencing
	}
	confirmed, err := s.journal.Load(ctx, append([]byte(nil), s.publicKey...))
	if err != nil || confirmed.Validate() != nil ||
		confirmed.Revision != next.Revision || confirmed.Digest != next.Digest ||
		confirmed.State != next.State ||
		!bytes.Equal(confirmed.ValidatorPublicKey, s.publicKey) {
		return ErrExperimentalFencing
	}
	return nil
}

func (s *ExperimentalFencedSigner) sign(ctx context.Context, phase Purpose, round uint64, target [32]byte, prevotes *ExperimentalPhaseCertificate, root [32]byte, roster []Validator) (Evidence, error) {
	if err := s.reserve(ctx, phase, round, target, prevotes, root, roster); err != nil {
		return Evidence{}, err
	}
	if ctx.Err() != nil {
		return Evidence{}, ErrExperimentalFencing
	}
	// Still experimental: the software key is not protected from bypass.
	e, err := SignExperimental(s.privateKey, phase, s.network, s.epoch, s.height, round, target)
	if err != nil {
		return Evidence{}, ErrExperimentalFencing
	}
	if !bytes.Equal(e.PublicKey, s.publicKey) ||
		e.VerifyCryptographic(s.network, s.epoch, phase) != nil {
		return Evidence{}, ErrExperimentalFencing
	}
	return e, nil
}

func (s *ExperimentalFencedSigner) SignPrevote(
	ctx context.Context, round uint64, target [32]byte,
) (Evidence, error) {
	return s.sign(ctx, PurposePrevote, round, target, nil, [32]byte{}, nil)
}

// SignPrecommit requires the exact local matching PREVOTE intent and a
// genuine independently pinned >2/3 PREVOTE quorum. The NEXT lock is
// durably reserved (subject to the external provider contract) BEFORE
// the real ML-DSA-65 PRECOMMIT signature is generated.
func (s *ExperimentalFencedSigner) SignPrecommit(
	ctx context.Context, prevotes ExperimentalPhaseCertificate,
	expectedRoot [32]byte, roster []Validator,
) (Evidence, error) {
	return s.sign(ctx, PurposePrecommit, prevotes.Round, prevotes.Target, &prevotes, expectedRoot, roster)
}
