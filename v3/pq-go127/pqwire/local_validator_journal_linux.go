//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
)

const (
	localValidatorState = "validator.zsj3"
	localValidatorLock  = "validator.lock"
)

// ExperimentalLocalValidatorJournal is a SINGLE HOST research backend.
// It is NOT the globally monotonic backend required by the production
// ExperimentalMonotonicJournal contract. The directory/parents and OS
// must be trusted, local, exclusively controlled, and never restored
// or cloned with a live key. The externally supplied exact opening
// record must be authenticated independently of this mutable directory.
// No automatic recovery from an uncertain commit or missing record.
type ExperimentalLocalValidatorJournal struct {
	dir      string
	expected ExperimentalSigningJournalEntry
	consumed atomic.Bool
}

// OpenExperimentalLocalValidatorJournal checks the independently retained
// exact record before allowing any operation. The handle is intentionally
// one revision only: it returns the confirmed successor with the vote.
// It is consumed before attempting a durable write, even on failure.
// Never copy the handle by value. To continue signing, open a new handle with the
// independently retained successor. A stale handle cannot follow a newer
// record or silently adopt a restored revision. No signing key is stored.
func OpenExperimentalLocalValidatorJournal(dir string, expected ExperimentalSigningJournalEntry) (*ExperimentalLocalValidatorJournal, error) {
	if expected.Validate() != nil {
		return nil, ErrExperimentalFencing
	}
	j := &ExperimentalLocalValidatorJournal{dir: dir, expected: expected}
	j.expected.ValidatorPublicKey = append([]byte(nil), expected.ValidatorPublicKey...)
	if _, err := j.Load(context.Background(), expected.ValidatorPublicKey); err != nil {
		return nil, err
	}
	return j, nil
}

// Dedicated stable inode, nonblocking exclusive lock. Never remove this
// file while any handle could be alive. No hostile same-UID writer,
// hard-link alias, directory rename, NFS, or privileged restore defense.
func withLocalValidatorLock(dir string, run func() error) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return ErrExperimentalFencing
	}
	f, err := os.OpenFile(filepath.Join(dir, localValidatorLock), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return ErrExperimentalFencing
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0o600 {
		return ErrExperimentalFencing
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ErrExperimentalFencing
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return run()
}

func readLocalValidatorJournal(dir string) (ExperimentalSigningJournalEntry, error) {
	if !absentValidatorRecord(dir, anchoredValidatorState) || !absentValidatorRecord(dir, anchoredFloorState) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	f, err := os.OpenFile(filepath.Join(dir, localValidatorState), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0o600 ||
		stat.Size() != ExperimentalSigningJournalWireSize {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	raw, err := io.ReadAll(io.LimitReader(f, ExperimentalSigningJournalWireSize+1))
	if err != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	return ParseExperimentalSigningJournal(raw)
}

func equalLocalValidatorJournal(a, b ExperimentalSigningJournalEntry) bool {
	return a.Revision == b.Revision && a.Digest == b.Digest &&
		a.PreviousDigest == b.PreviousDigest && a.State == b.State &&
		bytes.Equal(a.ValidatorPublicKey, b.ValidatorPublicKey)
}

// Must hold the stable lock. Rename may have succeeded even if a later
// fsync or readback fails. Never retry by restoring the old record.
func writeLocalValidatorJournal(dir string, entry ExperimentalSigningJournalEntry) error {
	if !absentValidatorRecord(dir, anchoredValidatorState) || !absentValidatorRecord(dir, anchoredFloorState) {
		return ErrExperimentalFencing
	}
	raw, err := entry.MarshalBinary()
	if err != nil {
		return ErrExperimentalFencing
	}
	f, err := os.CreateTemp(dir, ".validator-*")
	if err != nil {
		return ErrExperimentalFencing
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if n, err := f.Write(raw); err != nil || n != len(raw) || f.Sync() != nil || f.Close() != nil {
		return ErrExperimentalFencing
	}
	if os.Rename(f.Name(), filepath.Join(dir, localValidatorState)) != nil {
		return ErrExperimentalFencing
	}
	parent, err := os.Open(dir)
	if err != nil {
		return ErrExperimentalFencing
	}
	defer parent.Close()
	if parent.Sync() != nil {
		return ErrExperimentalFencing
	}
	confirmed, err := readLocalValidatorJournal(dir)
	if err != nil || !equalLocalValidatorJournal(confirmed, entry) {
		return ErrExperimentalFencing
	}
	return nil
}

// Explicit initial provisioning. Never called by the signer or Load.
// The caller must independently authorize genesis for a fresh identity;
// deleting the directory is NOT a valid recovery or key reuse strategy.
func ProvisionExperimentalLocalValidatorJournal(dir string, initial ExperimentalSigningJournalEntry) error {
	if initial.Revision != 1 || initial.Validate() != nil {
		return ErrExperimentalFencing
	}
	return withLocalValidatorLock(dir, func() error {
		if _, err := os.Lstat(filepath.Join(dir, localValidatorState)); !os.IsNotExist(err) {
			return ErrExperimentalFencing
		}
		return writeLocalValidatorJournal(dir, initial)
	})
}

// Load allows exactly the opening record before the handle is consumed.
// A successor is returned by signing, not by accepting arbitrary disk bytes.
func (j *ExperimentalLocalValidatorJournal) Load(ctx context.Context, key []byte) (ExperimentalSigningJournalEntry, error) {
	fail := func() (ExperimentalSigningJournalEntry, error) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalFencing
	}
	if j == nil || j.consumed.Load() || ctx == nil || ctx.Err() != nil || !bytes.Equal(key, j.expected.ValidatorPublicKey) {
		return fail()
	}
	var out ExperimentalSigningJournalEntry
	err := withLocalValidatorLock(j.dir, func() error {
		current, err := readLocalValidatorJournal(j.dir)
		if ctx.Err() != nil || err != nil || !equalLocalValidatorJournal(current, j.expected) {
			return ErrExperimentalFencing
		}
		out = current
		return nil
	})
	if err != nil {
		return fail()
	}
	return out, nil
}

// reserveLocalValidatorIntent performs the same conservative authorization
// as the abstract fenced signer, but keeps lock, exact old-floor check,
// durable successor write and signature in one local critical section.
// Return the successor only with a verified signature. An ambiguous
// failure consumes no authorization to retry; inspect independent state.
func (j *ExperimentalLocalValidatorJournal) reserveLocalValidatorIntent(
	ctx context.Context, key *mldsa.PrivateKey, phase Purpose, round uint64, target [32]byte,
	prevotes *ExperimentalPhaseCertificate, root [32]byte, roster []Validator,
) (ExperimentalSigningJournalEntry, Evidence, error) {
	fail := func() (ExperimentalSigningJournalEntry, Evidence, error) {
		return ExperimentalSigningJournalEntry{}, Evidence{}, ErrExperimentalFencing
	}
	if j == nil || j.consumed.Load() || ctx == nil || ctx.Err() != nil || key == nil ||
		!bytes.Equal(key.PublicKey().Bytes(), j.expected.ValidatorPublicKey) || target == ([32]byte{}) {
		return fail()
	}
	var out ExperimentalSigningJournalEntry
	var vote Evidence
	err := withLocalValidatorLock(j.dir, func() error {
		current, err := readLocalValidatorJournal(j.dir)
		if ctx.Err() != nil || err != nil || !equalLocalValidatorJournal(current, j.expected) {
			return ErrExperimentalFencing
		}
		var state ExperimentalConservativeLock
		switch phase {
		case PurposePrevote:
			if prevotes != nil {
				return ErrExperimentalFencing
			}
			state, err = AuthorizeExperimentalPrevoteIntent(current.State, round, target)
		case PurposePrecommit:
			if prevotes == nil || prevotes.Phase != PurposePrevote || prevotes.Round != round || prevotes.Target != target {
				return ErrExperimentalFencing
			}
			state, err = AuthorizeExperimentalPrecommitIntent(current.State, *prevotes, root, roster)
		default:
			return ErrExperimentalFencing
		}
		if err != nil {
			return ErrExperimentalFencing
		}
		next, err := experimentalNextJournal(current, state)
		if err != nil || ctx.Err() != nil || !j.consumed.CompareAndSwap(false, true) ||
			writeLocalValidatorJournal(j.dir, next) != nil || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		e, err := SignExperimental(key, phase, state.Network, state.Epoch, state.Height, round, target)
		if err != nil || e.VerifyCryptographic(state.Network, state.Epoch, phase) != nil ||
			!bytes.Equal(e.PublicKey, current.ValidatorPublicKey) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		out, vote = next, e
		return nil
	})
	if err != nil {
		return fail()
	}
	return out, vote, nil
}

// SignPrevote reserves the exact next revision before releasing a real
// signature. The caller must retain the returned floor independently
// BEFORE publishing the vote or opening the next handle. This backend
// does not provide external retention, key sealing or cross-host fencing.
func (j *ExperimentalLocalValidatorJournal) SignPrevote(ctx context.Context, key *mldsa.PrivateKey, round uint64, target [32]byte) (ExperimentalSigningJournalEntry, Evidence, error) {
	return j.reserveLocalValidatorIntent(ctx, key, PurposePrevote, round, target, nil, [32]byte{}, nil)
}

// SignPrecommit requires the genuine pinned quorum and local prevote,
// durably acquires the conservative lock before returning a signature.
func (j *ExperimentalLocalValidatorJournal) SignPrecommit(ctx context.Context, key *mldsa.PrivateKey, prevotes ExperimentalPhaseCertificate, root [32]byte, roster []Validator) (ExperimentalSigningJournalEntry, Evidence, error) {
	return j.reserveLocalValidatorIntent(ctx, key, PurposePrecommit, prevotes.Round, prevotes.Target, &prevotes, root, roster)
}
