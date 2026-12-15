//go:build linux

package pqwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

var ErrExperimentalCompactWalletStore = errors.New("unverified or non-atomic experimental compact wallet checkpoint store")

const (
	compactWalletIdentityDomain = "zephyr/v3/research/compact-wallet-store-identity/1"
	compactWalletRecordDomain   = "zephyr/v3/research/compact-wallet-store-record/1"
	compactWalletRecordSize     = 4 + 32 + 8 + 8 + 32 + 32 + 32
	compactWalletStateName      = "checkpoint.zcw3"
	compactWalletLockName       = "checkpoint.lock"
)

// ExperimentalCompactWalletRecord stores only a checkpoint commitment,
// never a balance or key secret. The digest is NOT a signature or proof
// of freshness. The independently provisioned exact record is mandatory
// on every read/advance; copying it from disk defeats rollback detection.
type ExperimentalCompactWalletRecord struct {
	Identity             [32]byte
	Revision             uint64
	Height               uint64
	DescriptorCommitment [32]byte
	PreviousDigest       [32]byte
	Digest               [32]byte
}

func compactWalletIdentity(pin ExperimentalGenesisPin, key []byte) ([32]byte, error) {
	if _, err := ExperimentalAccountsRoot(pin.Network, []ExperimentalAccount{{PublicKey: key}}); err != nil {
		return [32]byte{}, ErrExperimentalCompactWalletStore
	}
	h := sha256.New()
	h.Write([]byte(compactWalletIdentityDomain))
	h.Write([]byte{0})
	for _, digest := range [][32]byte{
		pin.ChainID, pin.Network, pin.ManifestCommitment,
		pin.AuthorityCouncilRoot, pin.ReleaseDigest, pin.ProtocolPolicyDigest,
	} {
		h.Write(digest[:])
	}
	h.Write(key)
	var identity [32]byte
	copy(identity[:], h.Sum(nil))
	return identity, nil
}

func (r ExperimentalCompactWalletRecord) payload() []byte {
	out := make([]byte, compactWalletRecordSize-32)
	copy(out[:4], "ZCW3")
	copy(out[4:36], r.Identity[:])
	binary.BigEndian.PutUint64(out[36:44], r.Revision)
	binary.BigEndian.PutUint64(out[44:52], r.Height)
	copy(out[52:84], r.DescriptorCommitment[:])
	copy(out[84:116], r.PreviousDigest[:])
	return out
}

func (r ExperimentalCompactWalletRecord) commitment() [32]byte {
	h := sha256.New()
	h.Write([]byte(compactWalletRecordDomain))
	h.Write([]byte{0})
	h.Write(r.payload())
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (r ExperimentalCompactWalletRecord) valid() bool {
	return r.Identity != ([32]byte{}) && r.Revision > 0 &&
		r.Height > 0 && r.Height <= MaxExperimentalChainBlocks &&
		r.DescriptorCommitment != ([32]byte{}) &&
		(r.Revision == 1) == (r.PreviousDigest == ([32]byte{})) &&
		r.Digest == r.commitment()
}

func parseCompactWalletRecord(raw []byte) (ExperimentalCompactWalletRecord, error) {
	if len(raw) != compactWalletRecordSize || !bytes.Equal(raw[:4], []byte("ZCW3")) {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	var r ExperimentalCompactWalletRecord
	copy(r.Identity[:], raw[4:36])
	r.Revision = binary.BigEndian.Uint64(raw[36:44])
	r.Height = binary.BigEndian.Uint64(raw[44:52])
	copy(r.DescriptorCommitment[:], raw[52:84])
	copy(r.PreviousDigest[:], raw[84:116])
	copy(r.Digest[:], raw[116:148])
	if !r.valid() {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	return r, nil
}

// NewExperimentalCompactWalletRecord constructs the deterministic proposed
// initial floor. It does NOT provision it or independently authenticate it.
func NewExperimentalCompactWalletRecord(pin ExperimentalGenesisPin, key []byte, d ExperimentalCompactCheckpoint, expectedDescriptor [32]byte) (ExperimentalCompactWalletRecord, error) {
	identity, err := compactWalletIdentity(pin, key)
	digest, e := d.Commitment()
	if err != nil || e != nil || d.GenesisPin != pin || digest != expectedDescriptor {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	r := ExperimentalCompactWalletRecord{
		Identity: identity, Revision: 1, Height: d.Tip.Height, DescriptorCommitment: digest,
	}
	r.Digest = r.commitment()
	if !r.valid() {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	return r, nil
}

func nextCompactWalletRecord(current ExperimentalCompactWalletRecord, d ExperimentalCompactCheckpoint, expectedDescriptor [32]byte) (ExperimentalCompactWalletRecord, error) {
	digest, err := d.Commitment()
	if !current.valid() || err != nil || digest != expectedDescriptor ||
		current.Revision == math.MaxUint64 || d.Tip.Height <= current.Height {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	next := ExperimentalCompactWalletRecord{
		Identity: current.Identity, Revision: current.Revision + 1,
		Height: d.Tip.Height, DescriptorCommitment: digest, PreviousDigest: current.Digest,
	}
	next.Digest = next.commitment()
	if !next.valid() {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	return next, nil
}

// The directory and its parents must be caller-controlled and on a
// local Linux filesystem supporting flock, atomic rename and fsync.
// No hostile same-UID writer, directory replacement, NFS or privileged
// snapshot restoration is protected by this local research backend.
func withCompactWalletLock(dir string, run func() error) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return ErrExperimentalCompactWalletStore
	}
	lock, err := os.OpenFile(filepath.Join(dir, compactWalletLockName), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return ErrExperimentalCompactWalletStore
	}
	defer lock.Close()
	stat, err := lock.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0o600 {
		return ErrExperimentalCompactWalletStore
	}
	// Fail closed if another process owns the lock; no unbounded wait.
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ErrExperimentalCompactWalletStore
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return run()
}

func readCompactWalletRecord(dir string) (ExperimentalCompactWalletRecord, error) {
	f, err := os.OpenFile(filepath.Join(dir, compactWalletStateName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != compactWalletRecordSize {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	raw, err := io.ReadAll(io.LimitReader(f, compactWalletRecordSize+1))
	if err != nil {
		return ExperimentalCompactWalletRecord{}, ErrExperimentalCompactWalletStore
	}
	return parseCompactWalletRecord(raw)
}

// Must hold the separate stable lock. A failed acknowledgement after
// rename may already have consumed the old revision: never reset it.
func writeCompactWalletRecord(dir string, r ExperimentalCompactWalletRecord) error {
	if !r.valid() {
		return ErrExperimentalCompactWalletStore
	}
	f, err := os.CreateTemp(dir, ".checkpoint-*")
	if err != nil {
		return ErrExperimentalCompactWalletStore
	}
	defer os.Remove(f.Name())
	defer f.Close()
	raw := append(r.payload(), r.Digest[:]...)
	if n, err := f.Write(raw); err != nil || n != len(raw) {
		return ErrExperimentalCompactWalletStore
	}
	if f.Sync() != nil || f.Close() != nil {
		return ErrExperimentalCompactWalletStore
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, compactWalletStateName)); err != nil {
		return ErrExperimentalCompactWalletStore
	}
	parent, err := os.Open(dir)
	if err != nil {
		return ErrExperimentalCompactWalletStore
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return ErrExperimentalCompactWalletStore
	}
	confirmed, err := readCompactWalletRecord(dir)
	if err != nil || confirmed != r {
		return ErrExperimentalCompactWalletStore
	}
	return nil
}

// ProvisionExperimentalCompactWalletStore is explicit, never invoked by
// load or advance. A separately authorized initial floor and a genuine
// certified account path are required. Existing records are never reset.
func ProvisionExperimentalCompactWalletStore(
	dir string, expected ExperimentalCompactWalletRecord,
	pin ExperimentalGenesisPin, council [][]byte, key []byte,
	d ExperimentalCompactCheckpoint, cert ExperimentalCompactCheckpointCertificate,
	path ExperimentalCompactAccountProof,
) error {
	return withCompactWalletLock(dir, func() error {
		want, err := NewExperimentalCompactWalletRecord(pin, key, d, expected.DescriptorCommitment)
		if err != nil || want != expected {
			return ErrExperimentalCompactWalletStore
		}
		if _, err := os.Lstat(filepath.Join(dir, compactWalletStateName)); !os.IsNotExist(err) {
			return ErrExperimentalCompactWalletStore
		}
		if _, err := VerifyPinnedExperimentalV3OnlyCertifiedCompactAccount(
			pin, d.Tip, d.LinearStateRoot, expected.DescriptorCommitment, council, d, cert, key, path,
		); err != nil {
			return ErrExperimentalCompactWalletStore
		}
		return writeCompactWalletRecord(dir, expected)
	})
}

// ReadExperimentalCompactWalletStore requires the exact externally
// authenticated record, not merely a minimum height. It returns no state
// on missing, stale, corrupt or unconfirmed storage.
func ReadExperimentalCompactWalletStore(dir string, expected ExperimentalCompactWalletRecord) (ExperimentalCompactWalletRecord, error) {
	err := withCompactWalletLock(dir, func() error {
		actual, err := readCompactWalletRecord(dir)
		if !expected.valid() || err != nil || actual != expected {
			return ErrExperimentalCompactWalletStore
		}
		return nil
	})
	if err != nil {
		return ExperimentalCompactWalletRecord{}, err
	}
	return expected, nil
}

// AdvanceExperimentalCompactWalletStore performs an exact-revision CAS,
// verifies continuity and the new account proof, then durably writes and
// reads back the new record before returning any balance. The caller must
// independently authenticate the current record AND next descriptor pin,
// and publish the resulting high-water record to an external protected
// store before relying on it across backup restore or independent hosts.
func AdvanceExperimentalCompactWalletStore(
	dir string, expected ExperimentalCompactWalletRecord, expectedNext [32]byte,
	pin ExperimentalGenesisPin, council [][]byte, key []byte,
	previous, next ExperimentalCompactCheckpoint,
	previousCert, nextCert ExperimentalCompactCheckpointCertificate,
	continuity ExperimentalCompactContinuityCertificate, path ExperimentalCompactAccountProof,
) (ExperimentalCompactWalletRecord, ExperimentalVerifiedAccount, error) {
	var record ExperimentalCompactWalletRecord
	var account ExperimentalVerifiedAccount
	err := withCompactWalletLock(dir, func() error {
		current, err := readCompactWalletRecord(dir)
		identity, e := compactWalletIdentity(pin, key)
		if err != nil || e != nil || !expected.valid() || current != expected ||
			current.Identity != identity || previous.Tip.Height != current.Height {
			return ErrExperimentalCompactWalletStore
		}
		d, balance, err := AdvancePinnedExperimentalCompactAccount(
			pin, council, previous, next, current.DescriptorCommitment, expectedNext,
			previousCert, nextCert, continuity, key, path,
		)
		if err != nil {
			return ErrExperimentalCompactWalletStore
		}
		r, err := nextCompactWalletRecord(current, d, expectedNext)
		if err != nil || writeCompactWalletRecord(dir, r) != nil {
			return ErrExperimentalCompactWalletStore
		}
		record, account = r, balance
		return nil
	})
	if err != nil {
		return ExperimentalCompactWalletRecord{}, ExperimentalVerifiedAccount{}, err
	}
	return record, account, nil
}
