//go:build linux

package pqwire

// Strictly LOCAL, Linux-only, fail-closed signer fencing WAL. It survives
// process crashes and serializes independent Linux processes with flock,
// but is NOT a monotonic remote CAS, HSM, independent witness, or anti-VM-
// snapshot rollback. Never use as a mainnet signing authority.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"sync"
	"syscall"
)

var ErrExperimentalLocalWAL = errors.New("invalid or untrusted local-only V3 signing WAL")

const (
	experimentalLocalWALName       = "validator.zlw3"
	experimentalLocalWALHeaderSize = 4 + 32
	experimentalLocalWALMaxEntries = 2048
)

var experimentalLocalWALMagic = [4]byte{'Z', 'L', 'W', '3'}

// ExperimentalLocalHeightPins MUST originate in a separately authorized
// operator configuration. They are never derived from an incoming proposal.
// A local config is not an independently witnessed or production trust root.
type ExperimentalLocalHeightPins struct {
	Parent          ExperimentalCheckpoint
	ParentStateRoot [32]byte
	Tip             ExperimentalCheckpoint
	TipStateRoot    [32]byte
}

type ExperimentalLocalWAL struct {
	mu         sync.Mutex
	file       *os.File
	dir        string
	dirDevice  uint64
	dirInode   uint64
	walDevice  uint64
	walInode   uint64
	genesis    ExperimentalSigningJournalEntry
	pins       map[uint64]ExperimentalLocalHeightPins
	pinsDigest [32]byte
}

// Build a deterministic commitment over ALL locally preprovisioned heights.
// A reopening signer cannot silently substitute a different trust profile
// without changing the existing WAL header. Host rollback remains possible.
func experimentalLocalPinsDigest(
	genesis ExperimentalSigningJournalEntry,
	pins map[uint64]ExperimentalLocalHeightPins,
) ([32]byte, error) {
	if genesis.Validate() != nil || genesis.Revision != 1 ||
		len(pins) == 0 || len(pins) > MaxExperimentalChainBlocks ||
		genesis.State.Height == 0 {
		return [32]byte{}, ErrExperimentalLocalWAL
	}
	keys := make([]uint64, 0, len(pins))
	for height, p := range pins {
		if height == 0 || p.Parent.Height == math.MaxUint64 ||
			p.Parent.Height+1 != height || p.Tip.Height != height ||
			p.Parent.Network != genesis.State.Network ||
			p.Tip.Network != genesis.State.Network ||
			p.Parent.BlockHash == ([32]byte{}) || p.Tip.BlockHash == ([32]byte{}) ||
			p.ParentStateRoot == ([32]byte{}) || p.TipStateRoot == ([32]byte{}) ||
			p.Parent.ActiveRosterRoot == ([32]byte{}) ||
			p.Parent.ActiveRosterRoot != p.Tip.ActiveRosterRoot ||
			p.Parent.ActiveEpoch != p.Tip.ActiveEpoch {
			return [32]byte{}, ErrExperimentalLocalWAL
		}
		keys = append(keys, height)
	}
	if _, exists := pins[genesis.State.Height]; !exists {
		return [32]byte{}, ErrExperimentalLocalWAL
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	// Every provisioned height must extend the SAME independently pinned
	// parent/tip lineage, not merely contain two plausible checkpoints.
	// Without this check, H+1 can be separately valid yet descend from
	// a different H block even though the same original key signed H.
	// This research-only WAL does not implement epoch/roster handover.
	if keys[0] != genesis.State.Height {
		return [32]byte{}, ErrExperimentalLocalWAL
	}
	for i, height := range keys {
		p := pins[height]
		if p.Parent.ActiveEpoch != genesis.State.Epoch ||
			p.Tip.ActiveEpoch != genesis.State.Epoch {
			return [32]byte{}, ErrExperimentalLocalWAL
		}
		if i == 0 {
			continue
		}
		previousHeight := keys[i-1]
		previous := pins[previousHeight]
		if previousHeight == math.MaxUint64 || height != previousHeight+1 ||
			p.Parent != previous.Tip ||
			p.ParentStateRoot != previous.TipStateRoot {
			return [32]byte{}, ErrExperimentalLocalWAL
		}
	}
	h := sha256.New()
	h.Write([]byte("zephyr/v3/local-fenced-wal/pins/1"))
	h.Write([]byte{0})
	h.Write(genesis.ValidatorPublicKey)
	h.Write(genesis.Digest[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(keys)))
	h.Write(n[:])
	writeNumber := func(value uint64) {
		binary.BigEndian.PutUint64(n[:], value)
		h.Write(n[:])
	}
	writeCheckpoint := func(p ExperimentalCheckpoint) {
		h.Write(p.Network[:])
		writeNumber(p.Height)
		h.Write(p.BlockHash[:])
		writeNumber(p.ActiveEpoch)
		h.Write(p.ActiveRosterRoot[:])
	}
	for _, height := range keys {
		p := pins[height]
		writeNumber(height)
		writeCheckpoint(p.Parent)
		h.Write(p.ParentStateRoot[:])
		writeCheckpoint(p.Tip)
		h.Write(p.TipStateRoot[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ExperimentalLocalWAL enforces proof-aware CAS on a durable append-only
// same-host file, but raw CAS is intentionally unavailable. Local fsync,
// Unix advisory locks and a hash chain DO NOT prevent filesystem or VM
// snapshot rollback and MUST NOT be treated as the remote contract.
func (w *ExperimentalLocalWAL) CompareAndSwap(
	context.Context, []byte, uint64, [32]byte, ExperimentalSigningJournalEntry,
) error {
	return ErrExperimentalLocalWAL
}

func experimentalLocalDirectory(dir string) (int, error) {
	if dir == "" || dir[0] != '/' {
		return -1, ErrExperimentalLocalWAL
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: open protected directory: %v", ErrExperimentalLocalWAL, err)
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("%w: protected directory fstat: %v", ErrExperimentalLocalWAL, err)
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		stat.Mode&0777 != 0700 ||
		stat.Uid != uint32(syscall.Getuid()) {
		syscall.Close(fd)
		return -1, fmt.Errorf("%w: protected directory owner/mode refusal: %o %d",
			ErrExperimentalLocalWAL, stat.Mode, stat.Uid)
	}
	return fd, nil
}

func experimentalLocalFile(fd int) (*os.File, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("%w: WAL fstat: %v", ErrExperimentalLocalWAL, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Mode&0777 != 0600 || st.Uid != uint32(syscall.Getuid()) || st.Nlink != 1 {
		syscall.Close(fd)
		return nil, fmt.Errorf("%w: WAL inode owner/mode/link refusal: %o %d %d",
			ErrExperimentalLocalWAL, st.Mode, st.Uid, st.Nlink)
	}
	return os.NewFile(uintptr(fd), experimentalLocalWALName), nil
}

func experimentalCopyLocalPins(src map[uint64]ExperimentalLocalHeightPins) map[uint64]ExperimentalLocalHeightPins {
	dst := make(map[uint64]ExperimentalLocalHeightPins, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// experimentalNewLocalWAL remembers the exact directory and journal inode
// opened at provisioning. This is only an in-process, same-host protection:
// VM snapshots or a privileged actor with the raw software key remain outside
// this local journal's trust boundary.
func experimentalNewLocalWAL(
	dir string, dirfd int, file *os.File,
	genesis ExperimentalSigningJournalEntry,
	pins map[uint64]ExperimentalLocalHeightPins, digest [32]byte,
) (*ExperimentalLocalWAL, error) {
	var dirStat, walStat syscall.Stat_t
	if file == nil || syscall.Fstat(dirfd, &dirStat) != nil ||
		syscall.Fstat(int(file.Fd()), &walStat) != nil {
		return nil, ErrExperimentalLocalWAL
	}
	return &ExperimentalLocalWAL{
		file: file, dir: dir,
		dirDevice: uint64(dirStat.Dev), dirInode: dirStat.Ino,
		walDevice: uint64(walStat.Dev), walInode: walStat.Ino,
		genesis: genesis, pins: experimentalCopyLocalPins(pins), pinsDigest: digest,
	}, nil
}

// verifyLivePathLocked fails closed if the WAL's name or protected directory
// now refers to a different inode, if the file was unlinked, or if its
// owner/mode/link count changed AFTER opening. Checking only the existing
// file descriptor is insufficient: flock on an orphaned inode does not
// serialize another process opening a recreated validator.zlw3.
//
// This check does not create an unforgeable lock against a privileged
// filesystem adversary. An authorized host owner can still race a pathname
// check or restore an entire snapshot; remote monotonic custody is required.
func (w *ExperimentalLocalWAL) verifyLivePathLocked() error {
	if w == nil || w.file == nil {
		return ErrExperimentalLocalWAL
	}
	dirfd, err := experimentalLocalDirectory(w.dir)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	defer syscall.Close(dirfd)
	var dirStat syscall.Stat_t
	if syscall.Fstat(dirfd, &dirStat) != nil ||
		uint64(dirStat.Dev) != w.dirDevice || dirStat.Ino != w.dirInode {
		return ErrExperimentalLocalWAL
	}
	// O_NONBLOCK prevents blocking on a replaced FIFO while we inspect it.
	fd, err := syscall.Openat(dirfd, experimentalLocalWALName,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	defer syscall.Close(fd)
	var pathStat, heldStat syscall.Stat_t
	if syscall.Fstat(fd, &pathStat) != nil ||
		syscall.Fstat(int(w.file.Fd()), &heldStat) != nil {
		return ErrExperimentalLocalWAL
	}
	valid := func(st syscall.Stat_t) bool {
		return st.Mode&syscall.S_IFMT == syscall.S_IFREG &&
			st.Mode&0777 == 0600 && st.Uid == uint32(syscall.Getuid()) &&
			st.Nlink == 1 && uint64(st.Dev) == w.walDevice &&
			st.Ino == w.walInode
	}
	if !valid(pathStat) || !valid(heldStat) ||
		pathStat.Dev != heldStat.Dev || pathStat.Ino != heldStat.Ino {
		return ErrExperimentalLocalWAL
	}
	return nil
}

// ProvisionExperimentalLocalWAL requires an existing owner-only 0700
// directory and uses O_EXCL|O_NOFOLLOW. It refuses to erase or reset a
// previously provisioned signing history, including after a crash.
func ProvisionExperimentalLocalWAL(
	dir string, genesis ExperimentalSigningJournalEntry,
	pins map[uint64]ExperimentalLocalHeightPins,
) (*ExperimentalLocalWAL, error) {
	digest, err := experimentalLocalPinsDigest(genesis, pins)
	if err != nil {
		return nil, ErrExperimentalLocalWAL
	}
	dirfd, err := experimentalLocalDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dirfd)
	fd, err := syscall.Openat(dirfd, experimentalLocalWALName,
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("%w: exclusive WAL create: %v", ErrExperimentalLocalWAL, err)
	}
	file, err := experimentalLocalFile(fd)
	if err != nil {
		return nil, err
	}
	raw, err := genesis.MarshalBinary()
	if err != nil {
		file.Close()
		return nil, ErrExperimentalLocalWAL
	}
	header := append(append([]byte(nil), experimentalLocalWALMagic[:]...), digest[:]...)
	raw = append(header, raw...)
	n, err := file.WriteAt(raw, 0)
	if err != nil || n != len(raw) {
		file.Close()
		// Incomplete provisioning must remain poisoned, never auto-reset.
		return nil, fmt.Errorf("%w: WAL genesis append %d/%d: %v", ErrExperimentalLocalWAL, n, len(raw), err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return nil, fmt.Errorf("%w: WAL genesis fsync: %v", ErrExperimentalLocalWAL, err)
	}
	if err := syscall.Fsync(dirfd); err != nil {
		file.Close()
		return nil, fmt.Errorf("%w: WAL directory fsync: %v", ErrExperimentalLocalWAL, err)
	}
	w, err := experimentalNewLocalWAL(dir, dirfd, file, genesis, pins, digest)
	if err != nil {
		file.Close()
		return nil, ErrExperimentalLocalWAL
	}
	if w.verifyLivePathLocked() != nil {
		file.Close()
		return nil, ErrExperimentalLocalWAL
	}
	return w, nil
}

// OpenExperimentalLocalWAL refuses missing, symlink, owner-foreign,
// world-readable, truncated, divergent-pinned, or inconsistent journals.
// It NEVER creates a new revision-one entry on restart.
func OpenExperimentalLocalWAL(
	dir string, genesis ExperimentalSigningJournalEntry,
	pins map[uint64]ExperimentalLocalHeightPins,
) (*ExperimentalLocalWAL, error) {
	digest, err := experimentalLocalPinsDigest(genesis, pins)
	if err != nil {
		return nil, ErrExperimentalLocalWAL
	}
	dirfd, err := experimentalLocalDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dirfd)
	fd, err := syscall.Openat(dirfd, experimentalLocalWALName,
		syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrExperimentalLocalWAL
	}
	file, err := experimentalLocalFile(fd)
	if err != nil {
		return nil, err
	}
	w, err := experimentalNewLocalWAL(dir, dirfd, file, genesis, pins, digest)
	if err != nil {
		file.Close()
		return nil, ErrExperimentalLocalWAL
	}
	w.mu.Lock()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		w.mu.Unlock()
		file.Close()
		return nil, ErrExperimentalLocalWAL
	}
	_, err = w.loadLocked()
	syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	w.mu.Unlock()
	if err != nil {
		file.Close()
		return nil, ErrExperimentalLocalWAL
	}
	return w, nil
}

func (w *ExperimentalLocalWAL) lock(ctx context.Context) (func(), error) {
	if w == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrExperimentalLocalWAL
	}
	w.mu.Lock()
	if w.file == nil || syscall.Flock(int(w.file.Fd()), syscall.LOCK_EX) != nil {
		w.mu.Unlock()
		return nil, ErrExperimentalLocalWAL
	}
	if ctx.Err() != nil || w.verifyLivePathLocked() != nil {
		syscall.Flock(int(w.file.Fd()), syscall.LOCK_UN)
		w.mu.Unlock()
		return nil, ErrExperimentalLocalWAL
	}
	return func() {
		syscall.Flock(int(w.file.Fd()), syscall.LOCK_UN)
		w.mu.Unlock()
	}, nil
}

// Scan every historical revision: the last digest alone does not detect
// a corrupt or spliced older record. Partial trailing writes are fatal;
// repair must be independently authorized and never automatic.
func (w *ExperimentalLocalWAL) loadLocked() (ExperimentalSigningJournalEntry, error) {
	if w.verifyLivePathLocked() != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	fi, err := w.file.Stat()
	if err != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	size := fi.Size()
	min := int64(experimentalLocalWALHeaderSize + ExperimentalSigningJournalWireSize)
	max := int64(experimentalLocalWALHeaderSize + ExperimentalSigningJournalWireSize*experimentalLocalWALMaxEntries)
	if size < min || size > max ||
		(size-int64(experimentalLocalWALHeaderSize))%int64(ExperimentalSigningJournalWireSize) != 0 {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	raw := make([]byte, int(size))
	n, err := w.file.ReadAt(raw, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	if n != len(raw) || !bytes.Equal(raw[:4], experimentalLocalWALMagic[:]) ||
		!bytes.Equal(raw[4:experimentalLocalWALHeaderSize], w.pinsDigest[:]) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	var last ExperimentalSigningJournalEntry
	for offset := experimentalLocalWALHeaderSize; offset < len(raw); offset += ExperimentalSigningJournalWireSize {
		entry, err := ParseExperimentalSigningJournal(raw[offset : offset+ExperimentalSigningJournalWireSize])
		if err != nil || !bytes.Equal(entry.ValidatorPublicKey, w.genesis.ValidatorPublicKey) {
			return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
		}
		if offset == experimentalLocalWALHeaderSize {
			if entry.Revision != 1 || entry.Digest != w.genesis.Digest ||
				entry.State != w.genesis.State {
				return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
			}
		} else {
			var expected ExperimentalSigningJournalEntry
			if entry.State.Height == last.State.Height {
				expected, err = experimentalNextJournal(last, entry.State)
			} else if last.State.Height != math.MaxUint64 && entry.State.Height == last.State.Height+1 {
				expected, err = experimentalNextHeightJournal(last, entry.State)
			} else {
				return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
			}
			if err != nil || expected.Revision != entry.Revision ||
				expected.Digest != entry.Digest || expected.PreviousDigest != entry.PreviousDigest ||
				expected.State != entry.State {
				return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
			}
		}
		last = entry
	}
	if w.verifyLivePathLocked() != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	return last, nil
}

func (w *ExperimentalLocalWAL) Load(
	ctx context.Context, key []byte,
) (ExperimentalSigningJournalEntry, error) {
	unlock, err := w.lock(ctx)
	if err != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	defer unlock()
	if !bytes.Equal(key, w.genesis.ValidatorPublicKey) {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	current, err := w.loadLocked()
	if err != nil {
		return ExperimentalSigningJournalEntry{}, ErrExperimentalLocalWAL
	}
	return current, nil
}

// appendLocked is the durable point of this *host-local* experiment.
// fsync is required before any caller can generate an actual ML-DSA
// signature. Concurrent separate processes serialize on the same inode.
func (w *ExperimentalLocalWAL) appendLocked(
	ctx context.Context, key []byte, revision uint64, digest [32]byte,
	next ExperimentalSigningJournalEntry, expected ExperimentalSigningJournalEntry,
) error {
	current, err := w.loadLocked()
	if ctx.Err() != nil || err != nil || current.Revision != revision ||
		current.Digest != digest || current.Revision == math.MaxUint64 ||
		!bytes.Equal(key, w.genesis.ValidatorPublicKey) ||
		!bytes.Equal(next.ValidatorPublicKey, key) ||
		next.Revision != current.Revision+1 || next.PreviousDigest != current.Digest ||
		next.State == current.State || next.Digest != expected.Digest ||
		next.State != expected.State || next.Validate() != nil {
		return ErrExperimentalLocalWAL
	}
	raw, err := next.MarshalBinary()
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	fi, err := w.file.Stat()
	if err != nil || fi.Size()+int64(len(raw)) >
		int64(experimentalLocalWALHeaderSize+ExperimentalSigningJournalWireSize*experimentalLocalWALMaxEntries) {
		return ErrExperimentalLocalWAL
	}
	n, err := w.file.WriteAt(raw, fi.Size())
	if err != nil || n != len(raw) || w.file.Sync() != nil {
		// A partial or uncertain append is permanently fail-closed.
		return ErrExperimentalLocalWAL
	}
	confirmed, err := w.loadLocked()
	if err != nil || confirmed.Revision != next.Revision || confirmed.Digest != next.Digest {
		return ErrExperimentalLocalWAL
	}
	return nil
}

func (w *ExperimentalLocalWAL) CompareAndSwapVerifiedCandidatePhase(
	ctx context.Context, key []byte, revision uint64, digest [32]byte,
	next ExperimentalSigningJournalEntry, phase Purpose,
	candidate ExperimentalProposedCandidate, prevotes *ExperimentalPhaseCertificate,
) error {
	unlock, err := w.lock(ctx)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	defer unlock()
	pin, exists := w.pins[candidate.Header.Height]
	if !exists || candidate.Parent != pin.Parent ||
		candidate.ParentStateRoot != pin.ParentStateRoot ||
		candidate.Parent.ActiveRosterRoot != pin.Parent.ActiveRosterRoot ||
		candidate.Header.StateRoot != pin.TipStateRoot {
		return ErrExperimentalLocalWAL
	}
	target, err := VerifyPinnedExperimentalCandidateForPrevote(candidate)
	if err != nil || target != pin.Tip.BlockHash {
		return ErrExperimentalLocalWAL
	}
	member := false
	for _, v := range candidate.ActiveRoster {
		if bytes.Equal(v.PublicKey, key) {
			member = true
			break
		}
	}
	if !member {
		return ErrExperimentalLocalWAL
	}
	current, err := w.loadLocked()
	if err != nil || current.State.Network != candidate.Header.Network ||
		current.State.Epoch != candidate.Header.Epoch ||
		current.State.Height != candidate.Header.Height {
		return ErrExperimentalLocalWAL
	}
	var expectedState ExperimentalConservativeLock
	switch phase {
	case PurposePrevote:
		if prevotes != nil || current.State.HasPrevote &&
			current.State.LastPrevoteRound >= candidate.Proposal.Round {
			return ErrExperimentalLocalWAL
		}
		expectedState, err = AuthorizeExperimentalPrevoteIntent(
			current.State, candidate.Proposal.Round, target)
	case PurposePrecommit:
		if prevotes == nil || current.State.HasPrecommit &&
			current.State.LastPrecommitRound >= candidate.Proposal.Round {
			return ErrExperimentalLocalWAL
		}
		expectedState, err = AuthorizeExperimentalPrecommitIntent(
			current.State, *prevotes, pin.Parent.ActiveRosterRoot, candidate.ActiveRoster)
	default:
		return ErrExperimentalLocalWAL
	}
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	expected, err := experimentalNextJournal(current, expectedState)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	return w.appendLocked(ctx, key, revision, digest, next, expected)
}

func (w *ExperimentalLocalWAL) CompareAndSwapVerifiedHeight(
	ctx context.Context, key []byte, revision uint64, digest [32]byte,
	next ExperimentalSigningJournalEntry, proof ExperimentalFencedHeightEvidence,
) error {
	unlock, err := w.lock(ctx)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	defer unlock()
	pin, exists := w.pins[proof.Tip.Height]
	if !exists || proof.Parent != pin.Parent || proof.ParentStateRoot != pin.ParentStateRoot ||
		proof.Tip != pin.Tip || proof.TipStateRoot != pin.TipStateRoot ||
		proof.Block.Transition != nil || proof.Block.Header.TransitionDigest != ([32]byte{}) {
		return ErrExperimentalLocalWAL
	}
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		pin.Parent, pin.ParentStateRoot, proof.ParentAccounts, proof.ActiveRoster,
		[]ExperimentalPhaseOnlyExecutedBlock{proof.Block}, pin.Tip, pin.TipStateRoot,
	); err != nil {
		return ErrExperimentalLocalWAL
	}
	current, err := w.loadLocked()
	if err != nil || !current.State.HasPrecommit || !current.State.Locked ||
		current.State.LockedTarget != pin.Tip.BlockHash ||
		current.State.Height != pin.Tip.Height ||
		current.State.Network != pin.Tip.Network {
		return ErrExperimentalLocalWAL
	}
	member := false
	for _, v := range proof.ActiveRoster {
		if bytes.Equal(v.PublicKey, key) {
			member = true
			break
		}
	}
	if !member {
		return ErrExperimentalLocalWAL
	}
	expectedState, err := AdvanceExperimentalConservativeHeight(
		current.State, pin.Tip, current.State.Height+1)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	expected, err := experimentalNextHeightJournal(current, expectedState)
	if err != nil {
		return ErrExperimentalLocalWAL
	}
	return w.appendLocked(ctx, key, revision, digest, next, expected)
}

func (w *ExperimentalLocalWAL) Close() error {
	if w == nil {
		return ErrExperimentalLocalWAL
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return ErrExperimentalLocalWAL
	}
	err := w.file.Close()
	w.file = nil
	return err
}

var _ ExperimentalVerifiedCandidateJournal = (*ExperimentalLocalWAL)(nil)
var _ ExperimentalHeightAdvanceJournal = (*ExperimentalLocalWAL)(nil)
