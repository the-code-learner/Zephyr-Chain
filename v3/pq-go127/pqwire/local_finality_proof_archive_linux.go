//go:build linux

package pqwire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ExperimentalFinalityProof contains PUBLIC data only. It is not a
// signing reservation, independent antirollback floor or state database.
type ExperimentalFinalityProof struct {
	History ExperimentalValidatorHistory
	Tip     ExperimentalCheckpoint
	Root    [32]byte
}

const MaxExperimentalFinalityProofBytes = 1 << 20
const experimentalFinalityGenesisFile = "genesis.zfp3.json"

func verifyExperimentalFinalityProof(pin ExperimentalGenesisPin, proof ExperimentalFinalityProof) error {
	h := proof.History
	if proof.Tip.Height == 0 || proof.Tip.Height != uint64(len(h.Blocks)) ||
		len(h.Blocks) > MaxExperimentalChainBlocks {
		return ErrExperimentalFencing
	}
	return VerifyPinnedExperimentalV3OnlyChain(h.Genesis, pin, h.Council, h.Validators, h.Accounts, h.Blocks, proof.Tip, proof.Root)
}

func experimentalFinalityProofPath(dir string, height uint64) string {
	return filepath.Join(dir, fmt.Sprintf("block-%020d.zfp3.json", height))
}

func readExperimentalFinalityArchiveBytes(dir, path string) ([]byte, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, ErrExperimentalFencing
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrExperimentalFencing
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 ||
		st.Size() <= 0 || st.Size() > MaxExperimentalFinalityProofBytes {
		return nil, ErrExperimentalFencing
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxExperimentalFinalityProofBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > MaxExperimentalFinalityProofBytes {
		return nil, ErrExperimentalFencing
	}
	return raw, nil
}

func decodeExperimentalFinalityArchive(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return ErrExperimentalFencing
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrExperimentalFencing
	}
	encoded, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrExperimentalFencing
	}
	return nil
}

// ReadExperimentalLocalFinalityProof reconstructs the bounded proof
// from one immutable genesis file and one immutable file per block.
// It verifies the complete chain against the independently supplied
// genesis and exact checkpoint pins on every read. A missing or
// corrupted prefix is never skipped. This is not a latest-tip oracle.
func ReadExperimentalLocalFinalityProof(dir string, pin ExperimentalGenesisPin, tip ExperimentalCheckpoint) (ExperimentalFinalityProof, error) {
	fail := func() (ExperimentalFinalityProof, error) { return ExperimentalFinalityProof{}, ErrExperimentalFencing }
	if tip.Height == 0 || tip.Height > MaxExperimentalChainBlocks || tip.Network != pin.Network {
		return fail()
	}
	raw, err := readExperimentalFinalityArchiveBytes(dir, filepath.Join(dir, experimentalFinalityGenesisFile))
	var history ExperimentalValidatorHistory
	if err != nil || decodeExperimentalFinalityArchive(raw, &history) != nil || history.Blocks != nil {
		return fail()
	}
	if _, _, err := VerifyPinnedExperimentalGenesis(history.Genesis, pin, history.Council, history.Validators, history.Accounts); err != nil {
		return fail()
	}
	total := len(raw)
	for height := uint64(1); height <= tip.Height; height++ {
		raw, err := readExperimentalFinalityArchiveBytes(dir, experimentalFinalityProofPath(dir, height))
		if err != nil || len(raw) > MaxExperimentalFinalityProofBytes-total {
			return fail()
		}
		total += len(raw)
		var block ExperimentalV3OnlyProposedBlock
		if decodeExperimentalFinalityArchive(raw, &block) != nil || block.Executed.Header.Height != height {
			return fail()
		}
		history.Blocks = append(history.Blocks, block)
	}
	proof := ExperimentalFinalityProof{History: history, Tip: tip, Root: history.Blocks[len(history.Blocks)-1].Executed.Header.StateRoot}
	wire, err := json.Marshal(proof)
	if err != nil || len(wire) > MaxExperimentalFinalityProofBytes || verifyExperimentalFinalityProof(pin, proof) != nil {
		return fail()
	}
	return proof, nil
}

// Publish a single immutable file under the caller's stable directory
// lock. File fsync precedes the no-replace link and directory fsync.
// A returned error may leave a file; never delete it to retry.
func publishExperimentalFinalityArchiveFile(dir, path string, raw []byte) error {
	f, err := os.CreateTemp(dir, ".final-*")
	if err != nil {
		return ErrExperimentalFencing
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if n, err := f.Write(raw); err != nil || n != len(raw) || f.Sync() != nil || f.Close() != nil {
		return ErrExperimentalFencing
	}
	if os.Link(f.Name(), path) != nil || os.Remove(f.Name()) != nil {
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
	confirmed, err := readExperimentalFinalityArchiveBytes(dir, path)
	if err != nil || !bytes.Equal(raw, confirmed) {
		return ErrExperimentalFencing
	}
	return nil
}

// RetainExperimentalLocalFinalityProof verifies the complete public
// proof before touching disk. Existing prefix files must match the
// canonical bytes exactly; no overwrite, holes, alternate certificate
// replacement or silent format migration. A node may first retain
// H>1 by publishing its verified missing prefix in ascending order.
// Publication is atomic PER FILE, not an atomic multi-file transaction.
// A failure can leave a verified shorter prefix. A future explicit
// retain must again verify the complete input and exact existing prefix.
// Trusted local directory/host only; no signing authority or global
// antirollback guarantee. The entire reconstructed proof remains bounded.
func RetainExperimentalLocalFinalityProof(dir string, pin ExperimentalGenesisPin, proof ExperimentalFinalityProof) error {
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > MaxExperimentalFinalityProofBytes || verifyExperimentalFinalityProof(pin, proof) != nil {
		return ErrExperimentalFencing
	}
	genesis := proof.History
	genesis.Blocks = nil
	genesisWire, err := json.Marshal(genesis)
	if err != nil {
		return ErrExperimentalFencing
	}
	type archiveFile struct {
		path string
		wire []byte
	}
	files := []archiveFile{{filepath.Join(dir, experimentalFinalityGenesisFile), genesisWire}}
	total := len(genesisWire)
	for i, block := range proof.History.Blocks {
		wire, err := json.Marshal(block)
		if err != nil || len(wire) > MaxExperimentalFinalityProofBytes-total {
			return ErrExperimentalFencing
		}
		total += len(wire)
		files = append(files, archiveFile{experimentalFinalityProofPath(dir, uint64(i+1)), wire})
	}
	return withLocalValidatorLock(dir, func() error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return ErrExperimentalFencing
		}
		allowed := make(map[string]bool, len(files))
		for _, file := range files {
			allowed[filepath.Base(file.path)] = true
		}
		for _, entry := range entries {
			// Reject the previous experimental full-snapshot format
			// and any later block beyond this append request.
			name := entry.Name()
			if strings.HasPrefix(name, "final-") || (strings.HasPrefix(name, "block-") && !allowed[name]) {
				return ErrExperimentalFencing
			}
		}
		firstMissing := len(files)
		for i, file := range files {
			if _, err := os.Lstat(file.path); os.IsNotExist(err) {
				if firstMissing == len(files) {
					firstMissing = i
				}
				continue
			} else if err != nil || firstMissing != len(files) {
				return ErrExperimentalFencing
			}
			old, err := readExperimentalFinalityArchiveBytes(dir, file.path)
			if err != nil || !bytes.Equal(old, file.wire) {
				return ErrExperimentalFencing
			}
		}
		if firstMissing == len(files) {
			return ErrExperimentalFencing
		}
		for _, file := range files[firstMissing:] {
			if publishExperimentalFinalityArchiveFile(dir, file.path, file.wire) != nil {
				return ErrExperimentalFencing
			}
		}
		confirmed, err := ReadExperimentalLocalFinalityProof(dir, pin, proof.Tip)
		if err != nil {
			return ErrExperimentalFencing
		}
		wire, err := json.Marshal(confirmed)
		if err != nil || !bytes.Equal(raw, wire) {
			return ErrExperimentalFencing
		}
		return nil
	})
}
