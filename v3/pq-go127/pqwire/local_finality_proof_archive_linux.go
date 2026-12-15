//go:build linux

package pqwire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func verifyExperimentalFinalityProof(pin ExperimentalGenesisPin, proof ExperimentalFinalityProof) error {
	h := proof.History
	if proof.Tip.Height == 0 || proof.Tip.Height != uint64(len(h.Blocks)) ||
		len(h.Blocks) > MaxExperimentalChainBlocks {
		return ErrExperimentalFencing
	}
	return VerifyPinnedExperimentalV3OnlyChain(h.Genesis, pin, h.Council, h.Validators, h.Accounts, h.Blocks, proof.Tip, proof.Root)
}

func experimentalFinalityProofPath(dir string, height uint64) string {
	return filepath.Join(dir, fmt.Sprintf("final-%020d.json", height))
}

func readExperimentalFinalityProofBytes(dir string, height uint64) ([]byte, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, ErrExperimentalFencing
	}
	f, err := os.OpenFile(experimentalFinalityProofPath(dir, height), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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

// ReadExperimentalLocalFinalityProof requires independently supplied
// genesis and exact checkpoint pins. Every read re-verifies all
// signatures and execution. Missing, corrupt or substituted files
// fail closed; this does not prove that the latest height exists.
// The directory and host must be trusted, local and operator-owned.
func ReadExperimentalLocalFinalityProof(dir string, pin ExperimentalGenesisPin, tip ExperimentalCheckpoint) (ExperimentalFinalityProof, error) {
	fail := func() (ExperimentalFinalityProof, error) { return ExperimentalFinalityProof{}, ErrExperimentalFencing }
	if tip.Height == 0 || tip.Height > MaxExperimentalChainBlocks || tip.Network != pin.Network {
		return fail()
	}
	raw, err := readExperimentalFinalityProofBytes(dir, tip.Height)
	if err != nil {
		return fail()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var proof ExperimentalFinalityProof
	if dec.Decode(&proof) != nil {
		return fail()
	}
	if _, err := dec.Token(); err != io.EOF {
		return fail()
	}
	// Local format is canonical Go JSON, not a consensus wire format.
	encoded, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(encoded, raw) || proof.Tip != tip || verifyExperimentalFinalityProof(pin, proof) != nil {
		return fail()
	}
	return proof, nil
}

// RetainExperimentalLocalFinalityProof publishes a verified immutable
// per-height proof under a stable directory lock. File fsync precedes
// atomic no-replace link, directory fsync and verified exact readback.
// Never overwrite a height, even for an equivalent alternate QC.
// Files are bounded full-history research snapshots, not a scalable
// block database. No key material or signing authority is stored.
// An uncertain publish must be inspected, never erased and retried.
func RetainExperimentalLocalFinalityProof(dir string, pin ExperimentalGenesisPin, proof ExperimentalFinalityProof) error {
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > MaxExperimentalFinalityProofBytes || verifyExperimentalFinalityProof(pin, proof) != nil {
		return ErrExperimentalFencing
	}
	return withLocalValidatorLock(dir, func() error {
		path := experimentalFinalityProofPath(dir, proof.Tip.Height)
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return ErrExperimentalFencing
		}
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
