package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	v2node "github.com/zephyr-chain/zephyr-chain/internal/v2/node"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

const maxTrustedCheckpointBytes = 1024

var errPinnedCheckpoint = errors.New("untrusted lab-only operator-pinned finalized checkpoint")

// pinnedPublicCheckpoint is deliberately canonical and PUBLIC. The digest pin
// must come from outside the mutable validator state/backup domain, not from
// the checkpoint file itself. No remote freshness, authenticity or separately
// administered operator custody follows from a same-host checksum.
type pinnedPublicCheckpoint struct {
	HeaderHash    string `json:"headerHash"`
	Height        uint64 `json:"height"`
	NetworkID     string `json:"networkId"`
	ValidatorRoot string `json:"validatorRoot"`
}

func decodePinnedCheckpoint(raw []byte, expectedSHA string, network types.NetworkID, validatorRoot types.Hash) (*v2node.FinalityCheckpoint, error) {
	if len(raw) == 0 || len(raw) > maxTrustedCheckpointBytes ||
		len(expectedSHA) != 64 || expectedSHA != lowercaseHex(expectedSHA) {
		return nil, errPinnedCheckpoint
	}
	expected, err := hex.DecodeString(expectedSHA)
	if err != nil || len(expected) != sha256.Size {
		return nil, errPinnedCheckpoint
	}
	digest := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(digest[:], expected) != 1 {
		return nil, errPinnedCheckpoint
	}
	var record pinnedPublicCheckpoint
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, errPinnedCheckpoint
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) ||
		record.NetworkID != network.String() ||
		record.ValidatorRoot != validatorRoot.String() {
		// The canonical round trip also rejects duplicate keys, unknown
		// fields, trailing bytes, alternative escaping, and loose JSON.
		return nil, errPinnedCheckpoint
	}
	decoded, err := hex.DecodeString(record.HeaderHash)
	if err != nil || len(decoded) != 32 || record.HeaderHash != lowercaseHex(record.HeaderHash) {
		return nil, errPinnedCheckpoint
	}
	var headerHash types.Hash
	copy(headerHash[:], decoded)
	checkpoint := &v2node.FinalityCheckpoint{
		Network:       network,
		ValidatorRoot: validatorRoot,
		Height:        record.Height,
		HeaderHash:    headerHash,
	}
	if checkpoint.Validate(network, validatorRoot) != nil {
		return nil, errPinnedCheckpoint
	}
	return checkpoint, nil
}

func lowercaseHex(value string) string {
	out := []byte(value)
	for i, v := range out {
		if v >= 'A' && v <= 'Z' {
			out[i] = v + 32
		}
	}
	return string(out)
}

// loadPinnedCheckpoint requires an owner-only existing FILE and 0700 parent.
// The caller passes a 64-character digest from a separately trusted channel.
// It cannot establish that the operator actually controls that channel.
func loadPinnedCheckpoint(path, expectedSHA string, network types.NetworkID, validatorRoot types.Hash) (*v2node.FinalityCheckpoint, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errPinnedCheckpoint
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 ||
		parent.Mode()&os.ModeSymlink != 0 {
		return nil, errPinnedCheckpoint
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 ||
		before.Size() <= 0 || before.Size() > maxTrustedCheckpointBytes {
		return nil, errPinnedCheckpoint
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errPinnedCheckpoint
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errPinnedCheckpoint
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTrustedCheckpointBytes+1))
	if err != nil || len(data) > maxTrustedCheckpointBytes {
		return nil, errPinnedCheckpoint
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		return nil, errPinnedCheckpoint
	}
	return decodePinnedCheckpoint(data, expectedSHA, network, validatorRoot)
}


// trustedCheckpointOutsideMutableState verifies that the checkpoint's
// physically resolved containing directory cannot be restored by a normal
// mutable-state-dir rollback. This checks only path placement, NOT
// independence of machines, keys, operators or storage failure domains.
func trustedCheckpointOutsideMutableState(dataDir, checkpointPath string) bool {
	if !filepath.IsAbs(dataDir) || !filepath.IsAbs(checkpointPath) ||
		filepath.Clean(dataDir) != dataDir || filepath.Clean(checkpointPath) != checkpointPath {
		return false
	}
	state, err := filepath.EvalSymlinks(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		// First boot is allowed only if its immediate parent resolves
		// successfully; bootstrap will create/validate dataDir itself.
		parent, parentErr := filepath.EvalSymlinks(filepath.Dir(dataDir))
		if parentErr != nil {
			return false
		}
		state = filepath.Join(parent, filepath.Base(dataDir))
	} else if err != nil {
		return false
	}
	otherParent, err := filepath.EvalSymlinks(filepath.Dir(checkpointPath))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(state, otherParent)
	if err != nil {
		return false
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
