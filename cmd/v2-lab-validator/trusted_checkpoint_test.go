package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

func testLabCheckpoint(t *testing.T) (string, []byte, string, types.NetworkID, types.Hash) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	net := types.NetworkID{1, 2}
	validatorRoot := types.Hash{3, 4}
	head := types.Hash{5, 6}
	record := pinnedPublicCheckpoint{
		HeaderHash: head.String(), Height: 4, NetworkID: net.String(),
		ValidatorRoot: validatorRoot.String(),
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "independently-pinned-public-checkpoint.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return path, raw, hex.EncodeToString(sum[:]), net, validatorRoot
}

func TestPinnedPublicCheckpointRequiresCanonicalDigestAndExactTrustAnchor(t *testing.T) {
	path, raw, sha, network, validatorRoot := testLabCheckpoint(t)
	got, err := loadPinnedCheckpoint(path, sha, network, validatorRoot)
	if err != nil || got.Height != 4 || got.Network != network ||
		got.ValidatorRoot != validatorRoot || got.HeaderHash != (types.Hash{5, 6}) {
		t.Fatalf("valid exactly source-pinned operator checkpoint rejected: %#v %v", got, err)
	}
	for name, modify := range map[string]func(*pinnedPublicCheckpoint){
		"wrong network":    func(p *pinnedPublicCheckpoint) { p.NetworkID = (types.NetworkID{9}).String() },
		"wrong roster":     func(p *pinnedPublicCheckpoint) { p.ValidatorRoot = (types.Hash{9}).String() },
		"zero height":      func(p *pinnedPublicCheckpoint) { p.Height = 0 },
		"zero header":      func(p *pinnedPublicCheckpoint) { p.HeaderHash = (types.Hash{}).String() },
		"uppercase header": func(p *pinnedPublicCheckpoint) { p.HeaderHash = "A" + p.HeaderHash[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			var object pinnedPublicCheckpoint
			if err := json.Unmarshal(raw, &object); err != nil {
				t.Fatal(err)
			}
			modify(&object)
			mutated, err := json.Marshal(object)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(mutated)
			if _, err := decodePinnedCheckpoint(mutated, hex.EncodeToString(digest[:]),
				network, validatorRoot); !errors.Is(err, errPinnedCheckpoint) {
				t.Fatalf("unauthorized foreign or zero checkpoint accepted: %v", err)
			}
		})
	}
}

func TestPinnedPublicCheckpointRejectsUnreviewedBytesEvenWithMatchingDigest(t *testing.T) {
	_, raw, good, network, root := testLabCheckpoint(t)
	for _, bad := range [][]byte{
		append([]byte(" "), raw...),
		append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`"height":4`), []byte(`"height":3`), 1),
		bytes.Replace(raw, []byte(`"height":4`), []byte(`"height":4,"height":4`), 1),
		bytes.Replace(raw, []byte(`"height":4`), []byte(`"extra":1,"height":4`), 1),
		[]byte(`{"height":4}`),
		bytes.Repeat([]byte{0x41}, maxTrustedCheckpointBytes+1),
	} {
		sum := sha256.Sum256(bad)
		if !bytes.Equal(bad, bytes.Replace(raw, []byte(`"height":4`), []byte(`"height":3`), 1)) {
			// Tampered but re-pinned noncanonical or incomplete bytes MUST fail.
			if _, err := decodePinnedCheckpoint(bad, hex.EncodeToString(sum[:]), network, root); !errors.Is(err, errPinnedCheckpoint) {
				t.Fatalf("unreviewed or ambiguous canonical checkpoint accepted: %q", bad[:min(len(bad), 96)])
			}
		}
		if _, err := decodePinnedCheckpoint(bad, good, network, root); !errors.Is(err, errPinnedCheckpoint) {
			t.Fatal("digest mismatch accepted: operators could swap checkpoint bytes")
		}
	}
	// A fully canonical, freshly re-pinned height-3 file is a different
	// OPERATOR trust input. A SHA pin is no independent freshness attestation:
	// this is deliberately accepted and remains a mainnet custody blocker.
	var record pinnedPublicCheckpoint
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	record.Height = 3
	changed, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(changed)
	result, err := decodePinnedCheckpoint(changed, hex.EncodeToString(hash[:]), network, root)
	if err != nil || result.Height != 3 {
		t.Fatal("operator-repinned canonical checkpoint not accepted as a local lab trust input")
	}
}

func TestPinnedPublicCheckpointRejectsWorldReadableSymlinkAndPathSwaps(t *testing.T) {
	path, _, sha, network, validatorRoot := testLabCheckpoint(t)
	for _, name := range []string{
		"file world readable", "parent group readable", "symlinked source file",
	} {
		t.Run(name, func(t *testing.T) {
			// Independent fixture per adversarial case avoids mutating other tests.
			local, _, _, _, _ := testLabCheckpoint(t)
			switch name {
			case "file world readable":
				if err := os.Chmod(local, 0644); err != nil {
					t.Fatal(err)
				}
			case "parent group readable":
				if err := os.Chmod(filepath.Dir(local), 0750); err != nil {
					t.Fatal(err)
				}
			case "symlinked source file":
				old := local + ".real"
				if err := os.Rename(local, old); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(old, local); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := loadPinnedCheckpoint(local, sha, network, validatorRoot); !errors.Is(err, errPinnedCheckpoint) {
				t.Fatalf("insecure source accepted: %s %v", name, err)
			}
		})
	}
	// A path which is not an immutable absolute canonical file must refuse.
	for _, bad := range []string{"checkpoint.json", "", path + "/../checkpoint.json"} {
		if _, err := loadPinnedCheckpoint(bad, sha, network, validatorRoot); !errors.Is(err, errPinnedCheckpoint) {
			t.Fatalf("noncanonical checkpoint location accepted: %s", bad)
		}
	}
}

func TestOperatorPinnedCheckpointMustStayOutsideMutableState(t *testing.T) {
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, "mutable-v2-state")
	externalDir := filepath.Join(workspace, "operator-public-floor")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(externalDir, 0700); err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(externalDir, "checkpoint.json")
	if !trustedCheckpointOutsideMutableState(dataDir, checkpoint) {
		t.Fatal("separately placed public checkpoint rejected")
	}
	internal := filepath.Join(dataDir, "hidden", "checkpoint.json")
	if trustedCheckpointOutsideMutableState(dataDir, internal) {
		t.Fatal("mutable rollback tree could replace its own trust input")
	}
	if trustedCheckpointOutsideMutableState(dataDir, filepath.Join(dataDir, "checkpoint.json")) {
		t.Fatal("same directory accepted as independent checkpoint")
	}
	if trustedCheckpointOutsideMutableState("relative", checkpoint) {
		t.Fatal("nonabsolute mutable directory accepted")
	}
	symlinkDir := filepath.Join(workspace, "alias-data")
	if err := os.Symlink(dataDir, symlinkDir); err != nil {
		t.Fatal(err)
	}
	if trustedCheckpointOutsideMutableState(dataDir, filepath.Join(symlinkDir, "checkpoint.json")) {
		t.Fatal("symlinked external checkpoint parent resolved INSIDE mutable state")
	}
	// The signer bootstrap allows a first-run empty dataDir whose parent
	// already exists. That path is still compared canonically.
	if err := os.Remove(dataDir); err != nil {
		t.Fatal(err)
	}
	if !trustedCheckpointOutsideMutableState(dataDir, checkpoint) {
		t.Fatal("first-boot mutable dir falsely rejected")
	}
}
