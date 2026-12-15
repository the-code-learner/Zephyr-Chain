//go:build linux

package pqwire

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// ExperimentalLocalFloorResponderJournal is a bounded, single-host
// research reservation store, scoped to one pinned floor channel.
// No eviction, implicit provisioning or recovery from a missing file.
// Trusted local directory and OS only; cloning, rollback or deletion
// by an operator can still defeat the reservation history.
type ExperimentalLocalFloorResponderJournal struct {
	dir       string
	namespace [32]byte
}

const experimentalFloorReplayNamespaceFile = "namespace.zfr3"
const maxExperimentalFloorReplayReservations = 4096

// ProvisionExperimentalLocalFloorResponderJournal is an explicit
// ONE-TIME operator action for a fresh transport responder identity.
// Never reuse it to recover missing state for an existing identity.
func ProvisionExperimentalLocalFloorResponderJournal(dir string, pin ExperimentalGenesisPin, validator, client, server []byte) error {
	channel, err := newExperimentalFloorChannel(pin, validator, client, server)
	if err != nil {
		return ErrExperimentalFencing
	}
	return withLocalValidatorLock(dir, func() error {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || entries[0].Name() != localValidatorLock {
			return ErrExperimentalFencing
		}
		return publishExperimentalFinalityArchiveFile(dir, filepath.Join(dir, experimentalFloorReplayNamespaceFile), channel.network[:])
	})
}

func OpenExperimentalLocalFloorResponderJournal(dir string, pin ExperimentalGenesisPin, validator, client, server []byte) (*ExperimentalLocalFloorResponderJournal, error) {
	channel, err := newExperimentalFloorChannel(pin, validator, client, server)
	if err != nil {
		return nil, ErrExperimentalFencing
	}
	j := &ExperimentalLocalFloorResponderJournal{dir: dir, namespace: channel.network}
	if err := withLocalValidatorLock(dir, func() error {
		_, err := j.check()
		return err
	}); err != nil {
		return nil, ErrExperimentalFencing
	}
	return j, nil
}

// Caller holds the stable lock. Canonical filename and contents bind
// every reservation; reject malformed entries and namespace mismatch.
// This is deliberately bounded research storage, not a scalable DB.
func (j *ExperimentalLocalFloorResponderJournal) check() (int, error) {
	raw, err := readExperimentalFinalityArchiveBytes(j.dir, filepath.Join(j.dir, experimentalFloorReplayNamespaceFile))
	if err != nil || !bytes.Equal(raw, j.namespace[:]) {
		return 0, ErrExperimentalFencing
	}
	entries, err := os.ReadDir(j.dir)
	if err != nil || len(entries) > maxExperimentalFloorReplayReservations+2 {
		return 0, ErrExperimentalFencing
	}
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if name == localValidatorLock || name == experimentalFloorReplayNamespaceFile {
			continue
		}
		if !strings.HasPrefix(name, "request-") {
			return 0, ErrExperimentalFencing
		}
		digest, err := hex.DecodeString(strings.TrimPrefix(name, "request-"))
		if err != nil || len(digest) != 32 || name != "request-"+hex.EncodeToString(digest) || bytes.Equal(digest, make([]byte, 32)) {
			return 0, ErrExperimentalFencing
		}
		raw, err := readExperimentalFinalityArchiveBytes(j.dir, filepath.Join(j.dir, name))
		if err != nil || !bytes.Equal(raw, digest) {
			return 0, ErrExperimentalFencing
		}
		count++
	}
	return count, nil
}

func (j *ExperimentalLocalFloorResponderJournal) ReserveExperimentalPeerRequest(digest [32]byte) (bool, error) {
	if j == nil || digest == ([32]byte{}) {
		return false, ErrExperimentalPeerAuth
	}
	err := withLocalValidatorLock(j.dir, func() error {
		count, err := j.check()
		if err != nil || count >= maxExperimentalFloorReplayReservations {
			return ErrExperimentalFencing
		}
		path := filepath.Join(j.dir, "request-"+hex.EncodeToString(digest[:]))
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return ErrExperimentalFencing
		}
		// Durable publication before any responder signature. Failure
		// may burn the request. Never remove an uncertain reservation.
		return publishExperimentalFinalityArchiveFile(j.dir, path, digest[:])
	})
	if err != nil {
		return false, ErrExperimentalPeerAuth
	}
	return true, nil
}
