//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"math"
)

const anchoredFloorState = "floor.zsa3"

// ExperimentalLocalAnchoredFloorStore is a single-host, filesystem-only
// implementation of the floor interface. It is NOT the independently
// administered, nonrollbackable production floor. The directory must
// be dedicated, exclusively controlled, on a trusted local filesystem,
// and never restored or cloned. No key is kept here. One directory is
// one enrolled genesis/key identity. CAS never implicitly provisions.
type ExperimentalLocalAnchoredFloorStore struct {
	dir string
}

func NewExperimentalLocalAnchoredFloorStore(dir string) *ExperimentalLocalAnchoredFloorStore {
	return &ExperimentalLocalAnchoredFloorStore{dir: dir}
}

func readLocalAnchoredFloor(dir string) (ExperimentalAnchoredValidatorRecord, error) {
	if !absentValidatorRecord(dir, anchoredValidatorState) || !absentValidatorRecord(dir, localValidatorState) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	return readAnchoredRecordFile(dir, anchoredFloorState)
}

// ProvisionLocalExperimentalAnchoredFloor accepts a one-time operator
// authorized, authenticated initial record. It does not prove that the
// operator has never enrolled this key in another directory or host.
func ProvisionLocalExperimentalAnchoredFloor(ctx context.Context, dir string, r ExperimentalAnchoredValidatorRecord, h ExperimentalValidatorHistory, pending bool) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrExperimentalFencing
	}
	return withLocalValidatorLock(dir, func() error {
		if ctx.Err() != nil || r.Journal.Revision != 1 || (!pending && r.Parent.Height != 0) ||
			!absentValidatorRecord(dir, anchoredFloorState) || !absentValidatorRecord(dir, anchoredValidatorState) ||
			!absentValidatorRecord(dir, localValidatorState) || verifyAnchoredValidatorParent(r, h, pending) != nil ||
			(pending && !freshActivationKey(r.Journal.ValidatorPublicKey, h)) {
			return ErrExperimentalFencing
		}
		if writeAnchoredRecordFile(dir, anchoredFloorState, r) != nil || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		return nil
	})
}

func (s *ExperimentalLocalAnchoredFloorStore) Load(ctx context.Context, pin ExperimentalGenesisPin, key []byte) ([]byte, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || len(key) != PublicKeySize {
		return nil, ErrExperimentalFencing
	}
	var raw []byte
	err := withLocalValidatorLock(s.dir, func() error {
		r, err := readLocalAnchoredFloor(s.dir)
		if err != nil || ctx.Err() != nil || r.GenesisPin != pin || !bytes.Equal(r.Journal.ValidatorPublicKey, key) {
			return ErrExperimentalFencing
		}
		raw, err = r.MarshalBinary()
		return err
	})
	if err != nil || ctx.Err() != nil {
		return nil, ErrExperimentalFencing
	}
	return raw, nil
}

func (s *ExperimentalLocalAnchoredFloorStore) CompareAndSwap(ctx context.Context, pin ExperimentalGenesisPin, key, expected, next []byte) error {
	if s == nil || ctx == nil || ctx.Err() != nil || len(key) != PublicKeySize {
		return ErrExperimentalFencing
	}
	prior, err := ParseExperimentalAnchoredValidatorRecord(expected)
	if err != nil || prior.GenesisPin != pin || !bytes.Equal(prior.Journal.ValidatorPublicKey, key) ||
		prior.Journal.Revision == math.MaxUint64 {
		return ErrExperimentalFencing
	}
	successor, err := ParseExperimentalAnchoredValidatorRecord(next)
	if err != nil || !validAnchoredRoundFloorSuccessor(prior, successor) || successor.GenesisPin != pin || !bytes.Equal(successor.Journal.ValidatorPublicKey, key) ||
		successor.Journal.Revision != prior.Journal.Revision+1 ||
		successor.PreviousDigest != prior.Digest || successor.Journal.PreviousDigest != prior.Journal.Digest {
		return ErrExperimentalFencing
	}
	// The signer is responsible for authenticating the proposal and
	// lock transition. This floor accepts exact canonical successors
	// from an authorized caller; it is not itself a consensus verifier.
	return withLocalValidatorLock(s.dir, func() error {
		current, err := readLocalAnchoredFloor(s.dir)
		if err != nil || ctx.Err() != nil || !equalAnchoredValidator(current, prior) {
			return ErrExperimentalFencing
		}
		if writeAnchoredRecordFile(s.dir, anchoredFloorState, successor) != nil || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		return nil
	})
}
