//go:build linux

package pqwire

import (
	"bytes"
	"context"
)

// ExperimentalAnchoredFloorStore is a provider-neutral research boundary.
// The operator must supply an authenticated, independently controlled,
// linearizable, nonrollbackable CAS store. Each identity is scoped by
// the exact genesis pin and public key. Inputs/outputs are canonical
// ZSA3 bytes. CAS must compare the complete expected record and commit
// exactly the supplied successor or fail; never initialize on CAS.
// Load must return the actual durable record, not a cached acknowledgement.
// No implementation of those distributed custody properties is implied.
type ExperimentalAnchoredFloorStore interface {
	Load(ctx context.Context, pin ExperimentalGenesisPin, key []byte) ([]byte, error)
	CompareAndSwap(ctx context.Context, pin ExperimentalGenesisPin, key, expected, next []byte) error
}

// OpenExperimentalAnchoredValidatorWithFloor requires exact agreement
// between an independently supplied trusted opening record, local disk,
// and the external floor. All subsequent vote and advance methods on
// THIS handle must retain the successor before returning evidence.
// The caller must exclusively use this mode for its key; local-only
// research APIs and raw private key access cannot enforce that policy.
func OpenExperimentalAnchoredValidatorWithFloor(ctx context.Context, dir string, expected ExperimentalAnchoredValidatorRecord, store ExperimentalAnchoredFloorStore) (*ExperimentalAnchoredValidator, error) {
	if ctx == nil || ctx.Err() != nil || store == nil {
		return nil, ErrExperimentalFencing
	}
	v, err := OpenExperimentalAnchoredValidator(dir, expected)
	if err != nil || verifyAnchoredFloor(ctx, store, expected) != nil {
		return nil, ErrExperimentalFencing
	}
	v.floor = store
	return v, nil
}

func verifyAnchoredFloor(ctx context.Context, store ExperimentalAnchoredFloorStore, r ExperimentalAnchoredValidatorRecord) error {
	if ctx.Err() != nil {
		return ErrExperimentalFencing
	}
	expected, err := r.MarshalBinary()
	if err != nil {
		return ErrExperimentalFencing
	}
	got, err := store.Load(ctx, r.GenesisPin, append([]byte(nil), r.Journal.ValidatorPublicKey...))
	if err != nil || ctx.Err() != nil || !bytes.Equal(got, expected) {
		return ErrExperimentalFencing
	}
	return nil
}

// Called under the stable local lock AFTER the local successor has
// been synced/read back and the handle consumed, BEFORE signing or
// acknowledging advancement. An error may leave the local or external
// floor advanced. No signature, automatic adoption, retry or rollback.
func (v *ExperimentalAnchoredValidator) retainSuccessor(ctx context.Context, prior, next ExperimentalAnchoredValidatorRecord) error {
	if ctx.Err() != nil {
		return ErrExperimentalFencing
	}
	if v.floor == nil {
		return nil
	}
	if !validAnchoredRoundFloorSuccessor(prior, next) || prior.GenesisPin != next.GenesisPin ||
		!bytes.Equal(prior.Journal.ValidatorPublicKey, next.Journal.ValidatorPublicKey) ||
		next.Journal.Revision != prior.Journal.Revision+1 ||
		next.Journal.PreviousDigest != prior.Journal.Digest || next.PreviousDigest != prior.Digest {
		return ErrExperimentalFencing
	}
	oldRaw, err := prior.MarshalBinary()
	if err != nil {
		return ErrExperimentalFencing
	}
	newRaw, err := next.MarshalBinary()
	if err != nil {
		return ErrExperimentalFencing
	}
	if err := v.floor.CompareAndSwap(ctx, prior.GenesisPin, append([]byte(nil), prior.Journal.ValidatorPublicKey...), oldRaw, newRaw); err != nil {
		return ErrExperimentalFencing
	}
	return verifyAnchoredFloor(ctx, v.floor, next)
}
