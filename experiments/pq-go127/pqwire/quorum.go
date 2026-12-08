package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"math"
)

var ErrQuorum = errors.New("invalid or insufficient experimental PQ voting quorum")

const MaxQuorumValidators = 4096

// Validator is a separately provisioned, network-pinned consensus roster
// entry. The trust/authentication of this roster must be established by a
// QC-certified validator-set transition OUTSIDE this experimental helper.
type Validator struct {
	PublicKey []byte
	Power     uint64
}

// VerifyExperimentalVoteQuorum validates the exact ML-DSA signatures,
// unique membership and >2/3 weighted voting power. It is not a BFT protocol:
// it does not prove a locked-round unlock rule, validator-root ancestry,
// durable signing custody or finalized state execution.
func VerifyExperimentalVoteQuorum(network [32]byte, epoch, height, round uint64, target [32]byte, roster []Validator, votes []Evidence) error {
	if network == ([32]byte{}) || target == ([32]byte{}) || height == 0 ||
		len(roster) == 0 || len(roster) > MaxQuorumValidators ||
		len(votes) == 0 || len(votes) > len(roster) {
		return ErrQuorum
	}
	members := make(map[string]uint64, len(roster))
	var total uint64
	for _, validator := range roster {
		if validator.Power == 0 || len(validator.PublicKey) != PublicKeySize {
			return ErrQuorum
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), validator.PublicKey); err != nil {
			return ErrQuorum
		}
		key := string(validator.PublicKey)
		if _, duplicate := members[key]; duplicate {
			return ErrQuorum
		}
		if total > math.MaxUint64-validator.Power {
			return ErrQuorum
		}
		total += validator.Power
		members[key] = validator.Power
	}
	// floor(2*total/3) + 1, expressed without 2*total overflow.
	required := total - (total-1)/3
	seen := make(map[string]struct{}, len(votes))
	var signedPower uint64
	for _, vote := range votes {
		if vote.Purpose != PurposeVote || vote.Network != network ||
			vote.Epoch != epoch || vote.Height != height || vote.Round != round ||
			!bytes.Equal(vote.Target[:], target[:]) ||
			len(vote.PublicKey) != PublicKeySize {
			return ErrQuorum
		}
		key := string(vote.PublicKey)
		power, ok := members[key]
		if !ok {
			return ErrQuorum
		}
		if _, duplicate := seen[key]; duplicate {
			return ErrQuorum
		}
		seen[key] = struct{}{}
		if err := vote.VerifyCryptographic(network, epoch, PurposeVote); err != nil {
			return ErrQuorum
		}
		// signedPower cannot overflow because unique recognized voters form
		// a subset of a roster whose total power was checked above.
		signedPower += power
	}
	if signedPower < required {
		return ErrQuorum
	}
	return nil
}
