package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sort"
)

var ErrRoster = errors.New("invalid or unpinned experimental PQ validator roster")

const rosterDomain = "zephyr/v3/validator-roster/experimental/1"

// RosterCommitment deterministically hashes the fully specified network,
// epoch, membership and powers, sorted by exact public key bytes.
//
// Security boundary: a commitment is just a digest. The expected digest
// MUST be authenticated by independently verified genesis or historical QC
// ancestry before it can ever be trusted. This helper CANNOT establish that.
func RosterCommitment(network [32]byte, epoch uint64, validators []Validator) ([32]byte, error) {
	if network == ([32]byte{}) || len(validators) == 0 || len(validators) > MaxQuorumValidators {
		return [32]byte{}, ErrRoster
	}
	ordered := append([]Validator(nil), validators...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	var total uint64
	for i, v := range ordered {
		if v.Power == 0 || len(v.PublicKey) != PublicKeySize {
			return [32]byte{}, ErrRoster
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), v.PublicKey); err != nil {
			return [32]byte{}, ErrRoster
		}
		if i > 0 && bytes.Equal(ordered[i-1].PublicKey, v.PublicKey) {
			return [32]byte{}, ErrRoster
		}
		if total > math.MaxUint64-v.Power {
			return [32]byte{}, ErrRoster
		}
		total += v.Power
	}
	h := sha256.New()
	h.Write([]byte(rosterDomain))
	h.Write([]byte{0}) // prevent domain/payload concatenation ambiguity
	h.Write(network[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], epoch)
	h.Write(n[:])
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(ordered)))
	h.Write(count[:])
	for _, validator := range ordered {
		h.Write(validator.PublicKey)
		binary.BigEndian.PutUint64(n[:], validator.Power)
		h.Write(n[:])
	}
	var commitment [32]byte
	copy(commitment[:], h.Sum(nil))
	return commitment, nil
}

// VerifyPinnedExperimentalVoteQuorum additionally checks an expected roster
// commitment. expectedRoot must originate from a separate authenticated trust
// chain. A self-computed digest supplied by an untrusted peer is insufficient.
func VerifyPinnedExperimentalVoteQuorum(
	network [32]byte, epoch, height, round uint64, target [32]byte,
	expectedRoot [32]byte, roster []Validator, votes []Evidence,
) error {
	if expectedRoot == ([32]byte{}) {
		return ErrRoster
	}
	actualRoot, err := RosterCommitment(network, epoch, roster)
	if err != nil || actualRoot != expectedRoot {
		return ErrRoster
	}
	return VerifyExperimentalVoteQuorum(network, epoch, height, round, target, roster, votes)
}
