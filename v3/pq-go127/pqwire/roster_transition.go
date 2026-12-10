package pqwire

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

var ErrRosterTransition = errors.New("invalid or unauthorized experimental PQ roster transition")

const rosterTransitionDomain = "zephyr/v3/validator-roster-transition/1"

// RosterTransition models an OFFLINE, single-epoch validator-set update.
// The old, independently authenticated roster must approve a commitment
// to the entire next roster at a strictly increasing activation height.
// This is NOT a QC-finalized transition, a ledger state machine, or
// independently nonrollbackable operator custody.
type RosterTransition struct {
	Network          [32]byte
	FromEpoch        uint64
	ToEpoch          uint64
	ActivationHeight  uint64
	FromRoot          [32]byte
	ToRoot            [32]byte
	NextRoster        []Validator
	Approvals         []Evidence
}

// RosterTransitionDigest is a domain-separated digest of the *entire*
// authorized transition: chain, old/new epochs, activation height and both
// roster roots. The ToRoot is separately computed from NextRoster, whose
// membership and voting powers are committed by RosterCommitment.
func RosterTransitionDigest(network [32]byte, fromEpoch, toEpoch, activationHeight uint64, fromRoot, toRoot [32]byte) ([32]byte, error) {
	if network == ([32]byte{}) || fromRoot == ([32]byte{}) || toRoot == ([32]byte{}) ||
		fromEpoch == math.MaxUint64 || toEpoch != fromEpoch+1 || activationHeight == 0 {
		return [32]byte{}, ErrRosterTransition
	}
	h := sha256.New()
	h.Write([]byte(rosterTransitionDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var n [8]byte
	for _, v := range []uint64{fromEpoch, toEpoch, activationHeight} {
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	h.Write(fromRoot[:])
	h.Write(toRoot[:])
	var target [32]byte
	copy(target[:], h.Sum(nil))
	return target, nil
}

// VerifyPinnedExperimentalRosterTransition verifies real ML-DSA-65 approvals
// by >2/3 OLD voting power, not by the untrusted new committee. The old root
// is independently pinned by the caller and checked against the exact old
// roster before any approval can authorize a new membership. A separate BFT
// state machine must still prove that activationHeight is QC-FINALIZED.
func VerifyPinnedExperimentalRosterTransition(
	network [32]byte, oldEpoch, previousHeight uint64,
	trustedOldRoot [32]byte, oldRoster []Validator, t RosterTransition,
) error {
	if t.Network != network || t.FromEpoch != oldEpoch ||
		t.FromRoot != trustedOldRoot || t.ActivationHeight <= previousHeight ||
		len(t.Approvals) == 0 || len(t.Approvals) > len(oldRoster) {
		return ErrRosterTransition
	}
	target, err := RosterTransitionDigest(
		t.Network, t.FromEpoch, t.ToEpoch, t.ActivationHeight, t.FromRoot, t.ToRoot,
	)
	if err != nil {
		return err
	}
	oldRoot, err := RosterCommitment(network, oldEpoch, oldRoster)
	if err != nil || oldRoot != trustedOldRoot {
		return ErrRosterTransition
	}
	nextRoot, err := RosterCommitment(network, t.ToEpoch, t.NextRoster)
	if err != nil || nextRoot != t.ToRoot {
		return ErrRosterTransition
	}
	members := make(map[string]uint64, len(oldRoster))
	var total uint64
	for _, member := range oldRoster {
		// OldRoster has been checked for distinct keys, nonzero power,
		// nonoverflowing total and exact authenticated root above.
		members[string(member.PublicKey)] = member.Power
		total += member.Power
	}
	needed := total - (total-1)/3
	seen := make(map[string]struct{}, len(t.Approvals))
	var signedPower uint64
	for _, approval := range t.Approvals {
		if approval.Purpose != PurposeRosterTransition || approval.Network != network ||
			approval.Epoch != oldEpoch || approval.Height != t.ActivationHeight ||
			approval.Round != 0 || approval.Target != target {
			return ErrRosterTransition
		}
		key := string(approval.PublicKey)
		power, ok := members[key]
		if !ok {
			return ErrRosterTransition
		}
		if _, duplicate := seen[key]; duplicate {
			return ErrRosterTransition
		}
		seen[key] = struct{}{}
		if err := approval.VerifyCryptographic(network, oldEpoch, PurposeRosterTransition); err != nil {
			return ErrRosterTransition
		}
		// Unique old-roster signer power cannot overflow validated total.
		signedPower += power
	}
	if signedPower < needed {
		return ErrRosterTransition
	}
	return nil
}

// VerifyPinnedExperimentalRosterLineage accepts ONLY contiguous epochs
// following an independently authenticated starting root and roster.
// It also requires an independently pinned FINAL epoch/root, so peers
// cannot silently truncate or downgrade a chain by omitting transitions.
// Neither independent pin establishes QC FINALITY: live activation heights,
// BFT lock rules, signer fencing and state transitions remain external gates.
func VerifyPinnedExperimentalRosterLineage(
	network [32]byte, startEpoch, startHeight uint64,
	startRoot [32]byte, startRoster []Validator,
	transitions []RosterTransition,
	expectedFinalEpoch uint64, expectedFinalRoot [32]byte,
) error {
	if len(transitions) > MaxQuorumValidators ||
		expectedFinalEpoch < startEpoch || expectedFinalRoot == ([32]byte{}) {
		return ErrRosterTransition
	}
	actualRoot, err := RosterCommitment(network, startEpoch, startRoster)
	if err != nil || actualRoot != startRoot {
		return ErrRosterTransition
	}
	epoch, height, root, roster := startEpoch, startHeight, startRoot, startRoster
	for _, tr := range transitions {
		if err := VerifyPinnedExperimentalRosterTransition(
			network, epoch, height, root, roster, tr,
		); err != nil {
			return err
		}
		epoch, height, root, roster = tr.ToEpoch, tr.ActivationHeight, tr.ToRoot, tr.NextRoster
	}
	if epoch != expectedFinalEpoch || root != expectedFinalRoot {
		return ErrRosterTransition
	}
	return nil
}
