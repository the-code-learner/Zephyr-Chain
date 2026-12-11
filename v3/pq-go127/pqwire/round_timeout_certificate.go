package pqwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sort"
)

var ErrExperimentalRoundTimeout = errors.New("invalid or unpinned experimental V3 ML-DSA round timeout proof")

const (
	experimentalRoundTimeoutDomain = "zephyr/v3/experimental/round-timeout-parent/1"
	roundTimeoutHeaderSize         = 4 + 32 + 8 + 8 + 8 + 32 + 32 + 2
	MaxRoundTimeoutBytes           = roundTimeoutHeaderSize + MaxQuorumValidators*certificateEntrySize
)

var roundTimeoutMagic = [4]byte{'Z', 'T', 'C', '3'}

// ExperimentalRoundTimeoutTarget is a nonzero, canonical FIPS204
// timeout signing target. It binds the PREVIOUS, independently pinned
// finalized checkpoint, active validator roster, exact height, epoch,
// round and complete parent account-state root. It never means "nil
// block" or "unlock"; a timeout is only a request to enter round+1.
// A peer's supplied parent/roster/state is NOT a trustworthy pin.
func ExperimentalRoundTimeoutTarget(
	parent ExperimentalCheckpoint, parentStateRoot [32]byte, round uint64,
) ([32]byte, error) {
	if parent.Network == ([32]byte{}) || parent.BlockHash == ([32]byte{}) ||
		parent.ActiveRosterRoot == ([32]byte{}) ||
		parentStateRoot == ([32]byte{}) || parent.Height == math.MaxUint64 ||
		round == math.MaxUint64 {
		return [32]byte{}, ErrExperimentalRoundTimeout
	}
	h := sha256.New()
	h.Write([]byte(experimentalRoundTimeoutDomain))
	h.Write([]byte{0})
	h.Write(parent.Network[:])
	var n [8]byte
	for _, v := range []uint64{parent.ActiveEpoch, parent.Height + 1, round} {
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	h.Write(parent.BlockHash[:])
	h.Write(parent.ActiveRosterRoot[:])
	h.Write(parentStateRoot[:])
	var target [32]byte
	copy(target[:], h.Sum(nil))
	return target, nil
}

// ExperimentalRoundTimeoutCertificate (ZTC3) is a canonical, bounded
// distinct-phase FIPS204 certificate over the PARENT's verified round
// timeout target. It is not ZPC3 PREVOTE or PRECOMMIT, and its distinct
// signing context also makes a same-target signature non-interchangeable.
// A 2/3 timeout quorum is a round-advance precondition only, NOT a
// finality proof, validRound/POL unlock or proof of elapsed wall time.
type ExperimentalRoundTimeoutCertificate struct {
	Network    [32]byte
	Epoch      uint64
	Height     uint64
	Round      uint64
	Target     [32]byte
	RosterRoot [32]byte
	Signers    []IndexedVote
}

func (c ExperimentalRoundTimeoutCertificate) validateShape() error {
	if c.Network == ([32]byte{}) || c.Height == 0 ||
		c.Target == ([32]byte{}) || c.RosterRoot == ([32]byte{}) ||
		c.Round == math.MaxUint64 ||
		len(c.Signers) == 0 || len(c.Signers) > MaxQuorumValidators {
		return ErrExperimentalRoundTimeout
	}
	for i, v := range c.Signers {
		if int(v.Index) >= MaxQuorumValidators ||
			len(v.Signature) != SignatureSize ||
			(i > 0 && v.Index <= c.Signers[i-1].Index) {
			return ErrExperimentalRoundTimeout
		}
	}
	return nil
}

// MarshalBinary uses strict ZTC3 framing, distinct from all V2/ZQC3
// and V3/ZPC3 certificate formats; each signature is fixed-width.
func (c ExperimentalRoundTimeoutCertificate) MarshalBinary() ([]byte, error) {
	if c.validateShape() != nil {
		return nil, ErrExperimentalRoundTimeout
	}
	raw := make([]byte, roundTimeoutHeaderSize+len(c.Signers)*certificateEntrySize)
	copy(raw[:4], roundTimeoutMagic[:])
	copy(raw[4:36], c.Network[:])
	binary.BigEndian.PutUint64(raw[36:44], c.Epoch)
	binary.BigEndian.PutUint64(raw[44:52], c.Height)
	binary.BigEndian.PutUint64(raw[52:60], c.Round)
	copy(raw[60:92], c.Target[:])
	copy(raw[92:124], c.RosterRoot[:])
	binary.BigEndian.PutUint16(raw[124:126], uint16(len(c.Signers)))
	offset := roundTimeoutHeaderSize
	for _, v := range c.Signers {
		binary.BigEndian.PutUint16(raw[offset:offset+2], v.Index)
		copy(raw[offset+2:offset+certificateEntrySize], v.Signature)
		offset += certificateEntrySize
	}
	return raw, nil
}

func ParseExperimentalRoundTimeoutCertificate(raw []byte) (ExperimentalRoundTimeoutCertificate, error) {
	if len(raw) < roundTimeoutHeaderSize || len(raw) > MaxRoundTimeoutBytes ||
		!bytes.Equal(raw[:4], roundTimeoutMagic[:]) {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	count := int(binary.BigEndian.Uint16(raw[124:126]))
	if count == 0 || count > MaxQuorumValidators ||
		len(raw) != roundTimeoutHeaderSize+count*certificateEntrySize {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	c := ExperimentalRoundTimeoutCertificate{
		Epoch:   binary.BigEndian.Uint64(raw[36:44]),
		Height:  binary.BigEndian.Uint64(raw[44:52]),
		Round:   binary.BigEndian.Uint64(raw[52:60]),
		Signers: make([]IndexedVote, count),
	}
	copy(c.Network[:], raw[4:36])
	copy(c.Target[:], raw[60:92])
	copy(c.RosterRoot[:], raw[92:124])
	offset := roundTimeoutHeaderSize
	for i := range c.Signers {
		c.Signers[i].Index = binary.BigEndian.Uint16(raw[offset : offset+2])
		c.Signers[i].Signature = append([]byte(nil),
			raw[offset+2:offset+certificateEntrySize]...)
		offset += certificateEntrySize
	}
	if c.validateShape() != nil {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	return c, nil
}

// VerifyPinnedExperimentalRoundTimeoutCertificate requires STRICT >2/3
// weighted, unique, real PurposeRoundTimeout ML-DSA signatures from a
// roster whose commitment is independently pinned in the previous
// trusted checkpoint. No validator-key role substitution is allowed.
func VerifyPinnedExperimentalRoundTimeoutCertificate(
	c ExperimentalRoundTimeoutCertificate,
	parent ExperimentalCheckpoint,
	parentStateRoot [32]byte, roster []Validator,
) error {
	if c.validateShape() != nil ||
		parent.Height == math.MaxUint64 ||
		c.Network != parent.Network || c.Epoch != parent.ActiveEpoch ||
		c.Height != parent.Height+1 ||
		c.RosterRoot != parent.ActiveRosterRoot {
		return ErrExperimentalRoundTimeout
	}
	target, err := ExperimentalRoundTimeoutTarget(parent, parentStateRoot, c.Round)
	if err != nil || c.Target != target {
		return ErrExperimentalRoundTimeout
	}
	root, err := RosterCommitment(parent.Network, parent.ActiveEpoch, roster)
	if err != nil || root != parent.ActiveRosterRoot {
		return ErrExperimentalRoundTimeout
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	var total uint64
	for _, v := range ordered {
		total += v.Power
	}
	needed := total - (total-1)/3
	var power uint64
	for _, v := range c.Signers {
		if int(v.Index) >= len(ordered) {
			return ErrExperimentalRoundTimeout
		}
		signer := ordered[v.Index]
		e := Evidence{
			Purpose: PurposeRoundTimeout, Network: c.Network,
			Epoch: c.Epoch, Height: c.Height, Round: c.Round,
			Target: c.Target, PublicKey: signer.PublicKey,
			Signature: v.Signature,
		}
		if e.VerifyCryptographic(c.Network, c.Epoch, PurposeRoundTimeout) != nil {
			return ErrExperimentalRoundTimeout
		}
		power += signer.Power
	}
	if power < needed {
		return ErrExperimentalRoundTimeout
	}
	return nil
}

// BuildExperimentalRoundTimeoutCertificate enforces the full quorum
// before constructing canonical ZTC3. Trusted parent pins and roster
// must come from local trust, not the alleged timeout signatures.
func BuildExperimentalRoundTimeoutCertificate(
	parent ExperimentalCheckpoint, parentStateRoot [32]byte,
	round uint64, roster []Validator, votes []Evidence,
) (ExperimentalRoundTimeoutCertificate, error) {
	if len(votes) == 0 || len(votes) > len(roster) ||
		len(votes) > MaxQuorumValidators {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	target, err := ExperimentalRoundTimeoutTarget(parent, parentStateRoot, round)
	if err != nil {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	root, err := RosterCommitment(parent.Network, parent.ActiveEpoch, roster)
	if err != nil || root != parent.ActiveRosterRoot {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	indices := make(map[string]uint16, len(ordered))
	for i, v := range ordered {
		indices[string(v.PublicKey)] = uint16(i)
	}
	out := ExperimentalRoundTimeoutCertificate{
		Network: parent.Network, Epoch: parent.ActiveEpoch,
		Height: parent.Height + 1, Round: round, Target: target,
		RosterRoot: parent.ActiveRosterRoot,
		Signers:    make([]IndexedVote, 0, len(votes)),
	}
	for _, v := range votes {
		index, ok := indices[string(v.PublicKey)]
		if !ok || v.Purpose != PurposeRoundTimeout ||
			v.Network != out.Network || v.Epoch != out.Epoch ||
			v.Height != out.Height || v.Round != out.Round ||
			v.Target != target {
			return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
		}
		out.Signers = append(out.Signers, IndexedVote{
			Index: index, Signature: append([]byte(nil), v.Signature...),
		})
	}
	sort.Slice(out.Signers, func(i, j int) bool {
		return out.Signers[i].Index < out.Signers[j].Index
	})
	if VerifyPinnedExperimentalRoundTimeoutCertificate(
		out, parent, parentStateRoot, roster,
	) != nil {
		return ExperimentalRoundTimeoutCertificate{}, ErrExperimentalRoundTimeout
	}
	return out, nil
}
