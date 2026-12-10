package pqwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
)

var ErrExperimentalPhase = errors.New("invalid or unpinned experimental PQ prevote/precommit certificate")

const (
	phaseCertificateHeaderSize = 4 + 1 + 32 + 8 + 8 + 8 + 32 + 32 + 2
	MaxPhaseCertificateBytes   = phaseCertificateHeaderSize + MaxQuorumValidators*certificateEntrySize
)

var phaseCertificateMagic = [4]byte{'Z', 'P', 'C', '3'}

// ExperimentalPhaseCertificate is a canonical, indexed ML-DSA-65
// PREVOTE or PRECOMMIT certificate; it is deliberately not the legacy
// generic-vote ZQC3 and cannot be decoded into that format.
// A network/epoch/roster commitment copied from a hostile proof is NEVER
// an independent trust pin. It proves >2/3 weighted real signatures only.
type ExperimentalPhaseCertificate struct {
	Phase      Purpose
	Network    [32]byte
	Epoch      uint64
	Height     uint64
	Round      uint64
	Target     [32]byte
	RosterRoot [32]byte
	Signers    []IndexedVote
}

func experimentalBFTPhase(p Purpose) bool {
	return p == PurposePrevote || p == PurposePrecommit
}

func (c ExperimentalPhaseCertificate) validateShape() error {
	if !experimentalBFTPhase(c.Phase) || c.Network == ([32]byte{}) ||
		c.Target == ([32]byte{}) || c.RosterRoot == ([32]byte{}) ||
		c.Height == 0 || len(c.Signers) == 0 ||
		len(c.Signers) > MaxQuorumValidators {
		return ErrExperimentalPhase
	}
	for i, v := range c.Signers {
		if int(v.Index) >= MaxQuorumValidators ||
			len(v.Signature) != SignatureSize ||
			(i > 0 && v.Index <= c.Signers[i-1].Index) {
			return ErrExperimentalPhase
		}
	}
	return nil
}

// MarshalBinary uses strict ZPC3 framing with a dedicated phase tag.
// Serialization alone never establishes signer authorization or finality.
func (c ExperimentalPhaseCertificate) MarshalBinary() ([]byte, error) {
	if err := c.validateShape(); err != nil {
		return nil, err
	}
	out := make([]byte, phaseCertificateHeaderSize+len(c.Signers)*certificateEntrySize)
	copy(out[:4], phaseCertificateMagic[:])
	out[4] = byte(c.Phase)
	copy(out[5:37], c.Network[:])
	binary.BigEndian.PutUint64(out[37:45], c.Epoch)
	binary.BigEndian.PutUint64(out[45:53], c.Height)
	binary.BigEndian.PutUint64(out[53:61], c.Round)
	copy(out[61:93], c.Target[:])
	copy(out[93:125], c.RosterRoot[:])
	binary.BigEndian.PutUint16(out[125:127], uint16(len(c.Signers)))
	offset := phaseCertificateHeaderSize
	for _, signer := range c.Signers {
		binary.BigEndian.PutUint16(out[offset:offset+2], signer.Index)
		copy(out[offset+2:offset+certificateEntrySize], signer.Signature)
		offset += certificateEntrySize
	}
	return out, nil
}

// ParseExperimentalPhaseCertificate rejects wrong magic, purposes, trailing
// bytes, duplicated/out-of-order indices and malformed lengths before
// allocating signature buffers. It still MUST undergo pinned verification.
func ParseExperimentalPhaseCertificate(raw []byte) (ExperimentalPhaseCertificate, error) {
	if len(raw) < phaseCertificateHeaderSize ||
		len(raw) > MaxPhaseCertificateBytes ||
		!bytes.Equal(raw[:4], phaseCertificateMagic[:]) {
		return ExperimentalPhaseCertificate{}, ErrExperimentalPhase
	}
	count := int(binary.BigEndian.Uint16(raw[125:127]))
	if count == 0 || count > MaxQuorumValidators ||
		len(raw) != phaseCertificateHeaderSize+count*certificateEntrySize {
		return ExperimentalPhaseCertificate{}, ErrExperimentalPhase
	}
	c := ExperimentalPhaseCertificate{
		Phase:   Purpose(raw[4]),
		Epoch:   binary.BigEndian.Uint64(raw[37:45]),
		Height:  binary.BigEndian.Uint64(raw[45:53]),
		Round:   binary.BigEndian.Uint64(raw[53:61]),
		Signers: make([]IndexedVote, count),
	}
	copy(c.Network[:], raw[5:37])
	copy(c.Target[:], raw[61:93])
	copy(c.RosterRoot[:], raw[93:125])
	offset := phaseCertificateHeaderSize
	for i := range c.Signers {
		c.Signers[i].Index = binary.BigEndian.Uint16(raw[offset : offset+2])
		c.Signers[i].Signature = append([]byte(nil), raw[offset+2:offset+certificateEntrySize]...)
		offset += certificateEntrySize
	}
	if err := c.validateShape(); err != nil {
		return ExperimentalPhaseCertificate{}, err
	}
	return c, nil
}

// VerifyPinnedExperimentalPhaseCertificate verifies every phase-specific
// FIPS 204 ML-DSA-65 signature, independently pinned roster root and
// strictly >2/3 unique voting power. Prevote and precommit signatures
// have DIFFERENT context strings from each other AND from PurposeVote.
func VerifyPinnedExperimentalPhaseCertificate(
	c ExperimentalPhaseCertificate,
	phase Purpose, network [32]byte, epoch, height, round uint64,
	target, expectedRoot [32]byte, roster []Validator,
) error {
	if err := c.validateShape(); err != nil {
		return err
	}
	if !experimentalBFTPhase(phase) || c.Phase != phase ||
		c.Network != network || c.Epoch != epoch ||
		c.Height != height || c.Round != round ||
		c.Target != target || c.RosterRoot != expectedRoot {
		return ErrExperimentalPhase
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != expectedRoot {
		return ErrExperimentalPhase
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	var total uint64
	for _, v := range ordered {
		total += v.Power // already overflow-checked by RosterCommitment
	}
	needed := total - (total-1)/3
	var signedPower uint64
	for _, signer := range c.Signers {
		if int(signer.Index) >= len(ordered) {
			return ErrExperimentalPhase
		}
		v := ordered[signer.Index]
		e := Evidence{
			Purpose: phase, Network: network, Epoch: epoch,
			Height: height, Round: round, Target: target,
			PublicKey: v.PublicKey, Signature: signer.Signature,
		}
		if err := e.VerifyCryptographic(network, epoch, phase); err != nil {
			return ErrExperimentalPhase
		}
		// IndexedVote indices are strictly increasing. Unique indexed
		// validators form a bounded subset of the overflow-checked roster.
		signedPower += v.Power
	}
	if signedPower < needed {
		return ErrExperimentalPhase
	}
	return nil
}

// BuildExperimentalPhaseCertificate enforces the full independently
// authorized, genuine-signature weighted quorum BEFORE constructing a
// canonically sorted indexed wire certificate. Caller-supplied votes
// cannot self-authorize any public key or voting power.
func BuildExperimentalPhaseCertificate(
	phase Purpose, network [32]byte, epoch, height, round uint64,
	target, expectedRoot [32]byte, roster []Validator, votes []Evidence,
) (ExperimentalPhaseCertificate, error) {
	if !experimentalBFTPhase(phase) || len(votes) == 0 ||
		len(votes) > len(roster) || height == 0 || target == ([32]byte{}) {
		return ExperimentalPhaseCertificate{}, ErrExperimentalPhase
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != expectedRoot {
		return ExperimentalPhaseCertificate{}, ErrExperimentalPhase
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	indices := make(map[string]uint16, len(ordered))
	for i, member := range ordered {
		indices[string(member.PublicKey)] = uint16(i)
	}
	out := ExperimentalPhaseCertificate{
		Phase: phase, Network: network, Epoch: epoch,
		Height: height, Round: round, Target: target, RosterRoot: expectedRoot,
		Signers: make([]IndexedVote, 0, len(votes)),
	}
	for _, vote := range votes {
		index, found := indices[string(vote.PublicKey)]
		if !found || vote.Purpose != phase || vote.Network != network ||
			vote.Epoch != epoch || vote.Height != height ||
			vote.Round != round || vote.Target != target {
			return ExperimentalPhaseCertificate{}, ErrExperimentalPhase
		}
		out.Signers = append(out.Signers, IndexedVote{
			Index: index, Signature: append([]byte(nil), vote.Signature...),
		})
	}
	sort.Slice(out.Signers, func(i, j int) bool {
		return out.Signers[i].Index < out.Signers[j].Index
	})
	if err := VerifyPinnedExperimentalPhaseCertificate(
		out, phase, network, epoch, height, round, target, expectedRoot, roster,
	); err != nil {
		return ExperimentalPhaseCertificate{}, err
	}
	return out, nil
}

// ExperimentalTwoPhaseCommit collects authenticated PREVOTE and PRECOMMIT
// quorum certificates over the SAME exact candidate block and round.
// It is a necessary cryptographic condition for a *candidate* BFT commit,
// but not a sufficient global finality proof without honest lock rules,
// persistent nonrollbackable signing, proposer/polka safety, real runtime,
// authenticated genesis, and state execution.
type ExperimentalTwoPhaseCommit struct {
	PrevoteQC   ExperimentalPhaseCertificate
	PrecommitQC ExperimentalPhaseCertificate
}

// VerifyPinnedExperimentalTwoPhaseCommit refuses if a single phase, generic
// PurposeVote certificate, untrusted roster root, round or target is mixed.
func VerifyPinnedExperimentalTwoPhaseCommit(
	proof ExperimentalTwoPhaseCommit,
	header ExperimentalBlockHeader,
	expectedRoot [32]byte,
	roster []Validator,
) error {
	target, err := header.Commitment()
	if err != nil || header.RosterRoot != expectedRoot ||
		proof.PrevoteQC.Round != proof.PrecommitQC.Round {
		return ErrExperimentalPhase
	}
	for _, check := range []struct {
		c     ExperimentalPhaseCertificate
		phase Purpose
	}{
		{proof.PrevoteQC, PurposePrevote},
		{proof.PrecommitQC, PurposePrecommit},
	} {
		if err := VerifyPinnedExperimentalPhaseCertificate(
			check.c, check.phase, header.Network, header.Epoch,
			header.Height, proof.PrevoteQC.Round,
			target, expectedRoot, roster,
		); err != nil {
			return ErrExperimentalPhase
		}
	}
	return nil
}
