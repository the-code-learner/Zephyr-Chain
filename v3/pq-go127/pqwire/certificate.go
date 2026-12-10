package pqwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
)

var ErrCertificate = errors.New("invalid experimental PQ vote certificate")

const (
	certificateHeaderSize = 4 + 32 + 8 + 8 + 8 + 32 + 32 + 2
	certificateEntrySize  = 2 + SignatureSize
	MaxCertificateBytes   = certificateHeaderSize + MaxQuorumValidators*certificateEntrySize
)

var certificateMagic = [4]byte{'Z', 'Q', 'C', '3'}

// IndexedVote contains the index of a validator in the canonically sorted,
// independently pinned ML-DSA roster. It deliberately omits the large public
// key from the wire; the verifier MUST supply the authenticated roster.
type IndexedVote struct {
	Index     uint16
	Signature []byte
}

// VoteCertificate is a source-only, canonical, size-bounded wire format for
// experimental V3 ML-DSA-65 votes. A certificate is not self-authorizing:
// its RosterRoot and claimed network/epoch/target are untrusted until matched
// against independently pinned state and every signature is verified.
// This format does NOT implement a BFT commit rule or finalized state.
type VoteCertificate struct {
	Network    [32]byte
	Epoch      uint64
	Height     uint64
	Round      uint64
	Target     [32]byte
	RosterRoot [32]byte
	Signers    []IndexedVote
}

func (c VoteCertificate) validateShape() error {
	if c.Network == ([32]byte{}) || c.Target == ([32]byte{}) ||
		c.RosterRoot == ([32]byte{}) || c.Height == 0 ||
		len(c.Signers) == 0 || len(c.Signers) > MaxQuorumValidators {
		return ErrCertificate
	}
	for i, signer := range c.Signers {
		if int(signer.Index) >= MaxQuorumValidators || len(signer.Signature) != SignatureSize {
			return ErrCertificate
		}
		if i > 0 && signer.Index <= c.Signers[i-1].Index {
			return ErrCertificate
		}
	}
	return nil
}

// MarshalBinary performs only syntactic canonicality checks. A successful
// serialization is NEVER proof of cryptographic validity or authorization.
func (c VoteCertificate) MarshalBinary() ([]byte, error) {
	if err := c.validateShape(); err != nil {
		return nil, err
	}
	out := make([]byte, certificateHeaderSize+len(c.Signers)*certificateEntrySize)
	copy(out[:4], certificateMagic[:])
	copy(out[4:36], c.Network[:])
	binary.BigEndian.PutUint64(out[36:44], c.Epoch)
	binary.BigEndian.PutUint64(out[44:52], c.Height)
	binary.BigEndian.PutUint64(out[52:60], c.Round)
	copy(out[60:92], c.Target[:])
	copy(out[92:124], c.RosterRoot[:])
	binary.BigEndian.PutUint16(out[124:126], uint16(len(c.Signers)))
	offset := certificateHeaderSize
	for _, signer := range c.Signers {
		binary.BigEndian.PutUint16(out[offset:offset+2], signer.Index)
		copy(out[offset+2:offset+certificateEntrySize], signer.Signature)
		offset += certificateEntrySize
	}
	return out, nil
}

// ParseVoteCertificate rejects truncated, oversized, reordered, duplicate,
// trailing or wrong-version bytes before allocating signature buffers.
// Its result still MUST pass VerifyPinnedExperimentalVoteCertificate.
func ParseVoteCertificate(raw []byte) (VoteCertificate, error) {
	if len(raw) < certificateHeaderSize || len(raw) > MaxCertificateBytes ||
		!bytes.Equal(raw[:4], certificateMagic[:]) {
		return VoteCertificate{}, ErrCertificate
	}
	count := int(binary.BigEndian.Uint16(raw[124:126]))
	if count == 0 || count > MaxQuorumValidators ||
		len(raw) != certificateHeaderSize+count*certificateEntrySize {
		return VoteCertificate{}, ErrCertificate
	}
	c := VoteCertificate{
		Epoch:   binary.BigEndian.Uint64(raw[36:44]),
		Height:  binary.BigEndian.Uint64(raw[44:52]),
		Round:   binary.BigEndian.Uint64(raw[52:60]),
		Signers: make([]IndexedVote, count),
	}
	copy(c.Network[:], raw[4:36])
	copy(c.Target[:], raw[60:92])
	copy(c.RosterRoot[:], raw[92:124])
	offset := certificateHeaderSize
	for i := range c.Signers {
		c.Signers[i].Index = binary.BigEndian.Uint16(raw[offset : offset+2])
		c.Signers[i].Signature = append([]byte(nil), raw[offset+2:offset+certificateEntrySize]...)
		offset += certificateEntrySize
	}
	if err := c.validateShape(); err != nil {
		return VoteCertificate{}, err
	}
	return c, nil
}

// BuildExperimentalVoteCertificate accepts already signed individual votes
// only after checking the externally pinned roster commitment, each real
// ML-DSA-65 signature, unique membership and >2/3 weighted voting power.
// Roster indices are stable under any caller ordering of its input slice.
func BuildExperimentalVoteCertificate(
	network [32]byte, epoch, height, round uint64, target [32]byte,
	expectedRoot [32]byte, roster []Validator, votes []Evidence,
) (VoteCertificate, error) {
	if err := VerifyPinnedExperimentalVoteQuorum(network, epoch, height, round, target, expectedRoot, roster, votes); err != nil {
		return VoteCertificate{}, err
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	indices := make(map[string]uint16, len(ordered))
	for i, member := range ordered {
		indices[string(member.PublicKey)] = uint16(i)
	}
	c := VoteCertificate{
		Network: network, Epoch: epoch, Height: height, Round: round,
		Target: target, RosterRoot: expectedRoot, Signers: make([]IndexedVote, 0, len(votes)),
	}
	for _, vote := range votes {
		c.Signers = append(c.Signers, IndexedVote{
			Index: indices[string(vote.PublicKey)], Signature: append([]byte(nil), vote.Signature...),
		})
	}
	sort.Slice(c.Signers, func(i, j int) bool { return c.Signers[i].Index < c.Signers[j].Index })
	return c, c.validateShape()
}

// VerifyPinnedExperimentalVoteCertificate reconstructs each domain-separated
// ML-DSA signed vote using ONLY the externally supplied trusted roster.
// Checking a root copied from the certificate itself is not authorization.
// Callers must authenticate the root through genesis/validator-set ancestry,
// enforce BFT round/lock rules, and ensure nonrollbackable signing custody.
func VerifyPinnedExperimentalVoteCertificate(
	c VoteCertificate, network [32]byte, epoch, height, round uint64, target [32]byte,
	expectedRoot [32]byte, roster []Validator,
) error {
	if err := c.validateShape(); err != nil {
		return err
	}
	if c.Network != network || c.Epoch != epoch || c.Height != height ||
		c.Round != round || c.Target != target || c.RosterRoot != expectedRoot ||
		expectedRoot == ([32]byte{}) {
		return ErrCertificate
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != expectedRoot {
		return ErrRoster
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	votes := make([]Evidence, 0, len(c.Signers))
	for _, signer := range c.Signers {
		if int(signer.Index) >= len(ordered) {
			return ErrCertificate
		}
		votes = append(votes, Evidence{
			Purpose: PurposeVote, Network: c.Network, Epoch: c.Epoch,
			Height: c.Height, Round: c.Round, Target: c.Target,
			PublicKey: ordered[signer.Index].PublicKey, Signature: signer.Signature,
		})
	}
	return VerifyPinnedExperimentalVoteQuorum(network, epoch, height, round, target, expectedRoot, roster, votes)
}
