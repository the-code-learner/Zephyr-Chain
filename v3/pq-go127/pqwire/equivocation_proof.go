package pqwire

import (
	"bytes"
	"errors"
)

// ErrExperimentalEquivocation means the alleged contradictory V3 signatures
// were malformed, unauthenticated, not conflicting in one signing slot, or
// were not made by a member of the independently pinned validator roster.
var ErrExperimentalEquivocation = errors.New("invalid or unpinned experimental V3 ML-DSA equivocation proof")

const ExperimentalEquivocationWireSize = 4 + 2*WireSize

var experimentalEquivocationMagic = [4]byte{'Z', 'E', 'V', '3'}

// ExperimentalEquivocationProof is a fixed-width, source-only evidence
// envelope containing two individually signed, full-size ML-DSA-65 ZPQ3
// messages. It proves ONLY that one key signed distinct targets for the same
// purpose/network/epoch/height/round. It does NOT prove that either target
// represents a valid block, that the signer has Byzantine intent, or that a
// complete quorum exists; it cannot authorize slashing or finality.
//
// Later-round votes may be valid under a separately proven safe-unlock rule.
// Only a SAME-ROUND contradiction is classified here.
type ExperimentalEquivocationProof struct {
	First  Evidence
	Second Evidence
}

func experimentalEquivocationPurpose(p Purpose) bool {
	return p == PurposeProposal || p == PurposePrevote || p == PurposePrecommit
}

func (p ExperimentalEquivocationProof) validate() error {
	a, b := p.First, p.Second
	if !experimentalEquivocationPurpose(a.Purpose) ||
		a.Purpose != b.Purpose ||
		a.Network != b.Network || a.Epoch != b.Epoch ||
		a.Height != b.Height || a.Round != b.Round ||
		!bytes.Equal(a.PublicKey, b.PublicKey) ||
		bytes.Compare(a.Target[:], b.Target[:]) >= 0 {
		return ErrExperimentalEquivocation
	}
	if a.VerifyCryptographic(a.Network, a.Epoch, a.Purpose) != nil ||
		b.VerifyCryptographic(b.Network, b.Epoch, b.Purpose) != nil {
		return ErrExperimentalEquivocation
	}
	return nil
}

// NewExperimentalEquivocationProof canonicalizes target order and checks
// BOTH genuine, purpose-separated ML-DSA-65 signatures. It does not trust
// the signer as a validator until the caller verifies an EXTERNAL roster pin.
func NewExperimentalEquivocationProof(a, b Evidence) (ExperimentalEquivocationProof, error) {
	if bytes.Compare(a.Target[:], b.Target[:]) > 0 {
		a, b = b, a
	}
	proof := ExperimentalEquivocationProof{First: a, Second: b}
	if proof.validate() != nil {
		return ExperimentalEquivocationProof{}, ErrExperimentalEquivocation
	}
	return proof, nil
}

// MarshalBinary uses strict ZEV3 || signed ZPQ3(A) || signed ZPQ3(B).
// Ordering is by distinct TARGET bytes, not randomized signature bytes.
func (p ExperimentalEquivocationProof) MarshalBinary() ([]byte, error) {
	if p.validate() != nil {
		return nil, ErrExperimentalEquivocation
	}
	a, err := p.First.MarshalBinary()
	if err != nil {
		return nil, ErrExperimentalEquivocation
	}
	b, err := p.Second.MarshalBinary()
	if err != nil {
		return nil, ErrExperimentalEquivocation
	}
	out := make([]byte, 0, ExperimentalEquivocationWireSize)
	out = append(out, experimentalEquivocationMagic[:]...)
	out = append(out, a...)
	out = append(out, b...)
	return out, nil
}

// ParseExperimentalEquivocationProof rejects extra/truncated data, reversed
// or equal targets, unrecognized signature roles and forged signatures.
// Independent committee authorization is STILL required after parsing.
func ParseExperimentalEquivocationProof(raw []byte) (ExperimentalEquivocationProof, error) {
	if len(raw) != ExperimentalEquivocationWireSize ||
		!bytes.Equal(raw[:4], experimentalEquivocationMagic[:]) {
		return ExperimentalEquivocationProof{}, ErrExperimentalEquivocation
	}
	a, err := ParseBinary(raw[4 : 4+WireSize])
	if err != nil {
		return ExperimentalEquivocationProof{}, ErrExperimentalEquivocation
	}
	b, err := ParseBinary(raw[4+WireSize:])
	if err != nil {
		return ExperimentalEquivocationProof{}, ErrExperimentalEquivocation
	}
	proof := ExperimentalEquivocationProof{First: a, Second: b}
	if proof.validate() != nil {
		return ExperimentalEquivocationProof{}, ErrExperimentalEquivocation
	}
	return proof, nil
}

// VerifyPinnedExperimentalEquivocationProof requires an INDEPENDENTLY
// authenticated expected roster commitment and exact signing slot. Merely
// using a claimed root from the evidence would be self-authorization.
// An authentic conflicting pair is not an automatic penalty: operators
// must evaluate key compromise, chain rules and signed execution context.
func VerifyPinnedExperimentalEquivocationProof(
	proof ExperimentalEquivocationProof,
	purpose Purpose, network [32]byte, epoch, height, round uint64,
	expectedRosterRoot [32]byte, roster []Validator,
) error {
	if proof.validate() != nil ||
		!experimentalEquivocationPurpose(purpose) ||
		proof.First.Purpose != purpose ||
		proof.First.Network != network ||
		proof.First.Epoch != epoch ||
		proof.First.Height != height || proof.First.Round != round ||
		expectedRosterRoot == ([32]byte{}) {
		return ErrExperimentalEquivocation
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != expectedRosterRoot {
		return ErrExperimentalEquivocation
	}
	for _, validator := range roster {
		if bytes.Equal(validator.PublicKey, proof.First.PublicKey) {
			return nil
		}
	}
	return ErrExperimentalEquivocation
}
