// Package pqwire provides an OFFLINE experimental V3 ML-DSA-65 signed
// evidence format. It is not consensus, a validator-membership verifier,
// quorum certification, double-sign protection, or mainnet-ready code.
package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	PublicKeySize = mldsa.MLDSA65PublicKeySize
	SignatureSize = mldsa.MLDSA65SignatureSize
	WireSize      = 4 + 1 + 32 + 8 + 8 + 8 + 32 + PublicKeySize + SignatureSize
)

var (
	magic           = [4]byte{'Z', 'P', 'Q', '3'}
	ErrMalformed    = errors.New("invalid experimental PQ evidence")
	ErrWrongNetwork = errors.New("PQ evidence network mismatch")
	ErrWrongEpoch   = errors.New("PQ evidence epoch mismatch")
	ErrWrongPurpose = errors.New("PQ evidence purpose mismatch")
)

type Purpose uint8

const (
	PurposeProposal         Purpose = 1
	PurposeVote             Purpose = 2
	PurposeWitness          Purpose = 3
	PurposeRosterTransition Purpose = 4
	PurposeHTTPSResponse    Purpose = 5
	PurposePrevote          Purpose = 6
	PurposePrecommit        Purpose = 7
	PurposeRoundTimeout     Purpose = 8
)

func contextFor(p Purpose) (string, error) {
	switch p {
	case PurposeProposal:
		return "zephyr/v3/consensus/proposal", nil
	case PurposeVote:
		return "zephyr/v3/consensus/vote", nil
	case PurposeWitness:
		return "zephyr/v3/witness/finality", nil
	case PurposeRosterTransition:
		return "zephyr/v3/validator-roster/transition", nil
	case PurposeHTTPSResponse:
		return "zephyr/v3/https-response/identity", nil
	case PurposePrevote:
		return "zephyr/v3/consensus/prevote/1", nil
	case PurposePrecommit:
		return "zephyr/v3/consensus/precommit/1", nil
	case PurposeRoundTimeout:
		return "zephyr/v3/consensus/round-timeout/1", nil
	default:
		return "", ErrWrongPurpose
	}
}

// Evidence is a canonical, fixed-width experiment, not a consensus QC.
// Target is a canonical commitment chosen by a *separate* protocol.
// PublicKey is not authenticated as part of any committee until a caller
// independently verifies the pinned public-key roster and voting power.
type Evidence struct {
	Purpose   Purpose
	Network   [32]byte
	Epoch     uint64
	Height    uint64
	Round     uint64
	Target    [32]byte
	PublicKey []byte
	Signature []byte
}

func (e Evidence) payload() ([]byte, error) {
	if _, err := contextFor(e.Purpose); err != nil {
		return nil, err
	}
	if e.Height == 0 || e.Network == ([32]byte{}) || e.Target == ([32]byte{}) {
		return nil, ErrMalformed
	}
	// A finality witness signs a finalized height+target without a voting round.
	if (e.Purpose == PurposeWitness || e.Purpose == PurposeRosterTransition || e.Purpose == PurposeHTTPSResponse) && e.Round != 0 {
		return nil, ErrMalformed
	}
	var b bytes.Buffer
	b.Grow(4 + 1 + 32 + 8 + 8 + 8 + 32)
	b.Write(magic[:])
	b.WriteByte(byte(e.Purpose))
	b.Write(e.Network[:])
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], e.Epoch)
	b.Write(u[:])
	binary.BigEndian.PutUint64(u[:], e.Height)
	b.Write(u[:])
	binary.BigEndian.PutUint64(u[:], e.Round)
	b.Write(u[:])
	b.Write(e.Target[:])
	return b.Bytes(), nil
}

// SignExperimental signs only one explicit height/round/target.
// A real validator MUST pass through an independently durable, nonrollbackable
// signing guard before this API can ever be used in production.
func SignExperimental(privateKey *mldsa.PrivateKey, purpose Purpose, network [32]byte, epoch, height, round uint64, target [32]byte) (Evidence, error) {
	if privateKey == nil {
		return Evidence{}, ErrMalformed
	}
	e := Evidence{Purpose: purpose, Network: network, Epoch: epoch, Height: height, Round: round, Target: target}
	payload, err := e.payload()
	if err != nil {
		return Evidence{}, err
	}
	context, _ := contextFor(purpose)
	e.PublicKey = append([]byte(nil), privateKey.PublicKey().Bytes()...)
	if len(e.PublicKey) != PublicKeySize {
		return Evidence{}, ErrMalformed
	}
	e.Signature, err = privateKey.Sign(nil, payload, &mldsa.Options{Context: context})
	if err != nil {
		return Evidence{}, fmt.Errorf("sign PQ evidence: %w", err)
	}
	if len(e.Signature) != SignatureSize {
		return Evidence{}, ErrMalformed
	}
	return e, nil
}

// VerifyCryptographic establishes only that this key signed this exact
// purpose/network/height/round/target, not who owns the key or whether a QC
// has sufficient voting power.
func (e Evidence) VerifyCryptographic(network [32]byte, epoch uint64, purpose Purpose) error {
	if e.Network != network {
		return ErrWrongNetwork
	}
	if e.Purpose != purpose {
		return ErrWrongPurpose
	}
	if e.Epoch != epoch {
		return ErrWrongEpoch
	}
	payload, err := e.payload()
	if err != nil {
		return err
	}
	if len(e.PublicKey) != PublicKeySize || len(e.Signature) != SignatureSize {
		return ErrMalformed
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), e.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: invalid ML-DSA public key", ErrMalformed)
	}
	context, _ := contextFor(purpose)
	if err := mldsa.Verify(pub, payload, e.Signature, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("%w: signature verification failed", ErrMalformed)
	}
	return nil
}

// MarshalBinary encodes a strict versioned envelope. No variable-sized,
// unauthenticated length prefixes or tolerated trailing bytes.
func (e Evidence) MarshalBinary() ([]byte, error) {
	if len(e.PublicKey) != PublicKeySize || len(e.Signature) != SignatureSize {
		return nil, ErrMalformed
	}
	payload, err := e.payload()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, WireSize)
	out = append(out, payload...)
	out = append(out, e.PublicKey...)
	out = append(out, e.Signature...)
	return out, nil
}

// ParseBinary enforces exact sizes and version. VerifyCryptographic is a
// required separate step before accepting any cryptographic provenance.
func ParseBinary(raw []byte) (Evidence, error) {
	if len(raw) != WireSize || !bytes.Equal(raw[:4], magic[:]) {
		return Evidence{}, ErrMalformed
	}
	e := Evidence{Purpose: Purpose(raw[4])}
	copy(e.Network[:], raw[5:37])
	e.Epoch = binary.BigEndian.Uint64(raw[37:45])
	e.Height = binary.BigEndian.Uint64(raw[45:53])
	e.Round = binary.BigEndian.Uint64(raw[53:61])
	copy(e.Target[:], raw[61:93])
	e.PublicKey = append([]byte(nil), raw[93:93+PublicKeySize]...)
	e.Signature = append([]byte(nil), raw[93+PublicKeySize:]...)
	if _, err := e.payload(); err != nil {
		return Evidence{}, err
	}
	return e, nil
}
