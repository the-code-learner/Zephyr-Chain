package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrExperimentalTrustAnchor = errors.New("invalid or unpinned experimental V3 PQ checkpoint authority")

const (
	experimentalTrustAnchorDomain = "zephyr/v3/experimental/checkpoint-trust-anchor/1"
	experimentalAnchorPayloadSize = 4 + 1 + 32 + 8 + 32 + 8 + 32 + 32 + PublicKeySize
	ExperimentalAnchorWireSize    = experimentalAnchorPayloadSize + SignatureSize
)

var experimentalAnchorMagic = [4]byte{'Z', 'T', 'A', '3'}

// ExperimentalAnchorRole prevents a starting-parent authority signature
// from being reused as a separately authorized terminal-tip signature.
type ExperimentalAnchorRole uint8

const (
	ExperimentalAnchorParent ExperimentalAnchorRole = 1
	ExperimentalAnchorTip    ExperimentalAnchorRole = 2
)

// ExperimentalCheckpointAnchor is a source-only FIPS 204 ML-DSA-65
// authority attestation over a precise validator checkpoint and fully
// enumerated account-state root. It does NOT prove BFT finality or make
// the embedded authority key trustworthy. The verifier MUST possess
// separate immutable authority+digest pins outside this untrusted object.
type ExperimentalCheckpointAnchor struct {
	Role               ExperimentalAnchorRole
	Checkpoint         ExperimentalCheckpoint
	StateRoot          [32]byte
	AuthorityPublicKey []byte
	Signature          []byte
}

// ExperimentalAnchorPin is an EXACT externally authenticated trust pin.
// Never populate it by copying the checkpoint, authority or digest from a
// hostile network response. Durable distribution, rotation, revocation
// and anti-rollback of these pins are separate production security gates.
type ExperimentalAnchorPin struct {
	Role               ExperimentalAnchorRole
	Network            [32]byte
	Height             uint64
	Commitment         [32]byte
	AuthorityPublicKey []byte
}

func (a ExperimentalCheckpointAnchor) validateUnsigned() error {
	c := a.Checkpoint
	if (a.Role != ExperimentalAnchorParent && a.Role != ExperimentalAnchorTip) ||
		c.Network == ([32]byte{}) || c.BlockHash == ([32]byte{}) ||
		c.ActiveRosterRoot == ([32]byte{}) || a.StateRoot == ([32]byte{}) ||
		len(a.AuthorityPublicKey) != PublicKeySize {
		return ErrExperimentalTrustAnchor
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), a.AuthorityPublicKey); err != nil {
		return ErrExperimentalTrustAnchor
	}
	return nil
}

// payload is fixed-width and includes role, entire checkpoint, state root
// and the complete signer identity. All integers use big-endian encoding.
func (a ExperimentalCheckpointAnchor) payload() ([]byte, error) {
	if err := a.validateUnsigned(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, experimentalAnchorPayloadSize)
	out = append(out, experimentalAnchorMagic[:]...)
	out = append(out, byte(a.Role))
	out = append(out, a.Checkpoint.Network[:]...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], a.Checkpoint.Height)
	out = append(out, n[:]...)
	out = append(out, a.Checkpoint.BlockHash[:]...)
	binary.BigEndian.PutUint64(n[:], a.Checkpoint.ActiveEpoch)
	out = append(out, n[:]...)
	out = append(out, a.Checkpoint.ActiveRosterRoot[:]...)
	out = append(out, a.StateRoot[:]...)
	out = append(out, a.AuthorityPublicKey...)
	return out, nil
}

// Commitment is an exact versioned domain-separated SHA-256 digest of the
// unsigned anchor bytes. An untrusted party can compute this digest too:
// only its independent pin and genuine ML-DSA authority signature matter.
func (a ExperimentalCheckpointAnchor) Commitment() ([32]byte, error) {
	payload, err := a.payload()
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(experimentalTrustAnchorDomain))
	h.Write([]byte{0})
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// SignExperimentalCheckpointAnchor signs an offline candidate authority
// commitment with a REAL ML-DSA-65 key. Never deploy a general-purpose
// signing API or assume software custody protects this authority key.
func SignExperimentalCheckpointAnchor(
	key *mldsa.PrivateKey, role ExperimentalAnchorRole,
	checkpoint ExperimentalCheckpoint, stateRoot [32]byte,
) (ExperimentalCheckpointAnchor, error) {
	if key == nil {
		return ExperimentalCheckpointAnchor{}, ErrExperimentalTrustAnchor
	}
	a := ExperimentalCheckpointAnchor{
		Role: role, Checkpoint: checkpoint, StateRoot: stateRoot,
		AuthorityPublicKey: append([]byte(nil), key.PublicKey().Bytes()...),
	}
	digest, err := a.Commitment()
	if err != nil {
		return ExperimentalCheckpointAnchor{}, err
	}
	a.Signature, err = key.Sign(nil, digest[:], &mldsa.Options{Context: experimentalTrustAnchorDomain})
	if err != nil || len(a.Signature) != SignatureSize {
		return ExperimentalCheckpointAnchor{}, ErrExperimentalTrustAnchor
	}
	return a, nil
}

// VerifyPinnedExperimentalCheckpointAnchor establishes authority only if
// a locally provisioned immutable pin matches role, network, height,
// exact full-payload commitment, and the complete authority public key.
// The signature is cryptographically checked AFTER all cheap pin tests.
func VerifyPinnedExperimentalCheckpointAnchor(
	a ExperimentalCheckpointAnchor, pin ExperimentalAnchorPin,
) (ExperimentalCheckpoint, [32]byte, error) {
	if a.validateUnsigned() != nil ||
		len(a.Signature) != SignatureSize ||
		(pin.Role != ExperimentalAnchorParent && pin.Role != ExperimentalAnchorTip) ||
		pin.Role != a.Role || pin.Network == ([32]byte{}) ||
		a.Checkpoint.Network != pin.Network ||
		a.Checkpoint.Height != pin.Height ||
		pin.Commitment == ([32]byte{}) ||
		len(pin.AuthorityPublicKey) != PublicKeySize ||
		subtle.ConstantTimeCompare(pin.AuthorityPublicKey, a.AuthorityPublicKey) != 1 {
		return ExperimentalCheckpoint{}, [32]byte{}, ErrExperimentalTrustAnchor
	}
	digest, err := a.Commitment()
	if err != nil || subtle.ConstantTimeCompare(pin.Commitment[:], digest[:]) != 1 {
		return ExperimentalCheckpoint{}, [32]byte{}, ErrExperimentalTrustAnchor
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pin.AuthorityPublicKey)
	if err != nil ||
		mldsa.Verify(pub, digest[:], a.Signature, &mldsa.Options{Context: experimentalTrustAnchorDomain}) != nil {
		return ExperimentalCheckpoint{}, [32]byte{}, ErrExperimentalTrustAnchor
	}
	return a.Checkpoint, a.StateRoot, nil
}

// MarshalBinary produces a strict, fixed-width ZTA3 trust-anchor proof.
// Parsing alone NEVER establishes trust in its embedded public key.
func (a ExperimentalCheckpointAnchor) MarshalBinary() ([]byte, error) {
	payload, err := a.payload()
	if err != nil || len(a.Signature) != SignatureSize {
		return nil, ErrExperimentalTrustAnchor
	}
	return append(payload, a.Signature...), nil
}

// ParseExperimentalCheckpointAnchor rejects trailing bytes, unknown roles,
// malformed key lengths and invalid checkpoint shapes before verification.
// Call VerifyPinnedExperimentalCheckpointAnchor with *separately sourced*
// pins before using ANY field as a consensus trust anchor.
func ParseExperimentalCheckpointAnchor(raw []byte) (ExperimentalCheckpointAnchor, error) {
	if len(raw) != ExperimentalAnchorWireSize ||
		!bytes.Equal(raw[:4], experimentalAnchorMagic[:]) {
		return ExperimentalCheckpointAnchor{}, ErrExperimentalTrustAnchor
	}
	a := ExperimentalCheckpointAnchor{Role: ExperimentalAnchorRole(raw[4])}
	copy(a.Checkpoint.Network[:], raw[5:37])
	a.Checkpoint.Height = binary.BigEndian.Uint64(raw[37:45])
	copy(a.Checkpoint.BlockHash[:], raw[45:77])
	a.Checkpoint.ActiveEpoch = binary.BigEndian.Uint64(raw[77:85])
	copy(a.Checkpoint.ActiveRosterRoot[:], raw[85:117])
	copy(a.StateRoot[:], raw[117:149])
	a.AuthorityPublicKey = append([]byte(nil), raw[149:149+PublicKeySize]...)
	a.Signature = append([]byte(nil), raw[experimentalAnchorPayloadSize:]...)
	if err := a.validateUnsigned(); err != nil {
		return ExperimentalCheckpointAnchor{}, err
	}
	return a, nil
}

// VerifyAnchoredExperimentalPhaseOnlyExecutedChain replaces caller-supplied
// unauthenticated checkpoint/root structs with TWO exact, ML-DSA-signed,
// independently pinned operator-authority attestations. This prevents a
// peer from promoting its self-advertised block/state hash or public key
// into the trust root. Rotation is intentionally forbidden in this
// conservative prototype; operator key lifecycle is a separate P0.
//
// Still only source-level execution+signature verification: a signed
// checkpoint is NOT a BFT finalization event, durable witness, trusted
// key custody, globally monotonic height floor or mainnet release.
func VerifyAnchoredExperimentalPhaseOnlyExecutedChain(
	parent ExperimentalCheckpointAnchor, parentPin ExperimentalAnchorPin,
	initialAccounts []ExperimentalAccount, initialRoster []Validator,
	blocks []ExperimentalPhaseOnlyExecutedBlock,
	tip ExperimentalCheckpointAnchor, tipPin ExperimentalAnchorPin,
) error {
	if parentPin.Role != ExperimentalAnchorParent ||
		tipPin.Role != ExperimentalAnchorTip ||
		parentPin.Network != tipPin.Network ||
		!bytes.Equal(parentPin.AuthorityPublicKey, tipPin.AuthorityPublicKey) ||
		tipPin.Height <= parentPin.Height {
		return ErrExperimentalTrustAnchor
	}
	// Bound all scans before reading attacker-controlled account/committee
	// arrays or iterating an untrusted chain. Signature/transfer budgets are
	// enforced separately by the phase-only executed verifier.
	if len(initialAccounts) == 0 || len(initialAccounts) > MaxExperimentalAccounts ||
		len(initialRoster) == 0 || len(initialRoster) > MaxQuorumValidators ||
		len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks {
		return ErrExperimentalTrustAnchor
	}
	// Keep the independently pinned checkpoint authority distinct from
	// validator and account signing identities, INCLUDING any H+1 new
	// committee. Otherwise a single compromised voting/account key could
	// double as the configured authority under this source-only policy.
	for _, account := range initialAccounts {
		if bytes.Equal(account.PublicKey, parentPin.AuthorityPublicKey) {
			return ErrExperimentalTrustAnchor
		}
	}
	for _, member := range initialRoster {
		if bytes.Equal(member.PublicKey, parentPin.AuthorityPublicKey) {
			return ErrExperimentalTrustAnchor
		}
	}
	for _, block := range blocks {
		if block.Transition != nil {
			if len(block.Transition.NextRoster) == 0 ||
				len(block.Transition.NextRoster) > MaxQuorumValidators {
				return ErrExperimentalTrustAnchor
			}
			for _, member := range block.Transition.NextRoster {
				if bytes.Equal(member.PublicKey, parentPin.AuthorityPublicKey) {
					return ErrExperimentalTrustAnchor
				}
			}
		}
	}
	start, startState, err := VerifyPinnedExperimentalCheckpointAnchor(parent, parentPin)
	if err != nil {
		return fmt.Errorf("%w: independently pinned parent rejected", ErrExperimentalTrustAnchor)
	}
	end, endState, err := VerifyPinnedExperimentalCheckpointAnchor(tip, tipPin)
	if err != nil {
		return fmt.Errorf("%w: independently pinned tip rejected", ErrExperimentalTrustAnchor)
	}
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		start, startState, initialAccounts, initialRoster, blocks, end, endState,
	); err != nil {
		return fmt.Errorf("%w: phase-only executed ancestry rejected: %v", ErrExperimentalTrustAnchor, err)
	}
	return nil
}
