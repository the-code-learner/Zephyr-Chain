package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
)

// ErrExperimentalPeerChannelBinding is a source-only application-level
// FIPS204 identity binding error, not a production TLS identity guarantee.
var ErrExperimentalPeerChannelBinding = errors.New("unverified experimental V3 ML-DSA TLS-exporter peer channel binding")

// A requester's and responder's signatures use DIFFERENT ML-DSA contexts.
type ExperimentalPeerChannelRole uint8

const ExperimentalPeerChannelRequester ExperimentalPeerChannelRole = 1
const ExperimentalPeerChannelResponder ExperimentalPeerChannelRole = 2
const experimentalPeerChannelDomain = "zephyr/v3/peer-channel-binding-transcript/1"
const experimentalPeerChannelRequesterContext = "zephyr/v3/peer-channel/requester/1"
const experimentalPeerChannelResponderContext = "zephyr/v3/peer-channel/responder/1"

// ExperimentalPeerChannelAttestation contains one role-separated ML-DSA-65
// signature on a digest binding both canonical ZPH3/ZPA3 signed messages
// and the LOCAL TLS exporter. The secret exporter is NEVER serialized.
// There is no network framing, nonce table, custody or deployed TLS here.
type ExperimentalPeerChannelAttestation struct {
	Role      ExperimentalPeerChannelRole
	Signature []byte
}

func experimentalPeerChannelContext(role ExperimentalPeerChannelRole) (string, error) {
	switch role {
	case ExperimentalPeerChannelRequester:
		return experimentalPeerChannelRequesterContext, nil
	case ExperimentalPeerChannelResponder:
		return experimentalPeerChannelResponderContext, nil
	default:
		return "", ErrExperimentalPeerChannelBinding
	}
}

func experimentalPeerChannelSignerKey(
	role ExperimentalPeerChannelRole, request ExperimentalPeerRequest,
) ([]byte, error) {
	switch role {
	case ExperimentalPeerChannelRequester:
		return request.RequesterKey, nil
	case ExperimentalPeerChannelResponder:
		return request.ResponderKey, nil
	default:
		return nil, ErrExperimentalPeerChannelBinding
	}
}

// Transcript digest binds the EXACT complete signed request, answer, two
// independent nonces and both enrolled ML-DSA keys to a channel exporter.
// This function does not establish that exporter came from trusted TLS.
// Only verified *local* TLS 1.3 X25519MLKEM768 channel state may supply it.
func experimentalPeerChannelTranscriptDigest(
	request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	exporter [32]byte, role ExperimentalPeerChannelRole,
) ([32]byte, error) {
	if exporter == ([32]byte{}) {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	if _, err := experimentalPeerChannelContext(role); err != nil {
		return [32]byte{}, err
	}
	requestWire, err := request.MarshalBinary()
	if err != nil {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	answerRequestWire, err := answer.Request.MarshalBinary()
	if err != nil || !bytes.Equal(requestWire, answerRequestWire) {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	answerWire, err := answer.MarshalBinary()
	if err != nil {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	h := sha256.New()
	h.Write([]byte(experimentalPeerChannelDomain))
	h.Write([]byte{0, byte(role)})
	h.Write(requestWire)
	h.Write(answerWire)
	h.Write(exporter[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// SignExperimentalPeerChannelAttestation verifies the independently pinned
// ML-DSA ZPH3/ZPA3 identity transcript BEFORE adding one role-specific
// ML-DSA signature to a caller-supplied local 32-byte TLS exporter.
// Requester key cannot sign the responder role and vice versa.
// This is an OFFLINE research proof; no secret custody or replay floor.
func SignExperimentalPeerChannelAttestation(
	key *mldsa.PrivateKey, role ExperimentalPeerChannelRole,
	request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64, root [32]byte,
	roster []Validator, expectedResponder []byte,
	exporter [32]byte,
) (ExperimentalPeerChannelAttestation, error) {
	if key == nil || VerifyPinnedExperimentalPeerAnswer(
		answer, request, network, epoch, root, roster, expectedResponder,
	) != nil {
		return ExperimentalPeerChannelAttestation{}, ErrExperimentalPeerChannelBinding
	}
	expectedKey, err := experimentalPeerChannelSignerKey(role, request)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), expectedKey) {
		return ExperimentalPeerChannelAttestation{}, ErrExperimentalPeerChannelBinding
	}
	digest, err := experimentalPeerChannelTranscriptDigest(request, answer, exporter, role)
	if err != nil {
		return ExperimentalPeerChannelAttestation{}, ErrExperimentalPeerChannelBinding
	}
	ctx, _ := experimentalPeerChannelContext(role)
	signature, err := key.Sign(nil, digest[:], &mldsa.Options{Context: ctx})
	if err != nil || len(signature) != SignatureSize {
		return ExperimentalPeerChannelAttestation{}, ErrExperimentalPeerChannelBinding
	}
	return ExperimentalPeerChannelAttestation{Role: role, Signature: signature}, nil
}

// VerifyPinnedExperimentalPeerChannelAttestations requires TWO genuine
// ML-DSA signatures bound to the SAME local TLS exporter and exact signed
// request/answer. Wrong connection exporters and reflected roles fail.
// Independently trusted genesis pins and nonce use-once custody are STILL
// external obligations: this alone is not quantum-safe HTTPS/WebPKI.
func VerifyPinnedExperimentalPeerChannelAttestations(
	request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64, root [32]byte,
	roster []Validator, expectedResponder []byte,
	exporter [32]byte,
	requester, responder ExperimentalPeerChannelAttestation,
) error {
	if requester.Role != ExperimentalPeerChannelRequester ||
		responder.Role != ExperimentalPeerChannelResponder ||
		len(requester.Signature) != SignatureSize ||
		len(responder.Signature) != SignatureSize ||
		VerifyPinnedExperimentalPeerAnswer(
			answer, request, network, epoch, root, roster, expectedResponder,
		) != nil {
		return ErrExperimentalPeerChannelBinding
	}
	for _, proof := range []ExperimentalPeerChannelAttestation{requester, responder} {
		key, err := experimentalPeerChannelSignerKey(proof.Role, request)
		if err != nil {
			return ErrExperimentalPeerChannelBinding
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key)
		if err != nil {
			return ErrExperimentalPeerChannelBinding
		}
		digest, err := experimentalPeerChannelTranscriptDigest(request, answer, exporter, proof.Role)
		if err != nil {
			return ErrExperimentalPeerChannelBinding
		}
		ctx, _ := experimentalPeerChannelContext(proof.Role)
		if mldsa.Verify(pub, digest[:], proof.Signature, &mldsa.Options{Context: ctx}) != nil {
			return ErrExperimentalPeerChannelBinding
		}
	}
	return nil
}
