package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// This is an OFFLINE experimental application-layer mutual-identity proof,
// not TLS, Noise, an independently authenticated trust store, or a full
// peer-to-peer session with replay storage. It MUST NOT authorize mainnet.
var ErrExperimentalPeerAuth = errors.New("unverified or replayed experimental V3 ML-DSA peer identity")

const (
	experimentalPeerRequestDomain = "zephyr/v3/peer-auth/request/1"
	experimentalPeerAnswerDomain  = "zephyr/v3/peer-auth/answer/1"
	ExperimentalPeerNonceSize     = 32
	ExperimentalPeerRequestSize   = 4 + 32 + 8 + 32 + 2*PublicKeySize + ExperimentalPeerNonceSize + SignatureSize
	ExperimentalPeerAnswerSize    = 4 + ExperimentalPeerRequestSize + ExperimentalPeerNonceSize + SignatureSize
)

var (
	experimentalPeerRequestMagic = [4]byte{'Z', 'P', 'H', '3'}
	experimentalPeerAnswerMagic  = [4]byte{'Z', 'P', 'A', '3'}
)

// ExperimentalPeerRequest proves possession of a ML-DSA-65 REQUESTER
// identity from an independently trusted V3 active roster. ResponderKey
// binds a SPECIFIC expected peer, not any public key presented by the
// untrusted connection. Nonce is generated with crypto/rand, not a caller
// provided challenge. Never accept peer-supplied roster pins as trust.
type ExperimentalPeerRequest struct {
	Network      [32]byte
	Epoch        uint64
	RosterRoot   [32]byte
	RequesterKey []byte
	ResponderKey []byte
	Nonce        [ExperimentalPeerNonceSize]byte
	Signature    []byte
}

// ExperimentalPeerAnswer binds a distinct RESPONDER private key to the
// exact signed requester handshake and a second fresh 256-bit nonce.
// The request and answer use DIFFERENT ML-DSA FIPS204 signing contexts.
// A caller verifies this against its OWN outstanding request; never
// choose the expected nonce or root by copying the answer from the peer.
type ExperimentalPeerAnswer struct {
	Request            ExperimentalPeerRequest
	ResponderNonce     [ExperimentalPeerNonceSize]byte
	ResponderSignature []byte
}

func (r ExperimentalPeerRequest) shape() error {
	if r.Network == ([32]byte{}) || r.RosterRoot == ([32]byte{}) ||
		r.Nonce == ([ExperimentalPeerNonceSize]byte{}) ||
		len(r.RequesterKey) != PublicKeySize ||
		len(r.ResponderKey) != PublicKeySize ||
		len(r.Signature) != SignatureSize ||
		bytes.Equal(r.RequesterKey, r.ResponderKey) {
		return ErrExperimentalPeerAuth
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), r.RequesterKey); err != nil {
		return ErrExperimentalPeerAuth
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), r.ResponderKey); err != nil {
		return ErrExperimentalPeerAuth
	}
	return nil
}

func (r ExperimentalPeerRequest) unsignedPayload() []byte {
	out := make([]byte, 0, ExperimentalPeerRequestSize-SignatureSize)
	out = append(out, experimentalPeerRequestMagic[:]...)
	out = append(out, r.Network[:]...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], r.Epoch)
	out = append(out, n[:]...)
	out = append(out, r.RosterRoot[:]...)
	out = append(out, r.RequesterKey...)
	out = append(out, r.ResponderKey...)
	out = append(out, r.Nonce[:]...)
	return out
}

func experimentalPeerDigest(domain string, payload []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// MarshalBinary produces exact fixed-width ZPH3 request wire framing.
// Parsing alone NEVER validates the real signature or trusted roster.
func (r ExperimentalPeerRequest) MarshalBinary() ([]byte, error) {
	if r.shape() != nil {
		return nil, ErrExperimentalPeerAuth
	}
	raw := r.unsignedPayload()
	raw = append(raw, r.Signature...)
	return raw, nil
}

func ParseExperimentalPeerRequest(raw []byte) (ExperimentalPeerRequest, error) {
	if len(raw) != ExperimentalPeerRequestSize ||
		!bytes.Equal(raw[:4], experimentalPeerRequestMagic[:]) {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	var r ExperimentalPeerRequest
	i := 4
	copy(r.Network[:], raw[i:i+32])
	i += 32
	r.Epoch = binary.BigEndian.Uint64(raw[i : i+8])
	i += 8
	copy(r.RosterRoot[:], raw[i:i+32])
	i += 32
	r.RequesterKey = append([]byte(nil), raw[i:i+PublicKeySize]...)
	i += PublicKeySize
	r.ResponderKey = append([]byte(nil), raw[i:i+PublicKeySize]...)
	i += PublicKeySize
	copy(r.Nonce[:], raw[i:i+ExperimentalPeerNonceSize])
	i += ExperimentalPeerNonceSize
	r.Signature = append([]byte(nil), raw[i:]...)
	if r.shape() != nil {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	return r, nil
}

func experimentalPeerMember(roster []Validator, key []byte) bool {
	for _, v := range roster {
		if bytes.Equal(v.PublicKey, key) {
			return true
		}
	}
	return false
}

// NewExperimentalPeerRequest signs an authenticated, nonce-fresh identity
// challenge scoped to EXACT network/epoch/roster and expected respondent.
// The roster root must come from an independently authenticated genesis or
// QC ancestry, NOT a response controlled by the target peer.
func NewExperimentalPeerRequest(
	requester *mldsa.PrivateKey,
	network [32]byte, epoch uint64,
	expectedRosterRoot [32]byte, roster []Validator,
	expectedResponder []byte,
) (ExperimentalPeerRequest, error) {
	if requester == nil || !experimentalPeerMember(roster, expectedResponder) {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != expectedRosterRoot {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	req := ExperimentalPeerRequest{
		Network: network, Epoch: epoch, RosterRoot: expectedRosterRoot,
		RequesterKey: append([]byte(nil), requester.PublicKey().Bytes()...),
		ResponderKey: append([]byte(nil), expectedResponder...),
		Signature:    make([]byte, SignatureSize),
	}
	if !experimentalPeerMember(roster, req.RequesterKey) ||
		bytes.Equal(req.RequesterKey, req.ResponderKey) {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	if _, err := rand.Read(req.Nonce[:]); err != nil ||
		req.Nonce == ([ExperimentalPeerNonceSize]byte{}) {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	payload := req.unsignedPayload()
	digest := experimentalPeerDigest(experimentalPeerRequestDomain, payload)
	signature, err := requester.Sign(nil, digest[:],
		&mldsa.Options{Context: experimentalPeerRequestDomain})
	if err != nil || len(signature) != SignatureSize {
		return ExperimentalPeerRequest{}, ErrExperimentalPeerAuth
	}
	req.Signature = signature
	return req, nil
}

// VerifyPinnedExperimentalPeerRequest validates the REQUESTER only if
// independently expected network, epoch, roster, and target peer agree.
// This function itself is stateless: implement an external replay cache,
// expiration, signed session floor and transport channel binding.
func VerifyPinnedExperimentalPeerRequest(
	req ExperimentalPeerRequest,
	network [32]byte, epoch uint64, expectedRoot [32]byte,
	roster []Validator, expectedResponder []byte,
) error {
	if req.shape() != nil || req.Network != network ||
		req.Epoch != epoch || req.RosterRoot != expectedRoot ||
		!bytes.Equal(req.ResponderKey, expectedResponder) {
		return ErrExperimentalPeerAuth
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil || root != expectedRoot ||
		!experimentalPeerMember(roster, req.RequesterKey) ||
		!experimentalPeerMember(roster, req.ResponderKey) {
		return ErrExperimentalPeerAuth
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), req.RequesterKey)
	if err != nil {
		return ErrExperimentalPeerAuth
	}
	digest := experimentalPeerDigest(experimentalPeerRequestDomain, req.unsignedPayload())
	if mldsa.Verify(pub, digest[:], req.Signature,
		&mldsa.Options{Context: experimentalPeerRequestDomain}) != nil {
		return ErrExperimentalPeerAuth
	}
	return nil
}

func (a ExperimentalPeerAnswer) unsignedPayload() ([]byte, error) {
	reqWire, err := a.Request.MarshalBinary()
	if err != nil {
		return nil, ErrExperimentalPeerAuth
	}
	out := make([]byte, 0, ExperimentalPeerAnswerSize-SignatureSize)
	out = append(out, experimentalPeerAnswerMagic[:]...)
	out = append(out, reqWire...)
	out = append(out, a.ResponderNonce[:]...)
	return out, nil
}

func (a ExperimentalPeerAnswer) MarshalBinary() ([]byte, error) {
	if a.ResponderNonce == ([ExperimentalPeerNonceSize]byte{}) ||
		len(a.ResponderSignature) != SignatureSize {
		return nil, ErrExperimentalPeerAuth
	}
	raw, err := a.unsignedPayload()
	if err != nil {
		return nil, err
	}
	return append(raw, a.ResponderSignature...), nil
}

func ParseExperimentalPeerAnswer(raw []byte) (ExperimentalPeerAnswer, error) {
	if len(raw) != ExperimentalPeerAnswerSize ||
		!bytes.Equal(raw[:4], experimentalPeerAnswerMagic[:]) {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	request, err := ParseExperimentalPeerRequest(raw[4 : 4+ExperimentalPeerRequestSize])
	if err != nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	var a ExperimentalPeerAnswer
	a.Request = request
	i := 4 + ExperimentalPeerRequestSize
	copy(a.ResponderNonce[:], raw[i:i+ExperimentalPeerNonceSize])
	i += ExperimentalPeerNonceSize
	a.ResponderSignature = append([]byte(nil), raw[i:]...)
	if _, err := a.MarshalBinary(); err != nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	return a, nil
}

// SignExperimentalPeerAnswer refuses to sign for any unsorted/changed
// committee, different identity, or unsigned/forged requester challenge.
// The response binds the full signed ZPH3 request and a fresh B nonce.
func SignExperimentalPeerAnswer(
	responder *mldsa.PrivateKey, request ExperimentalPeerRequest,
	network [32]byte, epoch uint64, expectedRoot [32]byte,
	roster []Validator,
) (ExperimentalPeerAnswer, error) {
	if responder == nil || VerifyPinnedExperimentalPeerRequest(
		request, network, epoch, expectedRoot, roster,
		responder.PublicKey().Bytes(),
	) != nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	a := ExperimentalPeerAnswer{
		Request: request, ResponderSignature: make([]byte, SignatureSize),
	}
	if _, err := rand.Read(a.ResponderNonce[:]); err != nil ||
		a.ResponderNonce == ([ExperimentalPeerNonceSize]byte{}) {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	payload, err := a.unsignedPayload()
	if err != nil {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	digest := experimentalPeerDigest(experimentalPeerAnswerDomain, payload)
	signature, err := responder.Sign(nil, digest[:],
		&mldsa.Options{Context: experimentalPeerAnswerDomain})
	if err != nil || len(signature) != SignatureSize {
		return ExperimentalPeerAnswer{}, ErrExperimentalPeerAuth
	}
	a.ResponderSignature = signature
	return a, nil
}

// VerifyPinnedExperimentalPeerAnswer verifies A and B identities against
// the caller's OWN outstanding challenge, independently pinned roster
// and B's exact public key. An old answer to a DIFFERENT 256-bit nonce,
// a reflected A signature, an unknown identity, cross-network/epoch
// replay and an incorrect committee fail closed. No V2 signature support.
//
// It does NOT authenticate TLS certificates, block replay of an answer
// to the SAME still-outstanding nonce, prevent live relay attacks, bind
// a TLS exporter, or retain any crash-safe replay cache. A production
// peer runtime MUST implement those gates outside this source-only helper.
func VerifyPinnedExperimentalPeerAnswer(
	answer ExperimentalPeerAnswer,
	outstanding ExperimentalPeerRequest,
	network [32]byte, epoch uint64, expectedRoot [32]byte,
	roster []Validator, expectedResponder []byte,
) error {
	if answer.ResponderNonce == ([ExperimentalPeerNonceSize]byte{}) ||
		len(answer.ResponderSignature) != SignatureSize ||
		answer.Request.Network != outstanding.Network ||
		answer.Request.Epoch != outstanding.Epoch ||
		answer.Request.RosterRoot != outstanding.RosterRoot ||
		answer.Request.Nonce != outstanding.Nonce ||
		!bytes.Equal(answer.Request.RequesterKey, outstanding.RequesterKey) ||
		!bytes.Equal(answer.Request.ResponderKey, outstanding.ResponderKey) ||
		subtle.ConstantTimeCompare(answer.Request.Signature, outstanding.Signature) != 1 ||
		VerifyPinnedExperimentalPeerRequest(
			answer.Request, network, epoch, expectedRoot, roster, expectedResponder,
		) != nil {
		return ErrExperimentalPeerAuth
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), answer.Request.ResponderKey)
	if err != nil {
		return ErrExperimentalPeerAuth
	}
	payload, err := answer.unsignedPayload()
	if err != nil {
		return ErrExperimentalPeerAuth
	}
	digest := experimentalPeerDigest(experimentalPeerAnswerDomain, payload)
	if mldsa.Verify(pub, digest[:], answer.ResponderSignature,
		&mldsa.Options{Context: experimentalPeerAnswerDomain}) != nil {
		return ErrExperimentalPeerAuth
	}
	return nil
}
