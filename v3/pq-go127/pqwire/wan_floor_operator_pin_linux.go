//go:build linux

package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"time"
)

// ExperimentalWANFloorScope is installed independently of a peer's public
// readiness output. It names one original run and one exact network endpoint.
type ExperimentalWANFloorScope struct {
	SourceSHA, RunID, RunAttempt, Nonce string
	Address                             string
}

var wanFloorSHA = regexp.MustCompile("^[a-f0-9]{40}$")
var wanFloorNonce = regexp.MustCompile("^[a-f0-9]{32}$")
var wanFloorRun = regexp.MustCompile("^[1-9][0-9]{0,17}$")

func (s ExperimentalWANFloorScope) valid() bool {
	host, port, err := net.SplitHostPort(s.Address)
	n, portErr := strconv.Atoi(port)
	return wanFloorSHA.MatchString(s.SourceSHA) && s.SourceSHA != "0000000000000000000000000000000000000000" &&
		wanFloorNonce.MatchString(s.Nonce) && wanFloorRun.MatchString(s.RunID) &&
		wanFloorRun.MatchString(s.RunAttempt) && err == nil && net.ParseIP(host) != nil &&
		portErr == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port
}

// ExperimentalWANFloorPin binds the exact initial record and distinct
// transport keys, one exact TLS certificate and short admission window.
type ExperimentalWANFloorPin struct {
	Scope                                       ExperimentalWANFloorScope
	RecordSHA256, ClientSHA256, ResponderSHA256 [32]byte
	CertificateSHA256                           [32]byte
	NotBeforeUnix, NotAfterUnix                 int64
}

type ExperimentalSignedWANFloorPin struct {
	Values        ExperimentalWANFloorPin
	OperatorKey   []byte
	SignedWitness []byte
}

func wanFloorPinNetwork(s ExperimentalWANFloorScope) [32]byte {
	raw, _ := json.Marshal(s)
	return sha256.Sum256(append([]byte("zephyr/v3/research/wan-floor/operator-network/1\x00"), raw...))
}

func wanFloorPinTarget(v ExperimentalWANFloorPin) [32]byte {
	raw, _ := json.Marshal(v)
	return sha256.Sum256(append([]byte("zephyr/v3/research/wan-floor/operator-pin/1\x00"), raw...))
}

func (v ExperimentalWANFloorPin) valid() bool {
	return v.Scope.valid() && v.NotBeforeUnix > 0 && v.NotAfterUnix > v.NotBeforeUnix &&
		v.NotAfterUnix-v.NotBeforeUnix <= 720 && v.RecordSHA256 != ([32]byte{}) &&
		v.ClientSHA256 != ([32]byte{}) && v.ResponderSHA256 != ([32]byte{}) &&
		v.CertificateSHA256 != ([32]byte{}) && v.ClientSHA256 != v.ResponderSHA256
}

// SignExperimentalWANFloorPin is an offline operator primitive. Calling
// it does not establish provenance: the operator must separately verify
// the guest identity before signing; never sign arbitrary log output.
func SignExperimentalWANFloorPin(key *mldsa.PrivateKey, v ExperimentalWANFloorPin) (ExperimentalSignedWANFloorPin, error) {
	if key == nil || !v.valid() {
		return ExperimentalSignedWANFloorPin{}, ErrExperimentalFencing
	}
	pub := key.PublicKey().Bytes()
	hash := sha256.Sum256(pub)
	if hash == v.ClientSHA256 || hash == v.ResponderSHA256 {
		return ExperimentalSignedWANFloorPin{}, ErrExperimentalFencing
	}
	// ZPQ3 requires nonzero height; 1 is an enrollment-domain constant,
	// not an assertion that any consensus block has finalized.
	w, err := SignExperimental(key, PurposeWitness, wanFloorPinNetwork(v.Scope), 0, 1, 0, wanFloorPinTarget(v))
	if err != nil {
		return ExperimentalSignedWANFloorPin{}, err
	}
	raw, err := w.MarshalBinary()
	if err != nil {
		return ExperimentalSignedWANFloorPin{}, err
	}
	return ExperimentalSignedWANFloorPin{Values: v, OperatorKey: pub, SignedWitness: raw}, nil
}

// VerifyExperimentalWANFloorPin authenticates the independently installed
// public enrollment inputs before any network setup. It takes no private
// key and opens no connection. It does not attest physical custody or
// actual tunnel readiness, and its result is not a substitute for the
// validator's own admission and mutual channel authentication.
func VerifyExperimentalWANFloorPin(expectedScope ExperimentalWANFloorScope, expectedOperator [32]byte, initialRecord, client, responder, certDER []byte, signed ExperimentalSignedWANFloorPin, now time.Time) error {
	_, _, err := verifyExperimentalWANFloorPin(expectedScope, expectedOperator, initialRecord, client, responder, certDER, signed, now)
	return err
}

func verifyExperimentalWANFloorPin(expectedScope ExperimentalWANFloorScope, expectedOperator [32]byte, initialRecord, client, responder, certDER []byte, signed ExperimentalSignedWANFloorPin, now time.Time) (ExperimentalAnchoredValidatorRecord, *x509.Certificate, error) {
	refuse := func() (ExperimentalAnchoredValidatorRecord, *x509.Certificate, error) {
		return ExperimentalAnchoredValidatorRecord{}, nil, ErrExperimentalFencing
	}
	v := signed.Values
	if !v.valid() || v.Scope != expectedScope || expectedOperator == ([32]byte{}) ||
		now.Unix() < v.NotBeforeUnix || now.Unix() >= v.NotAfterUnix || len(client) != PublicKeySize ||
		len(initialRecord) != anchoredValidatorWireSize || len(responder) != PublicKeySize ||
		len(certDER) == 0 || len(certDER) > 4096 ||
		len(signed.OperatorKey) != PublicKeySize || len(signed.SignedWitness) != WireSize ||
		sha256.Sum256(signed.OperatorKey) != expectedOperator ||
		sha256.Sum256(initialRecord) != v.RecordSHA256 ||
		sha256.Sum256(client) != v.ClientSHA256 ||
		sha256.Sum256(responder) != v.ResponderSHA256 || sha256.Sum256(certDER) != v.CertificateSHA256 ||
		expectedOperator == v.ClientSHA256 || expectedOperator == v.ResponderSHA256 {
		return refuse()
	}
	record, err := ParseExperimentalAnchoredValidatorRecord(initialRecord)
	if err != nil || record.Parent.Height != 0 || record.Journal.Revision != 1 ||
		record.RoundFloor != 0 || sha256.Sum256(record.Journal.ValidatorPublicKey) == expectedOperator {
		return refuse()
	}
	if _, err := newExperimentalFloorChannel(record.GenesisPin, record.Journal.ValidatorPublicKey, client, responder); err != nil {
		return refuse()
	}
	network := wanFloorPinNetwork(expectedScope)
	w, err := ParseBinary(signed.SignedWitness)
	if err != nil || w.Purpose != PurposeWitness || w.Network != network || w.Epoch != 0 ||
		w.Height != 1 || w.Round != 0 || w.Target != wanFloorPinTarget(v) ||
		!bytes.Equal(w.PublicKey, signed.OperatorKey) || w.VerifyCryptographic(network, 0, PurposeWitness) != nil {
		return refuse()
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil || cert.PublicKeyAlgorithm != x509.Ed25519 ||
		cert.VerifyHostname("zephyr-floor.invalid") != nil ||
		now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
		return refuse()
	}
	return record, cert, nil
}

// NewExperimentalOperatorPinnedWANFloorStore independently re-verifies
// the same public enrollment before constructing the authenticated channel.
// No caller's earlier offline verification is trusted as authorization.
func NewExperimentalOperatorPinnedWANFloorStore(expectedScope ExperimentalWANFloorScope, expectedOperator [32]byte, initialRecord []byte, client *mldsa.PrivateKey, responder, certDER []byte, signed ExperimentalSignedWANFloorPin, now time.Time) (*ExperimentalHybridAnchoredFloorStore, error) {
	refuse := func() (*ExperimentalHybridAnchoredFloorStore, error) { return nil, ErrExperimentalFencing }
	if client == nil {
		return refuse()
	}
	record, cert, err := verifyExperimentalWANFloorPin(expectedScope, expectedOperator, initialRecord, client.PublicKey().Bytes(), responder, certDER, signed, now)
	if err != nil {
		return refuse()
	}
	v := signed.Values
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	store, err := NewExperimentalHybridAnchoredFloorStore(expectedScope.Address, "zephyr-floor.invalid", roots,
		record.GenesisPin, record.Journal.ValidatorPublicKey, client, responder)
	if err != nil {
		return refuse()
	}
	// The single pinned root must also be the exact TLS leaf, not a
	// certificate signed by it. Preserve all default TLS verification.
	store.cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || sha256.Sum256(cs.PeerCertificates[0].Raw) != v.CertificateSHA256 {
			return ErrExperimentalFencing
		}
		return nil
	}
	return store, nil
}
