package pqwire

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
)

// ErrExperimentalV3HybridTLS is a fail-closed *research-only* key-exchange
// gate. This is NOT a certificate-signature or PQ server-identity guarantee.
var ErrExperimentalV3HybridTLS = errors.New("V3 research-only TLS1.3 hybrid ML-KEM policy or identity verification failed")

const (
	ExperimentalV3HybridALPN       = "zephyr-v3-pq-peer-research/1"
	experimentalV3TLSExporterLabel = "EXPORTER-zephyr-v3-mlkem768-peer-research-v1"
)

// validateExperimentalV3HybridKeyExchange checks the ACTUALLY NEGOTIATED
// TLS parameters, not just the configuration requested by a caller.
// X25519MLKEM768 combines X25519 with ML-KEM-768. It is not P-256.
// Go 1.27 ConnectionState.CurveID explicitly exposes the selected group.
//
// This does not authenticate a peer with ML-DSA. A traditional x509
// certificate may still contain RSA, ECDSA or Ed25519 trust roots, and
// the application MUST authenticate post-quantum peer identity with a
// TLS exporter-bound signed challenge before any production traffic.
func validateExperimentalV3HybridKeyExchange(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 ||
		cs.CurveID != tls.X25519MLKEM768 ||
		cs.NegotiatedProtocol != ExperimentalV3HybridALPN ||
		cs.DidResume {
		return ErrExperimentalV3HybridTLS
	}
	return nil
}

// ValidateExperimentalV3HybridTLSClientSession applies post-handshake
// checks to a fully verified TLS client-side connection state. A synthetic
// ConnectionState passed by a test is NOT trusted evidence of a handshake.
func ValidateExperimentalV3HybridTLSClientSession(cs tls.ConnectionState) error {
	if !cs.HandshakeComplete || validateExperimentalV3HybridKeyExchange(cs) != nil ||
		len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return ErrExperimentalV3HybridTLS
	}
	return nil
}

// NewExperimentalV3HybridTLSClientConfig is an isolated source-level policy.
// A nonempty caller-independent trust store and DNS hostname are mandatory.
// Config.CurvePreferences allows exactly X25519MLKEM768; no P-256, X25519
// alone, classical-only fallback, or P256+MLKEM negotiated group.
//
// WARNING: the trust store can still contain *classical* TLS cert chains,
// and TLS 1.3 hybrid KEM does not make authentication quantum safe.
// The returned mutable tls.Config is a TEST TOOL, not approved for mainnet.
func NewExperimentalV3HybridTLSClientConfig(
	hostname string, roots *x509.CertPool,
) (*tls.Config, error) {
	if hostname == "" || strings.TrimSpace(hostname) != hostname ||
		roots == nil || len(roots.Subjects()) == 0 {
		return nil, ErrExperimentalV3HybridTLS
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{ExperimentalV3HybridALPN},
		ServerName:       hostname,
		RootCAs:          roots.Clone(),
		VerifyConnection: func(cs tls.ConnectionState) error {
			if validateExperimentalV3HybridKeyExchange(cs) != nil ||
				len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return ErrExperimentalV3HybridTLS
			}
			return nil
		},
	}, nil
}

// ExperimentalV3HybridTLSExporter returns a TLS1.3 exporter secret only
// after the agreed hybrid group, ALPN and handshake completion are proven.
// Both sides of ONE TLS connection must derive the same exporter secret.
// A raw exporter is NOT an ML-DSA signature, nor a globally one-time nonce.
// Callers MUST separately sign a domain-separated digest of the exporter
// and exact peer role/key and enforce one-time consumption. Until that is
// integrated with the peer protocol, this cannot authorize mainnet traffic.
func ExperimentalV3HybridTLSExporter(cs tls.ConnectionState) ([32]byte, error) {
	if !cs.HandshakeComplete || validateExperimentalV3HybridKeyExchange(cs) != nil {
		return [32]byte{}, ErrExperimentalV3HybridTLS
	}
	value, err := cs.ExportKeyingMaterial(experimentalV3TLSExporterLabel, nil, 32)
	if err != nil || len(value) != 32 {
		return [32]byte{}, ErrExperimentalV3HybridTLS
	}
	var out [32]byte
	copy(out[:], value)
	return out, nil
}
