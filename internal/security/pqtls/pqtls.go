// Package pqtls provides strict, fail-closed hybrid TLS policies for
// experimental Zephyr V3 external HTTPS connections. This package does NOT
// make x509 certificates or the server's authentication post-quantum.
package pqtls

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

var (
	ErrHybridTLSRequired = errors.New("TLS 1.3 with X25519MLKEM768 and verified certificate chain required")
	ErrP256Certificate   = errors.New("P-256 TLS leaf or CA key prohibited in strict Zephyr V3 HTTPS")
)

// NewClientConfig requires TLS 1.3 and the X25519+ML-KEM-768 hybrid key
// agreement, with ordinary system CA trust and no P-256 leaf/CA keys.
// It deliberately does not enable InsecureSkipVerify, certificate bypasses,
// fallback to classical-only X25519, or implicit external proxies.
// Additional independent post-quantum server authentication is still needed
// before production activation.
func NewClientConfig(hostname string) (*tls.Config, error) {
	if hostname == "" {
		return nil, ErrHybridTLSRequired
	}
	return &tls.Config{
		ServerName:       hostname,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		VerifyConnection: VerifyHybridConnection,
	}, nil
}

// VerifyHybridConnection runs AFTER Go's ordinary WebPKI verification.
// VerifiedChains comes from the actual TLS handshake and is mandatory; a
// manually pinned key, or a self-reported HTTPS service flag, cannot replace
// the authenticated chain. All verified alternative paths are checked to
// avoid treating an ambiguous legacy P-256 path as clean.
func VerifyHybridConnection(state tls.ConnectionState) error {
	if !state.HandshakeComplete ||
		state.Version != tls.VersionTLS13 ||
		state.CurveID != tls.X25519MLKEM768 ||
		len(state.VerifiedChains) == 0 ||
		len(state.PeerCertificates) == 0 {
		return ErrHybridTLSRequired
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 {
			return ErrHybridTLSRequired
		}
		for index, cert := range chain {
			if cert == nil {
				return ErrHybridTLSRequired
			}
			if (index == 0 || cert.IsCA) && isP256(cert) {
				return fmt.Errorf("%w: %q", ErrP256Certificate, cert.Subject.CommonName)
			}
		}
	}
	return nil
}

// IsP256Certificate exposes the exact key classification for read-only
// certificate-chain audit output. Certificate signature algorithms and public
// key algorithms are distinct; policy checks the CA's own public key.
func IsP256Certificate(cert *x509.Certificate) bool {
	return isP256(cert)
}

func isP256(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && key.Curve != nil && key.Curve.Params().Name == "P-256"
}
