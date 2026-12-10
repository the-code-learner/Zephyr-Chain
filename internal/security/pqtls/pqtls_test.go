package pqtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
)

func chainFixture(t *testing.T, curve elliptic.Curve, isCA bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{
		Subject:    x509.Certificate{}.Subject,
		PublicKey:  &key.PublicKey,
		IsCA:       isCA,
	}
}

func validState(t *testing.T) tls.ConnectionState {
	t.Helper()
	leaf := chainFixture(t, elliptic.P384(), false)
	intermediate := chainFixture(t, elliptic.P384(), true)
	root := chainFixture(t, elliptic.P384(), true)
	return tls.ConnectionState{
		HandshakeComplete: true,
		Version:           tls.VersionTLS13,
		CurveID:           tls.X25519MLKEM768,
		PeerCertificates:  []*x509.Certificate{leaf, intermediate},
		VerifiedChains:    [][]*x509.Certificate{{leaf, intermediate, root}},
	}
}

func TestStrictClientConfigDoesNotPermitLegacyTLSOrPlaintextFallback(t *testing.T) {
	if _, err := NewClientConfig(""); !errors.Is(err, ErrHybridTLSRequired) {
		t.Fatalf("empty hostname accepted: %v", err)
	}
	cfg, err := NewClientConfig("zephyr.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS13 ||
		cfg.MaxVersion != tls.VersionTLS13 || cfg.ServerName != "zephyr.example.org" ||
		len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 ||
		cfg.VerifyConnection == nil {
		t.Fatal("strict client configuration permits a legacy/downgraded handshake")
	}
	state := validState(t)
	if err := cfg.VerifyConnection(state); err != nil {
		t.Fatalf("safe synthetic TLS state unexpectedly refused: %v", err)
	}
}

func TestHybridTLSFailsClosedOnDowngradesAndUntrustedChains(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*tls.ConnectionState)
		want   error
	}{
		{"TLS1.2", func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 }, ErrHybridTLSRequired},
		{"classical-only group", func(s *tls.ConnectionState) { s.CurveID = tls.X25519 }, ErrHybridTLSRequired},
		{"secp256 hybrid is not approved profile", func(s *tls.ConnectionState) { s.CurveID = tls.SecP256r1MLKEM768 }, ErrHybridTLSRequired},
		{"unconfirmed handshake", func(s *tls.ConnectionState) { s.HandshakeComplete = false }, ErrHybridTLSRequired},
		{"no trusted chain", func(s *tls.ConnectionState) { s.VerifiedChains = nil }, ErrHybridTLSRequired},
		{"empty trusted chain", func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{}} }, ErrHybridTLSRequired},
		{"no peer certificate", func(s *tls.ConnectionState) { s.PeerCertificates = nil }, ErrHybridTLSRequired},
		{"nil CA", func(s *tls.ConnectionState) { s.VerifiedChains[0][1] = nil }, ErrHybridTLSRequired},
		{"P256 server leaf", func(s *tls.ConnectionState) {
			s.VerifiedChains[0][0] = chainFixture(t, elliptic.P256(), false)
		}, ErrP256Certificate},
		{"P256 intermediate CA", func(s *tls.ConnectionState) {
			s.VerifiedChains[0][1] = chainFixture(t, elliptic.P256(), true)
		}, ErrP256Certificate},
		{"P256 root CA", func(s *tls.ConnectionState) {
			s.VerifiedChains[0][2] = chainFixture(t, elliptic.P256(), true)
		}, ErrP256Certificate},
		{"alternate P256 trusted chain", func(s *tls.ConnectionState) {
			other := append([]*x509.Certificate(nil), s.VerifiedChains[0]...)
			other[1] = chainFixture(t, elliptic.P256(), true)
			s.VerifiedChains = append(s.VerifiedChains, other)
		}, ErrP256Certificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := validState(t)
			tc.mutate(&state)
			err := VerifyHybridConnection(state)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
