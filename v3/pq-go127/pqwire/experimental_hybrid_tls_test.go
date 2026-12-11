package pqwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

// Deliberately CLASSICAL self-signed TEST CERTIFICATE: the successful
// hybrid-KEM lab is NOT proof of post-quantum TLS server authentication.
// No classical cert/private key is included in V3 production source.
func v3HybridTLSLabCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(41),
		Subject:               pkix.Name{CommonName: "v3-research-localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}, roots
}

func v3HybridTLSServerConfig(cert tls.Certificate, curve tls.CurveID) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curve},
		NextProtos:       []string{ExperimentalV3HybridALPN},
	}
}

// A real localhost TLS handshake verifies the selected hybrid ML-KEM KEM,
// trusted (but CLASSICAL) certificate, ALPN and SAME exporter on both ends.
func TestV3HybridTLSRealHandshakeAndExporterSymmetry(t *testing.T) {
	identity, roots := v3HybridTLSLabCert(t)
	clientConfig, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0",
		v3HybridTLSServerConfig(identity, tls.X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverExport := make(chan [32]byte, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		server, ok := conn.(*tls.Conn)
		if !ok {
			serverErr <- errors.New("unexpected non-TLS server")
			return
		}
		if err := server.Handshake(); err != nil {
			serverErr <- err
			return
		}
		exporter, err := ExperimentalV3HybridTLSExporter(server.ConnectionState())
		if err != nil {
			serverErr <- err
			return
		}
		serverExport <- exporter
	}()
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second},
		"tcp", listener.Addr().String(), clientConfig)
	if err != nil {
		t.Fatalf("real TLS1.3 X25519MLKEM768 handshake failed: %v", err)
	}
	defer client.Close()
	state := client.ConnectionState()
	if err := ValidateExperimentalV3HybridTLSClientSession(state); err != nil {
		t.Fatalf("strict hybrid TLS key exchange or x509 client verification refused: %v", err)
	}
	value, err := ExperimentalV3HybridTLSExporter(state)
	if err != nil || value == ([32]byte{}) {
		t.Fatalf("TLS exporter failed to establish channel-specific key: %v", err)
	}
	select {
	case server := <-serverExport:
		if !bytes.Equal(value[:], server[:]) {
			t.Fatal("two TLS endpoints derived DIFFERENT hybrid-KEM exporter values")
		}
	case err := <-serverErr:
		t.Fatalf("server could not complete real hybrid TLS handshake: %v", err)
	case <-time.After(7 * time.Second):
		t.Fatal("hybrid handshake server timed out")
	}
}

// A classical-only server is rejected rather than silently accepting
// traditional X25519 / P256 or downgrading the TLS protocol version.
func TestV3HybridTLSClassicalOnlyServerNoFallback(t *testing.T) {
	identity, roots := v3HybridTLSLabCert(t)
	clientConfig, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0",
		v3HybridTLSServerConfig(identity, tls.X25519))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		done <- conn.(*tls.Conn).Handshake()
	}()
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second},
		"tcp", listener.Addr().String(), clientConfig)
	if client != nil {
		client.Close()
	}
	if err == nil {
		t.Fatal("V3 client silently fell back to classical-only X25519")
	}
	select {
	case <-done:
	case <-time.After(7 * time.Second):
		t.Fatal("classical-only server handshake did not finish")
	}
}

func TestV3HybridTLSRefusesUnpinnedTrustAndUnsafeNegotiatedGroups(t *testing.T) {
	if _, err := NewExperimentalV3HybridTLSClientConfig("", x509.NewCertPool()); !errors.Is(err, ErrExperimentalV3HybridTLS) {
		t.Fatal("empty hostname or trust pool accepted")
	}
	if _, err := NewExperimentalV3HybridTLSClientConfig("localhost", nil); !errors.Is(err, ErrExperimentalV3HybridTLS) {
		t.Fatal("nil independently trusted root pool accepted")
	}
	_, roots := v3HybridTLSLabCert(t)
	conf, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil || conf.MinVersion != tls.VersionTLS13 ||
		conf.MaxVersion != tls.VersionTLS13 ||
		len(conf.CurvePreferences) != 1 || conf.CurvePreferences[0] != tls.X25519MLKEM768 ||
		conf.ServerName != "localhost" ||
		conf.VerifyConnection == nil {
		t.Fatal("hybrid TLS client did not pin exact TLS1.3 ML-KEM group")
	}
	cs := tls.ConnectionState{
		Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768,
		NegotiatedProtocol: ExperimentalV3HybridALPN,
		HandshakeComplete:  true,
		PeerCertificates:   []*x509.Certificate{{}},
		VerifiedChains:     [][]*x509.Certificate{{{}}},
	}
	if err := ValidateExperimentalV3HybridTLSClientSession(cs); err != nil {
		t.Fatalf("synthetic strictly valid state unexpectedly refused: %v", err)
	}
	for _, bad := range []tls.CurveID{
		tls.CurveP256, tls.X25519, tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024, tls.MLKEM1024,
	} {
		cs.CurveID = bad
		if err := ValidateExperimentalV3HybridTLSClientSession(cs); !errors.Is(err, ErrExperimentalV3HybridTLS) {
			t.Fatalf("unapproved group %v accepted (including P-256 fallback): %v", bad, err)
		}
	}
	cs.CurveID = tls.X25519MLKEM768
	cs.Version = tls.VersionTLS12
	if err := ValidateExperimentalV3HybridTLSClientSession(cs); !errors.Is(err, ErrExperimentalV3HybridTLS) {
		t.Fatal("TLS downgrade to TLS1.2 accepted")
	}
	cs.Version = tls.VersionTLS13
	cs.DidResume = true
	if err := ValidateExperimentalV3HybridTLSClientSession(cs); !errors.Is(err, ErrExperimentalV3HybridTLS) {
		t.Fatal("session resumption accepted without one-time proof")
	}
	cs.DidResume = false
	cs.NegotiatedProtocol = ""
	if err := ValidateExperimentalV3HybridTLSClientSession(cs); !errors.Is(err, ErrExperimentalV3HybridTLS) {
		t.Fatal("missing explicit Zephyr research ALPN accepted")
	}
	cs.NegotiatedProtocol = ExperimentalV3HybridALPN
	cs.VerifiedChains = nil
	if err := ValidateExperimentalV3HybridTLSClientSession(cs); !errors.Is(err, ErrExperimentalV3HybridTLS) {
		t.Fatal("unverified x509 chain accepted")
	}
}
