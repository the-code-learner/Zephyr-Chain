package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func edgeVerifiedStateForTest() tls.ConnectionState {
	cert := &x509.Certificate{}
	return tls.ConnectionState{
		HandshakeComplete:  true,
		Version:            tls.VersionTLS13,
		CurveID:            tls.X25519MLKEM768,
		NegotiatedProtocol: "http/1.1",
		PeerCertificates:   []*x509.Certificate{cert},
		VerifiedChains:     [][]*x509.Certificate{{cert}},
	}
}

func TestV3EdgeHTTPSRejectsActuallyNegotiatedClassicalDowngrade(t *testing.T) {
	good := edgeVerifiedStateForTest()
	if err := verifyActualEdgeTLS(good); err != nil {
		t.Fatalf("valid synthetic test state wrongly refused: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*tls.ConnectionState)
	}{
		{"TLS1.2", func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 }},
		{"classical X25519", func(s *tls.ConnectionState) { s.CurveID = tls.X25519 }},
		{"P-256", func(s *tls.ConnectionState) { s.CurveID = tls.CurveP256 }},
		{"http2 instead of exact ALPN", func(s *tls.ConnectionState) { s.NegotiatedProtocol = "h2" }},
		{"unnegotiated ALPN", func(s *tls.ConnectionState) { s.NegotiatedProtocol = "" }},
		{"resumed session", func(s *tls.ConnectionState) { s.DidResume = true }},
		{"unverified certificate", func(s *tls.ConnectionState) { s.VerifiedChains = nil }},
		{"missing peer certificate", func(s *tls.ConnectionState) { s.PeerCertificates = nil }},
		{"incomplete handshake", func(s *tls.ConnectionState) { s.HandshakeComplete = false }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := good
			tc.mutate(&state)
			if err := verifyActualEdgeTLS(state); !errors.Is(err, errEdgeHTTPS) {
				t.Fatalf("synthetic insecure transport accepted: %v", err)
			}
			if state.HandshakeComplete {
				if err := validateEdgeKeyExchange(state); !errors.Is(err, errEdgeHTTPS) {
					t.Fatalf("insecure key exchange accepted in TLS verifier: %v", err)
				}
			}
		})
	}
}

func TestV3EdgeHTTPSClientCannotEnableClassicalFallbackOrRedirect(t *testing.T) {
	client := newEdgeClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.ForceAttemptHTTP2 ||
		!transport.DisableKeepAlives || client.Timeout <= 0 ||
		client.CheckRedirect == nil || transport.TLSClientConfig == nil {
		t.Fatal("edge HTTPS client did not pin the transport")
	}
	c := transport.TLSClientConfig
	if c.InsecureSkipVerify || c.ServerName != edgeHostname ||
		c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 ||
		len(c.CurvePreferences) != 1 || c.CurvePreferences[0] != tls.X25519MLKEM768 ||
		len(c.NextProtos) != 1 || c.NextProtos[0] != "http/1.1" ||
		c.ClientSessionCache != nil || c.VerifyConnection == nil {
		t.Fatal("Cloudflare receipt transport could negotiate classical fallback or untrusted server")
	}
	// VerifyConnection is invoked by Go during the handshake, before
	// HandshakeComplete may be true; it enforces actual curve/chain/ALPN.
	handshake := edgeVerifiedStateForTest()
	handshake.HandshakeComplete = false
	if err := c.VerifyConnection(handshake); err != nil {
		t.Fatalf("genuine handshake callback refused before complete: %v", err)
	}
	handshake.CurveID = tls.X25519
	if err := c.VerifyConnection(handshake); !errors.Is(err, errEdgeHTTPS) {
		t.Fatalf("classical handshake bypassed callback: %v", err)
	}
	request, err := http.NewRequest(http.MethodGet, edgeReceiptURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.CheckRedirect(request, []*http.Request{request}); !errors.Is(err, errEdgeHTTPS) {
		t.Fatalf("redirect to untrusted endpoint accepted: %v", err)
	}
}

func TestV3EdgeHTTPSNeverAcceptsTokenOrReceiptFromUntrustedSources(t *testing.T) {
	jwt := strings.Repeat("a", 160) + "." + strings.Repeat("b", 160) + "." + strings.Repeat("c", 160)
	if got, err := readJWT(strings.NewReader(jwt)); err != nil || got != jwt {
		t.Fatalf("well-formed local framing refused: %v", err)
	}
	for _, bad := range []string{
		"", "token", "Bearer " + jwt, jwt + "\n", jwt + "\r", jwt + " ",
		strings.Repeat("a", edgeMaxJWT+1),
	} {
		if _, err := readJWT(strings.NewReader(bad)); !errors.Is(err, errEdgeHTTPS) {
			t.Fatalf("malformed/OIDC secret framing accepted: length=%d", len(bad))
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "public.json")
	data := []byte(`{"public_only":"` + strings.Repeat("x", 120) + `"}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readPublicReceipt(path); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("legitimate bounded public receipt refused: %v", err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(path, alias); err == nil {
		if _, err := readPublicReceipt(alias); !errors.Is(err, errEdgeHTTPS) {
			t.Fatal("symlinked receipt alias passed strict file input")
		}
	}
	if _, err := readPublicReceipt(filepath.Join(dir, "missing")); !errors.Is(err, errEdgeHTTPS) {
		t.Fatal("missing public receipt accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "garbage"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicReceipt(filepath.Join(dir, "garbage")); !errors.Is(err, errEdgeHTTPS) {
		t.Fatal("non-JSON receipt accepted")
	}
	t.Setenv("GITHUB_ACTIONS", "false")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-receipt", path, "-ack", filepath.Join(dir, "never.json")},
		strings.NewReader(jwt), &stdout, &stderr); code == 0 {
		t.Fatal("non-GitHub caller transmitted OIDC or produced ACK")
	}
	if _, err := os.Stat(filepath.Join(dir, "never.json")); !os.IsNotExist(err) {
		t.Fatal("unauthorized CLI created public ACK file")
	}
	if strings.Contains(stdout.String(), jwt) || strings.Contains(stderr.String(), jwt) {
		t.Fatal("JWT leaked into output")
	}
}
