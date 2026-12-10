package node

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/internal/security/pqtls"
)

func TestHybridOnlyWitnessSourceKeepsOperatorPinningAndEnforcesHandshakePolicy(t *testing.T) {
	source, err := NewHybridOnlyHTTPWitnessFloorSource("https://witness.example.org/v1/checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	if source.endpoint != "https://witness.example.org/v1/checkpoint" {
		t.Fatalf("unexpected endpoint: %q", source.endpoint)
	}
	transport, ok := source.client.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatal("strict witness reader lost its HTTP transport")
	}
	if transport.Proxy != nil || !transport.DisableCompression {
		t.Fatal("ambient proxies or automatic decompression enabled on signed witness bytes")
	}
	cfg := transport.TLSClientConfig
	if cfg == nil || cfg.InsecureSkipVerify ||
		cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 ||
		cfg.ServerName != "witness.example.org" ||
		len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 ||
		cfg.VerifyConnection == nil {
		t.Fatal("strict witness TLS handshake policy missing")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err != pqtls.ErrHybridTLSRequired {
		t.Fatalf("unverified witness transport accepted: %v", err)
	}
}

func TestHybridOnlyWitnessSourceRejectsPlaintextAndUnsafeURLs(t *testing.T) {
	for _, endpoint := range []string{
		"http://witness.example.org/v1/checkpoint",
		"https://127.0.0.1/v1/checkpoint",
		"https://witness.example.org/v1/checkpoint?redirect=1",
		"https://user@witness.example.org/v1/checkpoint",
	} {
		if source, err := NewHybridOnlyHTTPWitnessFloorSource(endpoint); err == nil || source != nil {
			t.Fatalf("unsafe witness endpoint accepted: %s", endpoint)
		}
	}
}
