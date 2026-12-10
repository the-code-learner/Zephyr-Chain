// This program makes ONE read-only TLS handshake to the exact Zephyr
// workers.dev hostname. It never issues HTTP, reads credentials or modifies
// Cloudflare. A failure is an actionable P0 certificate-rotation finding.
package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/zephyr-chain/zephyr-chain/internal/security/pqtls"
)

const hostname = "zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev"

type certificateReport struct {
	Subject        string `json:"subject"`
	Issuer         string `json:"issuer"`
	PublicKeyType  string `json:"publicKeyType"`
	IsCA           bool   `json:"isCA"`
	P256           bool   `json:"p256"`
	ExpiresUTC     string `json:"expiresUTC"`
}

type tlsReport struct {
	Host                             string              `json:"host"`
	GoVersion                        string              `json:"goVersion"`
	TLS13                            bool                `json:"tls13"`
	Cipher                           string              `json:"cipher"`
	KeyAgreement                     string              `json:"keyAgreement"`
	SystemChainVerified              bool                `json:"systemChainVerified"`
	HybridAndNoP256Chain             bool                `json:"hybridAndNoP256Chain"`
	PostQuantumServerAuthProven      bool                `json:"postQuantumServerAuthProven"`
	Scope                            string              `json:"scope"`
	Certificates                     []certificateReport `json:"certificates"`
}

func audit() error {
	// No VerifyConnection hook: collect the independently WebPKI-verified
	// chain first, even when policy must then flag a P-256 leaf/CA.
	cfg := &tls.Config{
		ServerName:       hostname,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 12 * time.Second},
		"tcp",
		net.JoinHostPort(hostname, "443"),
		cfg,
	)
	if err != nil {
		return fmt.Errorf("TLS 1.3, hybrid key exchange or system CA verification unavailable: %w", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	report := tlsReport{
		Host:                        hostname,
		GoVersion:                   runtime.Version(),
		TLS13:                       state.Version == tls.VersionTLS13,
		Cipher:                      tls.CipherSuiteName(state.CipherSuite),
		KeyAgreement:                state.CurveID.String(),
		SystemChainVerified:         len(state.VerifiedChains) > 0,
		PostQuantumServerAuthProven: false,
		Scope:                       "client-to-Cloudflare-edge only; no HTTP; PQ TLS server authentication not proven",
	}
	if len(state.VerifiedChains) > 0 {
		for _, cert := range state.VerifiedChains[0] {
			report.Certificates = append(report.Certificates, certificateReport{
				Subject:       cert.Subject.CommonName,
				Issuer:        cert.Issuer.CommonName,
				PublicKeyType: cert.PublicKeyAlgorithm.String(),
				IsCA:          cert.IsCA,
				P256:          pqtls.IsP256Certificate(cert),
				ExpiresUTC:    cert.NotAfter.UTC().Format(time.RFC3339),
			})
		}
	}
	policyErr := pqtls.VerifyHybridConnection(state)
	report.HybridAndNoP256Chain = policyErr == nil
	wire, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(wire))
	if policyErr != nil {
		if errors.Is(policyErr, pqtls.ErrP256Certificate) {
			return fmt.Errorf("P0 certificate rotation required: %w", policyErr)
		}
		return policyErr
	}
	fmt.Println("ZEPHYR_HTTPS_TLS13_HYBRID_NO_P256_CHAIN=PASS; PQ_SERVER_AUTH=NOT_PROVEN")
	return nil
}

func main() {
	if err := audit(); err != nil {
		fmt.Fprintln(os.Stderr, "ZEPHYR_HTTPS_LIVE_AUDIT=BLOCKED:", err)
		os.Exit(1)
	}
}
