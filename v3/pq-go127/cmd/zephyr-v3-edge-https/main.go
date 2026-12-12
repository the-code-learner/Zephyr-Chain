// zephyr-v3-edge-https is a single-purpose, source-only GitHub Actions
// uploader for PUBLIC ML-DSA receipts. Its actual HTTPS request is forced
// onto TLS1.3/X25519MLKEM768 with verified system PKI. The public Cloudflare
// workers.dev leaf/CA signatures remain classical: this is NOT PQ WebPKI.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"
)

const (
	edgeHostname   = "zephyr-v3-oidc-edge.partnerships-536.workers.dev"
	edgeReceiptURL = "https://" + edgeHostname + "/_zephyr/v3/edge/v1/receipt"
	edgeMaxReceipt = 32768
	edgeMaxAck     = 16384
	edgeMaxJWT     = 14000
)

var (
	errEdgeHTTPS  = errors.New("V3 research HTTPS edge refused insecure or unverified transport")
	edgeJWTRegexp = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// During VerifyConnection TLS may not have set HandshakeComplete yet.
// The Go TLS stack still performs normal WebPKI chain/hostname validation
// because InsecureSkipVerify is NEVER set. The exact selected KEM and
// ALPN are checked independently of what the client requested.
func validateEdgeKeyExchange(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 ||
		cs.CurveID != tls.X25519MLKEM768 ||
		cs.NegotiatedProtocol != "http/1.1" ||
		cs.DidResume || len(cs.VerifiedChains) == 0 ||
		len(cs.PeerCertificates) == 0 {
		return errEdgeHTTPS
	}
	return nil
}

// No synthetic states are ever used to authorize a live request:
// the actual response's completed ConnectionState is checked again.
func verifyActualEdgeTLS(cs tls.ConnectionState) error {
	if !cs.HandshakeComplete {
		return errEdgeHTTPS
	}
	return validateEdgeKeyExchange(cs)
}

func newEdgeClient() *http.Client {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         edgeHostname,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: nil,
		VerifyConnection:   validateEdgeKeyExchange,
	}
	transport := &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		MaxConnsPerHost:   1,
		Proxy:             nil,
	}
	return &http.Client{
		Timeout: 40 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errEdgeHTTPS
		},
	}
}

// A short-lived GitHub OIDC JWT arrives on STDIN, not argv, files or
// artifact uploads. The token must never be logged. The signed receipt
// itself contains public ML-DSA material only, never a signer private key.
func readJWT(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, edgeMaxJWT+1))
	if err != nil || len(data) < 300 || len(data) > edgeMaxJWT ||
		!edgeJWTRegexp.Match(data) {
		return "", errEdgeHTTPS
	}
	return string(data), nil
}

func readPublicReceipt(path string) ([]byte, error) {
	if path == "" {
		return nil, errEdgeHTTPS
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() < 100 || info.Size() > edgeMaxReceipt {
		return nil, errEdgeHTTPS
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 100 || len(data) > edgeMaxReceipt ||
		!json.Valid(data) {
		return nil, errEdgeHTTPS
	}
	return data, nil
}

func submit(ctx context.Context, client *http.Client, token string, receipt []byte) ([]byte, error) {
	if ctx == nil || client == nil || token == "" ||
		len(receipt) < 100 || len(receipt) > edgeMaxReceipt {
		return nil, errEdgeHTTPS
	}
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, edgeReceiptURL, bytes.NewReader(receipt),
	)
	if err != nil {
		return nil, errEdgeHTTPS
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return nil, errEdgeHTTPS
	}
	defer resp.Body.Close()
	if resp.TLS == nil || verifyActualEdgeTLS(*resp.TLS) != nil ||
		resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Content-Type") == "" {
		return nil, errEdgeHTTPS
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, edgeMaxAck+1))
	if err != nil || len(raw) == 0 || len(raw) > edgeMaxAck ||
		!json.Valid(raw) {
		return nil, errEdgeHTTPS
	}
	return raw, nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("zephyr-v3-edge-https", flag.ContinueOnError)
	flags.SetOutput(stderr)
	receiptPath := flags.String("receipt", "", "existing public-only signed JSON receipt")
	ackPath := flags.String("ack", "", "new output ack JSON file")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		*receiptPath == "" || *ackPath == "" || *ackPath == *receiptPath {
		fmt.Fprintln(stderr, "refused: explicit receipt and new ack paths required")
		return 2
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("RUNNER_OS") != "Linux" ||
		os.Getenv("GITHUB_REPOSITORY") != "the-code-learner/Zephyr-Chain" {
		fmt.Fprintln(stderr, "refused: untrusted research runner environment")
		return 2
	}
	token, err := readJWT(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "refused: invalid OIDC token framing")
		return 2
	}
	receipt, err := readPublicReceipt(*receiptPath)
	if err != nil {
		fmt.Fprintln(stderr, "refused: invalid public receipt bytes")
		return 2
	}
	ack, err := submit(context.Background(), newEdgeClient(), token, receipt)
	if err != nil {
		fmt.Fprintln(stderr, "refused: HTTPS request did not prove exact hybrid TLS and accepted public ACK")
		return 1
	}
	f, err := os.OpenFile(*ackPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "refused: cannot create new public ACK")
		return 2
	}
	defer f.Close()
	if _, err := f.Write(ack); err != nil || f.Sync() != nil {
		fmt.Fprintln(stderr, "refused: cannot persist public ACK")
		return 1
	}
	fmt.Fprintln(stdout, "V3 SOURCE ONLY: live GitHub receipt sent on verified TLS1.3/X25519MLKEM768; public x509 remains classical, NO mainnet")
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
