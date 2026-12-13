package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// This test is intentionally a SEPARATE compiled _test executable, never
// a public CLI mode. The GitHub workflow invokes one instance in EACH of
// two real Linux WireGuard network namespaces, with a restricted /128 route
// and no default route. It reuses the actual V3 Fly candidate's unchanged
// strict hybrid TLS/ML-DSA serveOne, certificate and exporter primitives.
// The shared cert path is a single-host lab pin, NOT remote trusted custody.
func TestV3ActualKernelWireGuardHybridMLDSANetns(t *testing.T) {
	role := os.Getenv("ZEPHYR_V3_NETNS_LAB_ROLE")
	if role == "" {
		t.Skip("requires explicit GitHub-hosted kernel WireGuard netns runner")
	}
	if runtime.GOOS != "linux" || (role != "server" && role != "client") ||
		os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("GITHUB_REPOSITORY") != "the-code-learner/Zephyr-Chain" {
		t.Fatal("netns crypto integration refuses non-original GitHub context")
	}
	s := scope{
		SHA:     os.Getenv("GITHUB_SHA"),
		Run:     os.Getenv("GITHUB_RUN_ID"),
		Attempt: os.Getenv("GITHUB_RUN_ATTEMPT"),
	}
	if !s.ok() {
		t.Fatal("missing source/run/attempt pin for signed netns transcript")
	}
	certPath := os.Getenv("ZEPHYR_V3_NETNS_CERT_PATH")
	temp := os.Getenv("RUNNER_TEMP")
	if temp == "" || !filepath.IsAbs(certPath) ||
		!strings.HasPrefix(certPath, filepath.Clean(temp)+string(os.PathSeparator)+"zephyr-v3-two-netns.") ||
		filepath.Base(certPath) != "tls-cert.pem" {
		t.Fatal("untrusted shared single-host TEST certificate path")
	}
	const innerAddress = "[fdaa:4321:0:1::2]:31454"
	if role == "server" {
		testWireGuardTLSResponder(t, s, innerAddress, certPath)
		return
	}
	testWireGuardTLSOriginalClient(t, s, innerAddress, certPath)
}

func testWireGuardTLSResponder(t *testing.T, s scope, address, certPath string) {
	t.Helper()
	certB64, keyB64, certPEM := fixturePEM(t)
	cfg, err := serverConfig(certB64, keyB64)
	if err != nil {
		t.Fatal("original V3 strict Fly peer TLS config rejected:", err)
	}
	base, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal("could not listen on WireGuard inner IPv6 address:", err)
	}
	defer base.Close()
	listener := tls.NewListener(base, cfg)
	defer listener.Close()
	// Publish only an ephemeral PUBLIC x509 certificate. The private key
	// stays in THIS namespace B process memory and is never exported.
	// O_EXCL + 0600 prevents stale or substituted shared test anchors.
	f, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("could not exclusively publish public lab TLS pin:", err)
	}
	if _, err := f.Write(certPEM); err != nil {
		_ = f.Close()
		t.Fatal("public cert short write:", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal("public cert sync failed:", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := base.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal("no real original TCP client reached isolated WireGuard endpoint:", err)
	}
	peer, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		t.Fatal("peer was not a real TLS connection")
	}
	if err := serveOne(peer, s); err != nil {
		t.Fatal("original TLS+ML-DSA request not authenticated over WireGuard:", err)
	}
	t.Log("PASS: namespace B generated independent ephemeral software keys, authenticated original signed ML-DSA PREVOTE over real TLS1.3/X25519MLKEM768 WireGuard inner TCP")
}

func testWireGuardTLSOriginalClient(t *testing.T, s scope, address, certPath string) {
	t.Helper()
	info, err := os.Lstat(certPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Size() < 200 || info.Size() > 4096 {
		t.Fatal("untrusted shared test certificate file or permissions")
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientConfig(cert)
	if err != nil {
		t.Fatal("untrusted test x509 pin:", err)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 7 * time.Second}, "tcp", address, cfg)
	if err != nil {
		t.Fatal("GitHub namespace A cannot reach original namespace B hybrid TLS over kernel WireGuard:", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	exporter, err := hybrid(conn, true)
	if err != nil || exporter == ([32]byte{}) {
		t.Fatal("no strict real hybrid TLS1.3/ALPN/exporter bound to original inner connection:", err)
	}
	ghKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([32]byte{}) {
		t.Fatal("invalid original GH client challenge")
	}
	signed, err := pqwire.SignExperimental(
		ghKey, pqwire.PurposePrevote, s.network(), 0, 1, 0,
		target("prevote", s, nonce, exporter, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := signed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(conn).Encode(message{
		SHA: s.SHA, Run: s.Run, Attempt: s.Attempt, Nonce: nonce, Prevote: wire,
	}); err != nil {
		t.Fatal("original PREVOTE transmission refused:", err)
	}
	var ans answer
	if err := read(conn, &ans); err != nil ||
		ans.SHA != s.SHA || ans.Run != s.Run || ans.Attempt != s.Attempt ||
		ans.Nonce != nonce || ans.PrevoteSHA != sha256.Sum256(wire) ||
		!ans.RealHybrid || !ans.NoCloudflare || !ans.NoMainnet ||
		len(ans.Witness) != pqwire.WireSize {
		t.Fatal("missing or untrusted inner TLS ML-DSA witness:", err)
	}
	witness, err := pqwire.ParseBinary(ans.Witness)
	if err != nil || bytes.Equal(witness.PublicKey, ghKey.PublicKey().Bytes()) ||
		verify(witness, s, pqwire.PurposeWitness, target("witness", s, nonce, exporter, wire)) != nil {
		t.Fatal("original independent namespace B FIPS204 witness not verified over original exporter")
	}
	t.Log("PASS: namespace A verified independently generated namespace B ML-DSA witness, strict hybrid TLS exporter, original client PREVOTE and private /128 WireGuard IPv6 endpoint")
	t.Log("UNPROVEN: cross-host WAN, Fly, independent operators/keys, trusted H0, BFT/PRECOMMIT finality, antirollback custody, PQ public x509, mainnet GO")
}
