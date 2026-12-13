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

// Each real kernel WG connection is a separate TLS session. A MUST be
// unable to reuse a previous valid signed PREVOTE under the new exporter,
// negotiate classical-only TLS, forge the pinned cert or corrupt a signature.
// The two successful sessions are independently signed and return different
// B-side witness keys. There is NO replay journal in this research server;
// the independent TLS exporter is what makes a cross-connection replay fail.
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
	// A knows ONLY this public, exact-owned, EXCLUSIVELY provisioned
	// same-host laboratory pin, never B's classical TLS signing secret.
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
	cases := []struct {
		name      string
		mustAdmit bool
	}{
		{"untrusted-cert", false},
		{"classical-only-downgrade", false},
		{"original-valid-hybrid-signature", true},
		{"cross-connection-replayed-original-signature", false},
		{"tampered-fips204-signature", false},
		{"fresh-independent-hybrid-signature", true},
	}
	for i, tc := range cases {
		if err := base.(*net.TCPListener).SetDeadline(time.Now().Add(22 * time.Second)); err != nil {
			t.Fatal(err)
		}
		raw, err := listener.Accept()
		if err != nil {
			t.Fatalf("%s: original kernel WireGuard peer never reached namespace B: %v", tc.name, err)
		}
		peer, ok := raw.(*tls.Conn)
		if !ok {
			_ = raw.Close()
			t.Fatalf("%s: non-TLS original inner TCP socket", tc.name)
		}
		err = serveOne(peer, s) // Actual Fly candidate's strict production-shaped responder.
		if (err == nil) != tc.mustAdmit {
			t.Fatalf("%s: unexpected B-side crypto admission result: %v", tc.name, err)
		}
		t.Logf("PASS: original B rejected=%t case=%d/%d (%s)", !tc.mustAdmit, i+1, len(cases), tc.name)
	}
	t.Log("PASS: namespace B rejected untrusted x509, classical downgrade, cross-exporter signature replay and modified ML-DSA-65 on real unchanged WireGuard kernel tunnel; two fresh hybrid signed requests accepted")
}

func netnsTLSConnection(address string, cfg *tls.Config) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 7 * time.Second}, "tcp", address, cfg)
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
	good, err := clientConfig(cert)
	if err != nil {
		t.Fatal("untrusted test x509 pin:", err)
	}

	// 1. The GH client must fail to trust a freshly generated WRONG x509
	// authority, even though its hostname matches the same test domain.
	_, _, stranger := fixturePEM(t)
	untrusted, err := clientConfig(stranger)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := netnsTLSConnection(address, untrusted)
	if err == nil {
		_ = conn.Close()
		t.Fatal("GH accepted an untrusted x509 cert over WireGuard")
	}
	t.Log("PASS: GH refused wrong certificate over real WireGuard endpoint")

	// 2. A classical-only TLS client must NOT downgrade the original
	// X25519MLKEM768-only GH/Fly peer, even if it trusts the right cert.
	classical := good.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519} // TEST-ONLY malicious negotiation.
	conn, err = netnsTLSConnection(address, classical)
	if err == nil {
		_ = conn.Close()
		t.Fatal("GH/B agreed to prohibited classical-only TLS group")
	}
	t.Log("PASS: GH/B refused classical-only TLS1.3 group over real WireGuard endpoint")

	// 3. Successful request with a fresh GH signing key, nonce and actual
	// TLS exporter. Retain the ORIGINAL exact signed bytes for replay.
	original, firstWitness := netnsFreshSignedExchange(t, s, address, good, false)
	t.Log("PASS: first mutual original-run hybrid TLS/FIPS204 proof accepted")

	// 4. Replay the SAME complete signed original PREVOTE on a fresh
	// X25519MLKEM768 TLS session. The new exporter MUST make it invalid.
	conn, err = netnsTLSConnection(address, good)
	if err != nil {
		t.Fatal("could not establish fresh strict hybrid TLS for replay:", err)
	}
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := hybrid(conn, true); err != nil {
		t.Fatal("fresh replay channel did not preserve strict PQ hybrid TLS:", err)
	}
	if err := json.NewEncoder(conn).Encode(original); err != nil {
		t.Fatal("cannot send original PREVOTE replay:", err)
	}
	var reply answer
	if err := read(conn, &reply); err == nil {
		t.Fatal("B authenticated an original PREVOTE copied across distinct hybrid TLS exporters")
	}
	_ = conn.Close()
	t.Log("PASS: independent GH/B TLS exporter made original signed PREVOTE replay fail on actual WireGuard TCP")

	// 5. Even a FRESH exporter-bound PREVOTE must fail when its real
	// canonical ML-DSA signature is changed in transit.
	netnsFreshSignedExchange(t, s, address, good, true)
	t.Log("PASS: tampered FIPS204 PREVOTE refused on actual kernel tunnel")

	// 6. The same original WireGuard keys survive ALL negative sessions;
	// a fresh signed TLS session is then accepted without any key reset.
	_, secondWitness := netnsFreshSignedExchange(t, s, address, good, false)
	if bytes.Equal(firstWitness, secondWitness) {
		t.Fatal("B reused a supposedly independent ML-DSA witness signing identity")
	}
	t.Log("PASS: second fresh successful hybrid TLS/ML-DSA session after four adversarial cases, with distinct B-side witness keys")
	t.Log("UNPROVEN: cross-host WAN/Fly peer lifecycle, independently governed long-term validator identities or real BFT PRECOMMIT/finality, trusted H0, PQ public x509, mainnet GO")
}

func netnsFreshSignedExchange(t *testing.T, s scope, address string, cfg *tls.Config, tamper bool) (message, []byte) {
	t.Helper()
	conn, err := netnsTLSConnection(address, cfg)
	if err != nil {
		t.Fatal("original strict hybrid WireGuard TLS connect refused:", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	exporter, err := hybrid(conn, true)
	if err != nil || exporter == ([32]byte{}) {
		t.Fatal("no strict real hybrid TLS1.3/ALPN/exporter on original kernel WG:", err)
	}
	ghKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([32]byte{}) {
		t.Fatal("no unique original GH fresh challenge")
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
	if tamper {
		// Modify an existing signature byte without changing framing,
		// signer's key, purpose, source scope or challenge.
		wire[len(wire)-1] ^= 0x01
	}
	msg := message{SHA: s.SHA, Run: s.Run, Attempt: s.Attempt, Nonce: nonce, Prevote: wire}
	if err := json.NewEncoder(conn).Encode(msg); err != nil {
		t.Fatal("original PREVOTE send failed:", err)
	}
	var ans answer
	err = read(conn, &ans)
	if tamper {
		if err == nil {
			t.Fatal("B accepted canonical-looking tampered ML-DSA-65 signature")
		}
		return message{}, nil
	}
	if err != nil || ans.SHA != s.SHA || ans.Run != s.Run || ans.Attempt != s.Attempt ||
		ans.Nonce != nonce || ans.PrevoteSHA != sha256.Sum256(wire) ||
		!ans.RealHybrid || !ans.NoCloudflare || !ans.NoMainnet ||
		len(ans.Witness) != pqwire.WireSize {
		t.Fatal("missing or untrusted real inner TLS ML-DSA witness:", err)
	}
	witness, err := pqwire.ParseBinary(ans.Witness)
	if err != nil || bytes.Equal(witness.PublicKey, ghKey.PublicKey().Bytes()) ||
		verify(witness, s, pqwire.PurposeWitness, target("witness", s, nonce, exporter, wire)) != nil {
		t.Fatal("independent namespace B FIPS204 witness not verified over original exporter")
	}
	return msg, witness.PublicKey
}
