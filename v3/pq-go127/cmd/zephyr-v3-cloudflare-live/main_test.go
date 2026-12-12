package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func syntheticVerifiedHybrid() *tls.ConnectionState {
	cert := &x509.Certificate{}
	return &tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CurveID:            tls.X25519MLKEM768,
		NegotiatedProtocol: "http/1.1",
		HandshakeComplete:  true,
		PeerCertificates:   []*x509.Certificate{cert},
		VerifiedChains:     [][]*x509.Certificate{{cert}},
	}
}

func TestV3LiveOnlyAuthenticatedExactHybridTLSEvenWhenPending(t *testing.T) {
	real := syntheticVerifiedHybrid()
	if err := completedHybridConnection(*real); err != nil {
		t.Fatalf("genuine established TLS1.3 negotiated group rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*tls.ConnectionState)
	}{
		{"classical-only X25519", func(s *tls.ConnectionState) { s.CurveID = tls.X25519 }},
		{"TLS1.2", func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 }},
		{"no ALPN", func(s *tls.ConnectionState) { s.NegotiatedProtocol = "" }},
		{"HTTP2 ALPN", func(s *tls.ConnectionState) { s.NegotiatedProtocol = "h2" }},
		{"resumed session", func(s *tls.ConnectionState) { s.DidResume = true }},
		{"unverified certificate", func(s *tls.ConnectionState) { s.VerifiedChains = nil }},
		{"no TLS peer", func(s *tls.ConnectionState) { s.PeerCertificates = nil }},
		{"handshake not complete", func(s *tls.ConnectionState) { s.HandshakeComplete = false }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := *real
			tc.mutate(&s)
			if completedHybridConnection(s) == nil {
				t.Fatal("classical or unverified TLS evidence admitted to courier")
			}
		})
	}
	client := newPublicClient()
	if client.Transport.(*http.Transport).Proxy != nil ||
		!client.Transport.(*http.Transport).DisableKeepAlives ||
		client.Transport.(*http.Transport).ForceAttemptHTTP2 ||
		client.Transport.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS13 ||
		client.Transport.(*http.Transport).TLSClientConfig.MaxVersion != tls.VersionTLS13 ||
		len(client.Transport.(*http.Transport).TLSClientConfig.CurvePreferences) != 1 ||
		client.Transport.(*http.Transport).TLSClientConfig.CurvePreferences[0] != tls.X25519MLKEM768 ||
		client.CheckRedirect(nil, nil) == nil {
		t.Fatal("Go public courier might downgrade to classical, reconnect, proxy, resume, or redirect")
	}
}

func testLivePhaseWire(t *testing.T, phase string) []byte {
	t.Helper()
	if phase == "prevote" {
		return []byte(`{"slot":0,"commit_sha":"` + strings.Repeat("a", 40) + `","github_run_id":"123","github_attempt":"1","linux_boot_id":"aabbccdd-0000-4000-8000-000000000001","prevote_zpq3_b64":"` + strings.Repeat("A", 5000) + `","host_witness_zpq3_b64":"` + strings.Repeat("B", 5000) + `","production":false}`)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var network, target [32]byte
	network[0] = 1
	target[0] = 2
	purpose := pqwire.PurposePrecommit
	if phase == "witness" {
		purpose = pqwire.PurposeWitness
	}
	v, err := pqwire.SignExperimental(key, purpose, network, 0, 1, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := v.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func makeLiveResponse(t *testing.T, id identity, phase string, slot int, raw []byte, posted bool, status int, tlsState *tls.ConnectionState) *http.Response {
	t.Helper()
	sum := sha256.Sum256(raw)
	state := "ZEPHYR_V3_LIVE_UNTRUSTED_PUBLIC_MESSAGE"
	if posted {
		state = "ZEPHYR_V3_LIVE_PUBLIC_MESSAGE_STORED"
	}
	p := publicReply{
		State: state, Commit: id.Commit, RunID: id.RunID, Attempt: id.Attempt,
		Phase: phase, Slot: slot, PayloadDigest: hex.EncodeToString(sum[:]),
		DurablePublicStorage: true,
	}
	if !posted {
		p.PayloadB64 = base64.StdEncoding.EncodeToString(raw)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(b)),
		Header: http.Header{"Content-Type": []string{"application/json"}}, TLS: tlsState}
}

func TestV3LiveSenderAndReceiverVerifyEachPubMessageAndRejectForgedReceipt(t *testing.T) {
	id := identity{Commit: strings.Repeat("a", 40), RunID: "123", Attempt: "1"}
	public := testLivePhaseWire(t, "prevote")
	serverTLS := syntheticVerifiedHybrid()
	makeClient := func(mod func(*http.Response)) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != liveHost || r.URL.Scheme != "https" ||
				r.Header.Get("Authorization") != "Bearer test-jwt" ||
				r.Header.Get("Cache-Control") != "no-store" {
				return nil, errors.New("source-unpinned request")
			}
			post := r.Method == "POST"
			if post {
				var packet publicRequest
				if err := json.NewDecoder(r.Body).Decode(&packet); err != nil ||
					packet.Phase != "prevote" || packet.Slot != 0 ||
					packet.Commit != id.Commit || packet.RunID != id.RunID ||
					packet.Attempt != id.Attempt || packet.Production {
					return nil, errors.New("bad source claim")
				}
				raw, err := base64.StdEncoding.DecodeString(packet.PayloadB64)
				if err != nil || !bytes.Equal(raw, public) {
					return nil, errors.New("bad public evidence")
				}
			} else if r.URL.Query().Get("phase") != "prevote" || r.URL.Query().Get("slot") != "0" {
				return nil, errors.New("bad scoped query")
			}
			response := makeLiveResponse(t, id, "prevote", 0, public, post, 200, serverTLS)
			if mod != nil {
				mod(response)
			}
			return response, nil
		})}
	}
	for _, posted := range []bool{false, true} {
		var body []byte
		if posted {
			body = public
		}
		got, err := exchange(context.Background(), makeClient(nil), "test-jwt", id, "prevote", 0, body)
		if err != nil || !bytes.Equal(got, public) {
			t.Fatalf("genuine verified courier reply refused: %v", err)
		}
	}
	reject := []struct {
		name string
		mod  func(*http.Response)
	}{
		{"no TLS", func(r *http.Response) { r.TLS = nil }},
		{"classical group", func(r *http.Response) { s := *serverTLS; s.CurveID = tls.X25519; r.TLS = &s }},
		{"unverified WebPKI", func(r *http.Response) { s := *serverTLS; s.VerifiedChains = nil; r.TLS = &s }},
		{"bad content-type", func(r *http.Response) { r.Header.Set("Content-Type", "text/html") }},
		{"HTTP 401", func(r *http.Response) { r.StatusCode = 401 }},
		{"bad source SHA", func(r *http.Response) { r.Body = replaceResponseField(t, r, "commit_sha", strings.Repeat("b", 40)) }},
		{"wrong run", func(r *http.Response) { r.Body = replaceResponseField(t, r, "github_run_id", "999") }},
		{"wrong phase", func(r *http.Response) { r.Body = replaceResponseField(t, r, "phase", "precommit") }},
		{"forged hash", func(r *http.Response) {
			r.Body = replaceResponseField(t, r, "payload_sha256_hex", strings.Repeat("0", 64))
		}},
		{"mainnet overclaim", func(r *http.Response) { r.Body = replaceResponseField(t, r, "mainnet_authorized", true) }},
		{"peer TLS overclaim", func(r *http.Response) { r.Body = replaceResponseField(t, r, "direct_peer_hybrid_tls_verified", true) }},
		{"worker ML-DSA claim", func(r *http.Response) { r.Body = replaceResponseField(t, r, "verified_ml_dsa_by_worker", true) }},
	}
	for _, tc := range reject {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exchange(context.Background(), makeClient(tc.mod), "test-jwt", id, "prevote", 0, nil); err == nil {
				t.Fatal("forged relay answer or classical TLS authorized public V3 phase")
			}
		})
	}
	ready := makeClient(func(r *http.Response) { r.StatusCode = 404 })
	if _, err := exchange(context.Background(), ready, "test-jwt", id, "prevote", 0, nil); !errors.Is(err, errNotYet) {
		t.Fatalf("bounded missing phase not signaled as NOT READY: %v", err)
	}
	// This is an actual WAN-negative-only signal: a valid-authenticated
	// same-run attempt to overwrite a public D1 phase MUST report 409,
	// not pretend to be a successful new public ML-DSA PREVOTE.
	conflict := makeClient(func(r *http.Response) {
		r.StatusCode = 409
		r.Body = replaceResponseField(t, r, "state", "ZEPHYR_V3_LIVE_IMMUTABLE_SLOT_CONFLICT")
	})
	if _, err := exchange(context.Background(), conflict, "test-jwt", id, "prevote", 0, public); !errors.Is(err, errImmutableConflict) {
		t.Fatalf("real D1 conflicting phase slot was not distinguished as immutable: %v", err)
	}
	forgedConflict := makeClient(func(r *http.Response) {
		r.StatusCode = 409
		r.Body = replaceResponseField(t, r, "state", "FAKE_CONFLICT")
	})
	if _, err := exchange(context.Background(), forgedConflict, "test-jwt", id, "prevote", 0, public); errors.Is(err, errImmutableConflict) {
		t.Fatal("foreign 409 response was mistaken for a validated immutable D1 conflict")
	}
	unsafe := makeClient(func(r *http.Response) { r.StatusCode = 503 })
	if _, err := exchange(context.Background(), unsafe, "test-jwt", id, "prevote", 0, nil); errors.Is(err, errNotYet) {
		t.Fatal("Cloudflare failure mistaken for temporary missing public evidence")
	}
}

func replaceResponseField(t *testing.T, resp *http.Response, key string, value any) io.ReadCloser {
	t.Helper()
	original, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(original, &fields); err != nil {
		t.Fatal(err)
	}
	fields[key] = value
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return io.NopCloser(bytes.NewReader(b))
}

func TestV3LivePublicCourierRefusesPrivatePathSymlinkReplayAndMalformedJWT(t *testing.T) {
	id := identity{Commit: strings.Repeat("a", 40), RunID: "123", Attempt: "1"}
	root := t.TempDir()
	t.Setenv("GITHUB_WORKSPACE", root)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_SHA", id.Commit)
	t.Setenv("GITHUB_RUN_ID", id.RunID)
	t.Setenv("GITHUB_RUN_ATTEMPT", id.Attempt)
	if !id.originalGHRunner() {
		t.Fatal("CI runner refusal unexpectedly failed")
	}
	path := filepath.Join(root, "public", "validator-0.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	raw := testLivePhaseWire(t, "prevote")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if r, err := readPublic(path, "prevote", 0); err != nil || !bytes.Equal(r, raw) {
		t.Fatal(err)
	}
	if _, err := readPublic(path, "prevote", 1); err == nil {
		t.Fatal("arbitrary host public file admitted")
	}
	if _, err := readPublic(filepath.Join(root, "private.key"), "prevote", 0); err == nil {
		t.Fatal("arbitrary private key path admitted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	sensitive := filepath.Join(root, "private.key")
	if err := os.WriteFile(sensitive, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sensitive, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublic(path, "prevote", 0); err == nil {
		t.Fatal("public symlink to private key was followed")
	}
	if !validPhaseSlot("polka", 4) || validPhaseSlot("polka", 0) || validPhaseSlot("witness", 4) {
		t.Fatal("wrong quorum/slot role")
	}
	if !publicBytesValid(testLivePhaseWire(t, "precommit"), "precommit") ||
		publicBytesValid(testLivePhaseWire(t, "precommit"), "witness") {
		t.Fatal("signature purpose separation not enforced by local courier")
	}
	for _, s := range []string{"", "header.payload", "$BAD", "a.b.c", "a..c", strings.Repeat("a", maxJWTBytes+1)} {
		if _, err := readJWT(strings.NewReader(s)); err == nil {
			t.Fatalf("invalid OIDC JWT framing accepted: %q", s[:min(12, len(s))])
		}
	}
	var out, stderr bytes.Buffer
	// run rejects signing/export and malformed job identity before reading
	// JWT or making WAN requests.
	if code := run([]string{"-action=sign", "-phase=prevote", "-slot=0"}, strings.NewReader(""), &out, &stderr); code == 0 {
		t.Fatal("private-key signing mode exposed by public courier")
	}
	t.Setenv("GITHUB_REPOSITORY", "other/chain")
	if code := run([]string{"-action=post", "-phase=prevote", "-slot=0", "-sha=" + id.Commit, "-run=" + id.RunID,
		"-attempt=" + id.Attempt, "-in=" + path}, strings.NewReader(""), &out, &stderr); code == 0 {
		t.Fatal("foreign GitHub repo admitted public phase publisher")
	}
}
