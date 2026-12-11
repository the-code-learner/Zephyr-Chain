package pqwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

const experimentalChannelLabNetworkByte = 0x7d
const experimentalChannelLabEpoch = uint64(71)
const experimentalChannelLabMaxWireBytes = 256 << 10

// All types in this file are test-only. Never expose a production service.
// The self-signed TLS test certificate is deliberately CLASSICAL.
type experimentalChannelLabStartup struct {
	Addr       string
	PID        int
	PublicKey  []byte
	CertDER    []byte
	Production bool
}

type experimentalChannelLabFrame struct {
	Kind           string
	Request        []byte
	Answer         []byte
	RequesterProof []byte
	ResponderProof []byte
}

func experimentalChannelLabNetwork() [32]byte {
	return [32]byte{experimentalChannelLabNetworkByte, 0x5a, 0x47, 0x4d, 0x33}
}

func experimentalChannelLabRoster(a, b []byte) ([]Validator, [32]byte, error) {
	roster := []Validator{
		{PublicKey: append([]byte(nil), a...), Power: 1},
		{PublicKey: append([]byte(nil), b...), Power: 1},
	}
	root, err := RosterCommitment(experimentalChannelLabNetwork(), experimentalChannelLabEpoch, roster)
	return roster, root, err
}

// This Go test executable becomes a SEPARATE operating-system TLS server.
// Only its own PID owns responder ML-DSA private key and classical TEST TLS
// certificate private key. The parent sees only public pins on a local pipe.
func TestV3HybridPeerTLSServerChild(t *testing.T) {
	if os.Getenv("ZEPHYR_V3_HYBRID_CHANNEL_CHILD") != "1" {
		return
	}
	requesterPub, err := base64.StdEncoding.DecodeString(os.Getenv("ZEPHYR_V3_HYBRID_CHANNEL_REQUESTER"))
	if err != nil || len(requesterPub) != PublicKeySize {
		t.Fatal("invalid source-only requester public bootstrap key")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), requesterPub); err != nil {
		t.Fatal(err)
	}
	responder, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	responderPub := responder.PublicKey().Bytes()
	roster, root, err := experimentalChannelLabRoster(requesterPub, responderPub)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := v3HybridTLSLabCert(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	listener := tls.NewListener(tcp, v3HybridTLSServerConfig(cert, tls.X25519MLKEM768))
	defer listener.Close()
	ready := experimentalChannelLabStartup{
		Addr: tcp.Addr().String(), PID: os.Getpid(),
		PublicKey: responderPub, CertDER: cert.Certificate[0],
	}
	if err := json.NewEncoder(os.Stdout).Encode(ready); err != nil {
		t.Fatal(err)
	}
	journal := NewExperimentalPeerResponderMemoryJournal()
	for i := 0; i < 2; i++ {
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if err := experimentalChannelLabServeOne(
			conn, i, responder, requesterPub, roster, root, journal,
		); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Server verifies each signed client request against its own pinned roster.
// On the second genuine TLS session, it refuses the WHOLE exact earlier
// signed transcript because the local negotiated exporter is different.
func experimentalChannelLabServeOne(
	raw net.Conn, connectionNumber int, responder *mldsa.PrivateKey,
	requesterPub []byte, roster []Validator, root [32]byte,
	journal *ExperimentalPeerResponderMemoryJournal,
) error {
	conn, ok := raw.(*tls.Conn)
	if !ok {
		return ErrExperimentalPeerChannelBinding
	}
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return err
	}
	if err := conn.Handshake(); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if validateExperimentalV3HybridKeyExchange(state) != nil {
		return ErrExperimentalPeerChannelBinding
	}
	dec := json.NewDecoder(io.LimitReader(conn, experimentalChannelLabMaxWireBytes))
	dec.DisallowUnknownFields()
	enc := json.NewEncoder(conn)
	var in experimentalChannelLabFrame
	if err := dec.Decode(&in); err != nil {
		return err
	}
	if connectionNumber == 1 {
		if in.Kind != "replay-earlier-session" {
			return ErrExperimentalPeerChannelBinding
		}
		request, err := ParseExperimentalPeerRequest(in.Request)
		if err != nil {
			return err
		}
		answer, err := ParseExperimentalPeerAnswer(in.Answer)
		if err != nil {
			return err
		}
		oldA := ExperimentalPeerChannelAttestation{
			Role: ExperimentalPeerChannelRequester, Signature: in.RequesterProof,
		}
		oldB := ExperimentalPeerChannelAttestation{
			Role: ExperimentalPeerChannelResponder, Signature: in.ResponderProof,
		}
		if VerifyPinnedExperimentalPeerChannelOnHybridTLSServer(
			conn, request, answer, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
			root, roster, responder.PublicKey().Bytes(), oldA, oldB,
		) == nil {
			return errors.New("genuine previous ML-DSA channel signatures replayed on different TLS channel")
		}
		return enc.Encode(experimentalChannelLabFrame{Kind: "refused-cross-channel-replay"})
	}
	if in.Kind != "request" {
		return ErrExperimentalPeerChannelBinding
	}
	request, err := ParseExperimentalPeerRequest(in.Request)
	if err != nil || !bytes.Equal(request.RequesterKey, requesterPub) ||
		VerifyPinnedExperimentalPeerRequest(
			request, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
			root, roster, responder.PublicKey().Bytes(),
		) != nil {
		return ErrExperimentalPeerChannelBinding
	}
	answer, err := SignExperimentalPeerAnswerReserved(
		journal, responder, request, experimentalChannelLabNetwork(),
		experimentalChannelLabEpoch, root, roster,
	)
	if err != nil {
		return err
	}
	proofB, err := SignExperimentalPeerChannelOnHybridTLSServer(
		conn, responder, request, answer,
		experimentalChannelLabNetwork(), experimentalChannelLabEpoch, root,
		roster, responder.PublicKey().Bytes(),
	)
	if err != nil {
		return err
	}
	answerWire, err := answer.MarshalBinary()
	if err != nil {
		return err
	}
	if err := enc.Encode(experimentalChannelLabFrame{
		Kind: "answer", Answer: answerWire, ResponderProof: proofB.Signature,
	}); err != nil {
		return err
	}
	var next experimentalChannelLabFrame
	if err := dec.Decode(&next); err != nil {
		return err
	}
	if next.Kind != "requester-channel-proof" {
		return ErrExperimentalPeerChannelBinding
	}
	proofA := ExperimentalPeerChannelAttestation{
		Role: ExperimentalPeerChannelRequester, Signature: next.RequesterProof,
	}
	if err := VerifyPinnedExperimentalPeerChannelOnHybridTLSServer(
		conn, request, answer, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
		root, roster, responder.PublicKey().Bytes(), proofA, proofB,
	); err != nil {
		return err
	}
	return enc.Encode(experimentalChannelLabFrame{Kind: "mutual-channel-accepted"})
}

// A genuinely different operating-system PID completes the responder half,
// including real hybrid ML-KEM key exchange and separate ML-DSA custody.
func TestV3PeerChannelLiveTwoPIDTLS13HybridMLDSAAndCrossConnectionRelayRefusal(t *testing.T) {
	requester, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3HybridPeerTLSServerChild$")
	cmd.Env = append(os.Environ(),
		"ZEPHYR_V3_HYBRID_CHANNEL_CHILD=1",
		"ZEPHYR_V3_HYBRID_CHANNEL_REQUESTER="+base64.StdEncoding.EncodeToString(requester.PublicKey().Bytes()),
	)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var serverStderr bytes.Buffer
	cmd.Stderr = &serverStderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(io.LimitReader(pipe, 64<<10)).ReadBytes('\n')
	var child experimentalChannelLabStartup
	if err != nil || json.Unmarshal(line, &child) != nil ||
		child.PID <= 0 || child.PID == os.Getpid() || child.Production ||
		len(child.PublicKey) != PublicKeySize || len(child.CertDER) == 0 {
		t.Fatalf("separate ML-DSA PID did not supply valid public pins: %v %q stderr=%q",
			err, line, serverStderr.String())
	}
	host, _, err := net.SplitHostPort(child.Addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("TLS server child was not restricted to loopback: %s", child.Addr)
	}
	cert, err := x509.ParseCertificate(child.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert) // Local TEST bootstrap only; not independent WebPKI.
	cfg, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	roster, root, err := experimentalChannelLabRoster(requester.PublicKey().Bytes(), child.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dial := func() (*tls.Conn, [32]byte) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 7 * time.Second},
			"tcp", child.Addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		state := conn.ConnectionState()
		if err := ValidateExperimentalV3HybridTLSClientSession(state); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		exporter, err := ExperimentalV3HybridTLSExporter(state)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		return conn, exporter
	}
	first, firstExporter := dial()
	cache := NewExperimentalPeerSessionCache()
	request, err := cache.IssueExperimentalPeerChallenge(
		requester, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
		root, roster, child.PublicKey, time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	reqWire, err := request.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	firstDec := json.NewDecoder(io.LimitReader(first, experimentalChannelLabMaxWireBytes))
	firstDec.DisallowUnknownFields()
	firstEnc := json.NewEncoder(first)
	if err := firstEnc.Encode(experimentalChannelLabFrame{
		Kind: "request", Request: reqWire,
	}); err != nil {
		t.Fatal(err)
	}
	var response experimentalChannelLabFrame
	if err := firstDec.Decode(&response); err != nil || response.Kind != "answer" {
		t.Fatalf("live separate PID did not answer signed ZPH3: %v", err)
	}
	answer, err := ParseExperimentalPeerAnswer(response.Answer)
	if err != nil || cache.VerifyAndConsumeExperimentalPeerAnswer(
		answer, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
		root, roster, child.PublicKey,
	) != nil {
		t.Fatal("live responder failed exact signed ZPH3/ZPA3 and nonce replay gate")
	}
	proofA, err := SignExperimentalPeerChannelOnVerifiedTLSClient(
		first, requester, request, answer,
		experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
		root, roster, child.PublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	proofB := ExperimentalPeerChannelAttestation{
		Role: ExperimentalPeerChannelResponder, Signature: response.ResponderProof,
	}
	if err := VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(
		first, request, answer, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
		root, roster, child.PublicKey, proofA, proofB,
	); err != nil {
		t.Fatalf("separate OS PID TLS exporter and ML-DSA responder proof mismatched: %v", err)
	}
	if err := firstEnc.Encode(experimentalChannelLabFrame{
		Kind: "requester-channel-proof", RequesterProof: proofA.Signature,
	}); err != nil {
		t.Fatal(err)
	}
	var ack experimentalChannelLabFrame
	if err := firstDec.Decode(&ack); err != nil || ack.Kind != "mutual-channel-accepted" {
		t.Fatalf("independent responder PID rejected client ML-DSA exporter attestation: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, secondExporter := dial()
	defer second.Close()
	if secondExporter == firstExporter {
		t.Fatal("separate real TLS connections exported identical channel secrets")
	}
	if err := VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(
		second, request, answer, experimentalChannelLabNetwork(), experimentalChannelLabEpoch,
		root, roster, child.PublicKey, proofA, proofB,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("cross-session relay accepted in requester PID: %v", err)
	}
	secondDec := json.NewDecoder(io.LimitReader(second, experimentalChannelLabMaxWireBytes))
	secondEnc := json.NewEncoder(second)
	if err := secondEnc.Encode(experimentalChannelLabFrame{
		Kind: "replay-earlier-session", Request: reqWire, Answer: response.Answer,
		RequesterProof: proofA.Signature, ResponderProof: proofB.Signature,
	}); err != nil {
		t.Fatal(err)
	}
	var refusal experimentalChannelLabFrame
	if err := secondDec.Decode(&refusal); err != nil ||
		refusal.Kind != "refused-cross-channel-replay" {
		t.Fatalf("responder PID did not refuse previous session's ML-DSA proofs: %v", err)
	}
	t.Logf("V3 research only: two genuine OS PIDs, different ML-DSA keys, live TLS1.3 X25519MLKEM768, BOTH distinct ML-DSA exporter proofs, real second TLS connection rejects old signatures; classical X509 TEST cert, no mainnet GO")
}

func TestV3PeerChannelLiveTLSWrappersRejectMissingConn(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	peer := p.keys[1].PublicKey().Bytes()
	if _, err := SignExperimentalPeerChannelOnVerifiedTLSClient(
		nil, p.keys[0], p.request, p.answer,
		p.network, p.epoch, p.root, p.roster, peer,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("nil TLS client bypassed channel binding: %v", err)
	}
	if _, err := SignExperimentalPeerChannelOnHybridTLSServer(
		nil, p.keys[1], p.request, p.answer,
		p.network, p.epoch, p.root, p.roster, peer,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("nil TLS server bypassed channel binding: %v", err)
	}
	a := ExperimentalPeerChannelAttestation{Role: ExperimentalPeerChannelRequester}
	b := ExperimentalPeerChannelAttestation{Role: ExperimentalPeerChannelResponder}
	if err := VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(
		nil, p.request, p.answer,
		p.network, p.epoch, p.root, p.roster, peer, a, b,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("nil TLS client passed dual proof verification: %v", err)
	}
	if err := VerifyPinnedExperimentalPeerChannelOnHybridTLSServer(
		nil, p.request, p.answer,
		p.network, p.epoch, p.root, p.roster, peer, a, b,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("nil TLS server passed dual proof verification: %v", err)
	}
}

// A fully verified x509 certificate is NOT enough: a caller may
// accidentally negotiate pure/classical X25519. The live-connection
// wrappers must inspect the ACTUAL negotiated key agreement and
// refuse to produce even a valid ML-DSA channel signature in that case.
// This is an intentionally classical-only NEGATIVE TLS test fixture.
func TestV3PeerChannelTLSConnWrapperRejectsActualClassicalX25519Session(t *testing.T) {
	cert, roots := v3HybridTLSLabCert(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0",
		v3HybridTLSServerConfig(cert, tls.X25519))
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
		server, ok := conn.(*tls.Conn)
		if !ok {
			done <- ErrExperimentalPeerChannelBinding
			return
		}
		done <- server.Handshake()
	}()
	classical := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		ServerName:       "localhost",
		RootCAs:          roots,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{ExperimentalV3HybridALPN},
	}
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second},
		"tcp", listener.Addr().String(), classical)
	if err != nil {
		t.Fatalf("classical TLS test fixture could not handshake: %v", err)
	}
	defer client.Close()
	if state := client.ConnectionState(); state.Version != tls.VersionTLS13 ||
		state.CurveID != tls.X25519 || len(state.VerifiedChains) == 0 {
		t.Fatal("negative test did not establish the intended verified x509 classical-only TLS session")
	}
	p := testMakeExperimentalPeerPair(t)
	peer := p.keys[1].PublicKey().Bytes()
	if _, err := SignExperimentalPeerChannelOnVerifiedTLSClient(
		client, p.keys[0], p.request, p.answer,
		p.network, p.epoch, p.root, p.roster, peer,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("signed an ML-DSA attestation on a classical-only TLS session: %v", err)
	}
	a := ExperimentalPeerChannelAttestation{Role: ExperimentalPeerChannelRequester}
	b := ExperimentalPeerChannelAttestation{Role: ExperimentalPeerChannelResponder}
	if err := VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(
		client, p.request, p.answer,
		p.network, p.epoch, p.root, p.roster, peer, a, b,
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("accepted classical-only TLS as post-quantum channel: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("classical-only negative TLS server handshake: %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("classical-only negative TLS server timed out")
	}
}
