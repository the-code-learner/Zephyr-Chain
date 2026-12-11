package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// THIS FILE IS TEST-ONLY. A disposable coordinator's separate ML-DSA
// admission key is provisioned to each child over its private startup
// environment, NOT a trusted production genesis or independent operator.
// The controller never possesses any validator's private voting key.
var hybridQuorumAdmissionNetwork = [32]byte{0x76, 0x33, 0xa9, 0x51}

const hybridQuorumAdmissionEpoch uint64 = 19
const hybridQuorumAdmissionAck byte = 0xa1

type hybridQuorumAdmissionTranscript struct {
	request        []byte
	answer         []byte
	requesterProof []byte
	responderProof []byte
}

func hybridQuorumAdmissionRoster(controller, validator []byte) ([]pqwire.Validator, [32]byte, error) {
	roster := []pqwire.Validator{
		{PublicKey: append([]byte(nil), controller...), Power: 1},
		{PublicKey: append([]byte(nil), validator...), Power: 1},
	}
	root, err := pqwire.RosterCommitment(hybridQuorumAdmissionNetwork, hybridQuorumAdmissionEpoch, roster)
	return roster, root, err
}

// The separate child process verifies the exact pre-enrolled controller
// identity, reserves this signed ZPH3 request exactly once BEFORE signing
// its ZPA3 answer, and authenticates both FIPS204 roles to the local TLS
// exporter. No /configure, /prevote or /precommit handler runs until the
// client completes this fresh-session mutual attestation.
func hybridQuorumAuthorizeServer(
	conn *tls.Conn, s *signer, controllerPub []byte,
	journal *pqwire.ExperimentalPeerResponderMemoryJournal,
) error {
	if conn == nil || s == nil || s.key == nil || journal == nil {
		return errLabRefusal
	}
	roster, root, err := hybridQuorumAdmissionRoster(controllerPub, s.key.PublicKey().Bytes())
	if err != nil {
		return errLabRefusal
	}
	requestWire := make([]byte, pqwire.ExperimentalPeerRequestSize)
	if _, err := io.ReadFull(conn, requestWire); err != nil {
		return errLabRefusal
	}
	request, err := pqwire.ParseExperimentalPeerRequest(requestWire)
	if err != nil || !bytes.Equal(request.RequesterKey, controllerPub) {
		return errLabRefusal
	}
	answer, err := pqwire.SignExperimentalPeerAnswerReserved(
		journal, s.key, request, hybridQuorumAdmissionNetwork,
		hybridQuorumAdmissionEpoch, root, roster,
	)
	if err != nil {
		return errLabRefusal
	}
	proofB, err := pqwire.SignExperimentalPeerChannelOnHybridTLSServer(
		conn, s.key, request, answer, hybridQuorumAdmissionNetwork,
		hybridQuorumAdmissionEpoch, root, roster, s.key.PublicKey().Bytes(),
	)
	if err != nil {
		return errLabRefusal
	}
	answerWire, err := answer.MarshalBinary()
	if err != nil {
		return errLabRefusal
	}
	response := make([]byte, 0, len(answerWire)+pqwire.SignatureSize)
	response = append(response, answerWire...)
	response = append(response, proofB.Signature...)
	if _, err := conn.Write(response); err != nil {
		return errLabRefusal
	}
	proofABytes := make([]byte, pqwire.SignatureSize)
	if _, err := io.ReadFull(conn, proofABytes); err != nil {
		return errLabRefusal
	}
	proofA := pqwire.ExperimentalPeerChannelAttestation{
		Role: pqwire.ExperimentalPeerChannelRequester, Signature: proofABytes,
	}
	if err := pqwire.VerifyPinnedExperimentalPeerChannelOnHybridTLSServer(
		conn, request, answer, hybridQuorumAdmissionNetwork,
		hybridQuorumAdmissionEpoch, root, roster, s.key.PublicKey().Bytes(),
		proofA, proofB,
	); err != nil {
		return errLabRefusal
	}
	_, err = conn.Write([]byte{hybridQuorumAdmissionAck})
	return err
}

func dialHybridQuorumTestTLS(t *testing.T, child hybridQuorumProcess) *tls.Conn {
	t.Helper()
	cert, err := x509.ParseCertificate(child.id.TestCertDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := pqwire.NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 7 * time.Second},
		"tcp", child.id.Addr, cfg)
	if err != nil {
		t.Fatalf("hybrid TLS to independent signer PID %d failed: %v", child.id.PID, err)
	}
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if err := pqwire.ValidateExperimentalV3HybridTLSClientSession(conn.ConnectionState()); err != nil {
		conn.Close()
		t.Fatalf("signer PID %d accepted unpinned TLS or key-exchange downgrade: %v", child.id.PID, err)
	}
	return conn
}

func startHybridQuorumAdmission(t *testing.T, child hybridQuorumProcess, conn *tls.Conn) (
	pqwire.ExperimentalPeerRequest, pqwire.ExperimentalPeerAnswer,
	pqwire.ExperimentalPeerChannelAttestation, hybridQuorumAdmissionTranscript,
) {
	t.Helper()
	if child.controller == nil {
		t.Fatal("no independently provisioned test controller identity")
	}
	roster, root, err := hybridQuorumAdmissionRoster(
		child.controller.PublicKey().Bytes(), child.id.PublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	cache := pqwire.NewExperimentalPeerSessionCache()
	request, err := cache.IssueExperimentalPeerChallenge(
		child.controller, hybridQuorumAdmissionNetwork,
		hybridQuorumAdmissionEpoch, root, roster, child.id.PublicKey, time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	requestWire, err := request.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(requestWire); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, pqwire.ExperimentalPeerAnswerSize+pqwire.SignatureSize)
	if _, err := io.ReadFull(conn, wire); err != nil {
		t.Fatalf("mutual FIPS204 TLS responder did not authenticate: %v", err)
	}
	answer, err := pqwire.ParseExperimentalPeerAnswer(wire[:pqwire.ExperimentalPeerAnswerSize])
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.VerifyAndConsumeExperimentalPeerAnswer(
		answer, hybridQuorumAdmissionNetwork, hybridQuorumAdmissionEpoch,
		root, roster, child.id.PublicKey,
	); err != nil {
		t.Fatalf("responder signed an unknown or reused challenge: %v", err)
	}
	proofB := pqwire.ExperimentalPeerChannelAttestation{
		Role:      pqwire.ExperimentalPeerChannelResponder,
		Signature: append([]byte(nil), wire[pqwire.ExperimentalPeerAnswerSize:]...),
	}
	proofA, err := pqwire.SignExperimentalPeerChannelOnVerifiedTLSClient(
		conn, child.controller, request, answer,
		hybridQuorumAdmissionNetwork, hybridQuorumAdmissionEpoch,
		root, roster, child.id.PublicKey,
	)
	if err != nil {
		t.Fatalf("controller FIPS204 TLS-exporter signature failed: %v", err)
	}
	if err := pqwire.VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(
		conn, request, answer, hybridQuorumAdmissionNetwork,
		hybridQuorumAdmissionEpoch, root, roster, child.id.PublicKey, proofA, proofB,
	); err != nil {
		t.Fatalf("mutual independent ML-DSA TLS role binding failed: %v", err)
	}
	transcript := hybridQuorumAdmissionTranscript{
		request:        append([]byte(nil), requestWire...),
		answer:         append([]byte(nil), wire[:pqwire.ExperimentalPeerAnswerSize]...),
		requesterProof: append([]byte(nil), proofA.Signature...),
		responderProof: append([]byte(nil), proofB.Signature...),
	}
	return request, answer, proofA, transcript
}

func finishHybridQuorumAdmission(conn *tls.Conn, proof []byte) error {
	if len(proof) != pqwire.SignatureSize {
		return errLabRefusal
	}
	if _, err := conn.Write(proof); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return err
	}
	if ack[0] != hybridQuorumAdmissionAck {
		return errLabRefusal
	}
	return nil
}

func openAuthorizedHybridQuorumSession(t *testing.T, child hybridQuorumProcess) *tls.Conn {
	t.Helper()
	conn := dialHybridQuorumTestTLS(t, child)
	_, _, proofA, _ := startHybridQuorumAdmission(t, child, conn)
	if err := finishHybridQuorumAdmission(conn, proofA.Signature); err != nil {
		conn.Close()
		t.Fatalf("no authenticated V3 channel was established: %v", err)
	}
	return conn
}

func expectHybridQuorumPeerClosed(t *testing.T, conn *tls.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	n, err := conn.Read(one[:])
	if n != 0 || err == nil {
		t.Fatal("unauthenticated or replayed TLS connection remained capable of receiving data")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("authentication failure timed out instead of closing connection: %v", err)
	}
}

func TestV3HybridTLSVoteAdmissionRejectsNoAuthCrossChannelAndRoleReflection(t *testing.T) {
	child := startHybridQuorumChild(t)
	// A bare HTTP request on a perfectly valid hybrid TLS connection is
	// NOT an authorized signing or configuration request.
	bare := dialHybridQuorumTestTLS(t, child)
	// Provide a full fixed-width but invalid ZPH3 frame so the server
	// can reject immediately without waiting for a slow client's EOF.
	bareFrame := make([]byte, pqwire.ExperimentalPeerRequestSize)
	copy(bareFrame, []byte("POST /configure HTTP/1.1\r\nHost: localhost\r\n\r\n"))
	if _, err := bare.Write(bareFrame); err != nil {
		t.Fatal(err)
	}
	expectHybridQuorumPeerClosed(t, bare)
	_ = bare.Close()

	// First genuine authenticated channel: retain PUBLIC proofs only.
	first := dialHybridQuorumTestTLS(t, child)
	_, _, proofA, transcript := startHybridQuorumAdmission(t, child, first)
	if err := finishHybridQuorumAdmission(first, proofA.Signature); err != nil {
		t.Fatal(err)
	}
	_ = first.Close()

	// The same signed challenge cannot be replayed on another TLS exporter:
	// the child reserved it before signing any answer.
	replay := dialHybridQuorumTestTLS(t, child)
	_, _ = replay.Write(transcript.request)
	expectHybridQuorumPeerClosed(t, replay)
	_ = replay.Close()

	// A fresh genuine challenge and response on a new TLS exporter cannot
	// be completed with the OLD requester proof from the first connection.
	relay := dialHybridQuorumTestTLS(t, child)
	_, _, _, _ = startHybridQuorumAdmission(t, child, relay)
	if err := finishHybridQuorumAdmission(relay, transcript.requesterProof); err == nil {
		t.Fatal("old per-TLS ML-DSA requester signature authorized a new session")
	}
	_ = relay.Close()

	// Reflection of the responder role's signature into the requester
	// role must fail even though both signatures are individually genuine.
	reflection := dialHybridQuorumTestTLS(t, child)
	_, _, _, reflected := startHybridQuorumAdmission(t, child, reflection)
	if err := finishHybridQuorumAdmission(reflection, reflected.responderProof); err == nil {
		t.Fatal("reflected FIPS204 responder identity authorized vote RPC")
	}
	_ = reflection.Close()

	// A failed authorization must never configure the child. The first
	// legitimate post-authenticated configuration still succeeds.
	status, raw := hybridQuorumPost(t, child, "/configure", signerConfig{
		Network: [32]byte{0x59}, Height: 1,
		Roster: []pqwire.Validator{{PublicKey: child.id.PublicKey, Power: 1}},
	})
	if status != 200 {
		t.Fatalf("malicious sessions reached child signer state: %d %q", status, raw)
	}
}
