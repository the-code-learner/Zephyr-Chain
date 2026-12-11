package pqwire

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

func testExperimentalPeerChannelProofs(
	t *testing.T, p testPeerPair, secret [32]byte,
) (ExperimentalPeerChannelAttestation, ExperimentalPeerChannelAttestation) {
	t.Helper()
	a, err := SignExperimentalPeerChannelAttestation(
		p.keys[0], ExperimentalPeerChannelRequester, p.request, p.answer,
		p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), secret,
	)
	if err != nil {
		t.Fatal(err)
	}
	b, err := SignExperimentalPeerChannelAttestation(
		p.keys[1], ExperimentalPeerChannelResponder, p.request, p.answer,
		p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), secret,
	)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func testVerifyExperimentalPeerChannelProofs(
	p testPeerPair, exporter [32]byte,
	a, b ExperimentalPeerChannelAttestation,
) error {
	return VerifyPinnedExperimentalPeerChannelAttestations(
		p.request, p.answer, p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), exporter, a, b,
	)
}

func TestV3PeerChannelBindingRejectsRelayAndRoleReflection(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	exporter := [32]byte{0x73, 0x43, 0x42, 0x33}
	a, b := testExperimentalPeerChannelProofs(t, p, exporter)
	if err := testVerifyExperimentalPeerChannelProofs(p, exporter, a, b); err != nil {
		t.Fatalf("two genuine FIPS204 channel attestations rejected: %v", err)
	}
	mismatch := exporter
	mismatch[3] ^= 0x80
	if err := testVerifyExperimentalPeerChannelProofs(p, mismatch, a, b); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("relay across different TLS exporter accepted: %v", err)
	}
	if err := testVerifyExperimentalPeerChannelProofs(p, exporter, b, a); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("role-swapped ML-DSA proofs accepted: %v", err)
	}
	b.Signature = append([]byte(nil), b.Signature...)
	b.Signature[0] ^= 0x40
	if err := testVerifyExperimentalPeerChannelProofs(p, exporter, a, b); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("forged responder channel signature accepted: %v", err)
	}
}

func TestV3PeerChannelBindingRejectsImpersonationWrongRosterAndEmptyExporter(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	exporter := [32]byte{0x73, 0x50}
	for _, attempt := range []struct {
		index int
		role  ExperimentalPeerChannelRole
	}{
		{1, ExperimentalPeerChannelRequester},
		{0, ExperimentalPeerChannelResponder},
		{0, 99},
	} {
		if _, err := SignExperimentalPeerChannelAttestation(
			p.keys[attempt.index], attempt.role, p.request, p.answer,
			p.network, p.epoch, p.root, p.roster,
			p.keys[1].PublicKey().Bytes(), exporter,
		); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
			t.Fatalf("unexpected key/role %v signed: %v", attempt.role, err)
		}
	}
	a, b := testExperimentalPeerChannelProofs(t, p, exporter)
	if _, err := SignExperimentalPeerChannelAttestation(
		p.keys[0], ExperimentalPeerChannelRequester, p.request, p.answer,
		p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), [32]byte{},
	); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("zero TLS exporter accepted: %v", err)
	}
	p.root[0] ^= 0x10
	if err := testVerifyExperimentalPeerChannelProofs(p, exporter, a, b); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("untrusted roster pin accepted: %v", err)
	}
	p = testMakeExperimentalPeerPair(t)
	a, b = testExperimentalPeerChannelProofs(t, p, exporter)
	p.answer.ResponderNonce[0] ^= 0x40
	if err := testVerifyExperimentalPeerChannelProofs(p, exporter, a, b); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("changed signed transcript accepted: %v", err)
	}
}

func TestV3PeerChannelBindingGenuineTLS13HybridExporterAndTwoMLDSASignatures(t *testing.T) {
	cert, roots := v3HybridTLSLabCert(t)
	clientConfig, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0",
		v3HybridTLSServerConfig(cert, tls.X25519MLKEM768))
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
			serverErr <- errors.New("unexpected server transport")
			return
		}
		if err := server.Handshake(); err != nil {
			serverErr <- err
			return
		}
		value, err := ExperimentalV3HybridTLSExporter(server.ConnectionState())
		if err != nil {
			serverErr <- err
			return
		}
		serverExport <- value
	}()
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second},
		"tcp", listener.Addr().String(), clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cs := client.ConnectionState()
	if err := ValidateExperimentalV3HybridTLSClientSession(cs); err != nil {
		t.Fatal(err)
	}
	clientExporter, err := ExperimentalV3HybridTLSExporter(cs)
	if err != nil {
		t.Fatal(err)
	}
	var serverExporter [32]byte
	select {
	case serverExporter = <-serverExport:
	case err := <-serverErr:
		t.Fatal(err)
	case <-time.After(7 * time.Second):
		t.Fatal("real hybrid TLS exporter pairing timed out")
	}
	if serverExporter == ([32]byte{}) || serverExporter != clientExporter {
		t.Fatal("independent local TLS endpoints derived different hybrid exporters")
	}
	p := testMakeExperimentalPeerPair(t)
	a := func() ExperimentalPeerChannelAttestation {
		v, err := SignExperimentalPeerChannelAttestation(
			p.keys[0], ExperimentalPeerChannelRequester, p.request, p.answer,
			p.network, p.epoch, p.root, p.roster,
			p.keys[1].PublicKey().Bytes(), clientExporter)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}()
	b := func() ExperimentalPeerChannelAttestation {
		v, err := SignExperimentalPeerChannelAttestation(
			p.keys[1], ExperimentalPeerChannelResponder, p.request, p.answer,
			p.network, p.epoch, p.root, p.roster,
			p.keys[1].PublicKey().Bytes(), serverExporter)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}()
	if err := testVerifyExperimentalPeerChannelProofs(p, clientExporter, a, b); err != nil {
		t.Fatalf("live hybrid TLS exporter-bound FIPS204 peer attestations failed: %v", err)
	}
	otherConnection := clientExporter
	otherConnection[0] ^= 0x20
	if err := testVerifyExperimentalPeerChannelProofs(p, otherConnection, a, b); !errors.Is(err, ErrExperimentalPeerChannelBinding) {
		t.Fatalf("cross-session relay accepted with altered exporter: %v", err)
	}
	// The disposable lab TLS certificate remains CLASSICALLY signed.
	// These tests do NOT validate a PQ TLS public CA/leaf or mainnet GO.
}
