package pqwire

import (
	"crypto/mldsa"
	"crypto/tls"
)

// experimentalV3PeerExporterFromTLSConn obtains keying material DIRECTLY
// from this completed local TLS session; it is never supplied by the
// peer, read from an HTTP header or copied from a test fixture.
// Client-side calls MUST verify the actual x509 chain and hostname,
// selected hybrid KEM, pinned ALPN and TLS1.3, not just the requested
// Config. Server-side calls rely on the ML-DSA roster trust checked
// separately by Sign/Verify; no assumption of a PQ x509 server CA.
func experimentalV3PeerExporterFromTLSConn(
	conn *tls.Conn, clientSide bool,
) ([32]byte, error) {
	if conn == nil {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	state := conn.ConnectionState()
	if clientSide && ValidateExperimentalV3HybridTLSClientSession(state) != nil {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	exporter, err := ExperimentalV3HybridTLSExporter(state)
	if err != nil {
		return [32]byte{}, ErrExperimentalPeerChannelBinding
	}
	return exporter, nil
}

// SignExperimentalPeerChannelOnVerifiedTLSClient is a safer research
// adapter than manually supplying an arbitrary exporter. It requires a
// fully verified CLIENT-side live TLS1.3 hybrid X25519MLKEM768 channel
// and fixes the signing role to the requester's ML-DSA identity.
func SignExperimentalPeerChannelOnVerifiedTLSClient(
	conn *tls.Conn, requester *mldsa.PrivateKey,
	request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64, root [32]byte,
	roster []Validator, expectedResponder []byte,
) (ExperimentalPeerChannelAttestation, error) {
	exporter, err := experimentalV3PeerExporterFromTLSConn(conn, true)
	if err != nil {
		return ExperimentalPeerChannelAttestation{}, err
	}
	return SignExperimentalPeerChannelAttestation(
		requester, ExperimentalPeerChannelRequester, request, answer,
		network, epoch, root, roster, expectedResponder, exporter,
	)
}

// SignExperimentalPeerChannelOnHybridTLSServer reads the local exporter
// from a completed hybrid TLS SERVER connection. It fixes the role to
// the responder, whose independently pinned ML-DSA key must match
// the answer; a classical x509 test server cert is NOT PQ identity.
func SignExperimentalPeerChannelOnHybridTLSServer(
	conn *tls.Conn, responder *mldsa.PrivateKey,
	request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64, root [32]byte,
	roster []Validator, expectedResponder []byte,
) (ExperimentalPeerChannelAttestation, error) {
	exporter, err := experimentalV3PeerExporterFromTLSConn(conn, false)
	if err != nil {
		return ExperimentalPeerChannelAttestation{}, err
	}
	return SignExperimentalPeerChannelAttestation(
		responder, ExperimentalPeerChannelResponder, request, answer,
		network, epoch, root, roster, expectedResponder, exporter,
	)
}

// VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient requires
// classical x509 chain verification AND two independent FIPS204
// signatures on the locally derived TLS-exporter transcript.
// It does NOT turn classical WebPKI into post-quantum WebPKI.
func VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(
	conn *tls.Conn, request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64, root [32]byte,
	roster []Validator, expectedResponder []byte,
	requester, responder ExperimentalPeerChannelAttestation,
) error {
	exporter, err := experimentalV3PeerExporterFromTLSConn(conn, true)
	if err != nil {
		return err
	}
	return VerifyPinnedExperimentalPeerChannelAttestations(
		request, answer, network, epoch, root, roster, expectedResponder,
		exporter, requester, responder,
	)
}

// VerifyPinnedExperimentalPeerChannelOnHybridTLSServer likewise
// computes its OWN local exporter from the actual completed TLS
// connection and checks BOTH genuine ML-DSA signer roles. This method
// never accepts a peer-supplied exporter and requires externally
// authenticated pinned roster/epoch/genesis and a durable replay fence
// in any future production runtime.
func VerifyPinnedExperimentalPeerChannelOnHybridTLSServer(
	conn *tls.Conn, request ExperimentalPeerRequest, answer ExperimentalPeerAnswer,
	network [32]byte, epoch uint64, root [32]byte,
	roster []Validator, expectedResponder []byte,
	requester, responder ExperimentalPeerChannelAttestation,
) error {
	exporter, err := experimentalV3PeerExporterFromTLSConn(conn, false)
	if err != nil {
		return err
	}
	return VerifyPinnedExperimentalPeerChannelAttestations(
		request, answer, network, epoch, root, roster, expectedResponder,
		exporter, requester, responder,
	)
}
