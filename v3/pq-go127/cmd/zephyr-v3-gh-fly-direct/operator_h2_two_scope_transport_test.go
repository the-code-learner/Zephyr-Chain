package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func TestV3GHFlyDistinctABActualHybridTLSAndPinnedResponder(t *testing.T) {
	source := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1", RequireGHRunnerPolka: true}
	bundle, originalScope, sourceKey := testOriginalExecutedH1H2TLSFixture(t, source)
	source.PinnedGHKeyHash = originalScope.PinnedGHKeyHash
	newKey := func() *mldsa.PrivateKey {
		t.Helper()
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	requester, responder, operator := newKey(), newKey(), newKey()
	deployment := scope{SHA: source.SHA, Run: "67890", Attempt: "1", PinnedGHKeyHash: sha256.Sum256(requester.PublicKey().Bytes())}
	authority := sha256.Sum256(operator.PublicKey().Bytes())
	old := operatorTwoHeightPinValues{
		Protocol: twoHeightPinEnrollmentProtocol, SourceSHA: source.SHA, RunID: source.Run, Attempt: source.Attempt,
		GHRequesterSHA256: source.PinnedGHKeyHash,
		H0:                originalScope.ExecutedParentPin, H0StateRoot: originalScope.ExecutedParentStateRoot,
		H1BlockHash: originalScope.ExecutedTipBlockHash, H1StateRoot: originalScope.ExecutedTipStateRoot,
		H2BlockHash: originalScope.ExecutedH2BlockHash, H2StateRoot: originalScope.ExecutedH2StateRoot,
	}
	target, err := operatorTwoHeightPinTarget(old)
	if err != nil {
		t.Fatal(err)
	}
	signOperator := func(s scope, target [32]byte) []byte {
		t.Helper()
		e, err := pqwire.SignExperimental(operator, pqwire.PurposeWitness, s.network(), 0, 2, 0, target)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := e.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	envelope, err := json.Marshal(signedOperatorTwoHeightPins{
		Values: old, OperatorKey: operator.PublicKey().Bytes(), SignedWitness: signOperator(source, target),
	})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	v := twoScopeH2DeploymentValues{
		Protocol: twoScopeH2DeploymentProtocol, SourceSHA: source.SHA, SourceRun: source.Run, SourceAttempt: source.Attempt,
		DeploymentSHA: deployment.SHA, DeploymentRun: deployment.Run, DeploymentAttempt: deployment.Attempt,
		SourceOperatorEnvelopeSHA256: sha256.Sum256(envelope), SourceOriginalPacketSHA256: sha256.Sum256(packet),
		OperatorAuthoritySHA256: authority, DeploymentRequesterSHA256: deployment.PinnedGHKeyHash,
		ValidFromUnix: now.Unix() - 3, ValidUntilUnix: now.Unix() + 600,
	}
	permitTarget, err := twoScopeH2DeploymentTarget(v)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := json.Marshal(signedTwoScopeH2Deployment{
		Values: v, OperatorKey: operator.PublicKey().Bytes(), SignedWitness: signOperator(deployment, permitTarget),
	})
	if err != nil {
		t.Fatal(err)
	}
	trust := twoScopeTransportTrust{
		Source: source, Deployment: deployment, OperatorSHA256: authority,
		PermitSHA256: sha256.Sum256(permit), ResponderSHA256: sha256.Sum256(responder.PublicKey().Bytes()),
	}
	req := twoScopeTransportRequest{Protocol: twoScopeTransportProtocol, SourceEnvelope: envelope, Original: &bundle, Permit: permit}
	g, err := verifyTwoScopeTransportEvidence(trust, req, now)
	if err != nil || g.Source.network() == g.Deployment.network() || g.ValidUntilUnix != v.ValidUntilUnix {
		t.Fatal("invalid separate A/B fixture")
	}
	certB64, keyB64, certPEM := fixturePEM(t)
	cfg, err := serverConfig(certB64, keyB64)
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := clientConfig(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	exchange := func(serverTrust twoScopeTransportTrust, serverKey *mldsa.PrivateKey, serverClock func() time.Time, client func(*tls.Conn) error) (error, error) {
		t.Helper()
		ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		served := make(chan error, 1)
		go func() {
			raw, err := ln.Accept()
			if err != nil {
				served <- err
				return
			}
			served <- serveTwoScopeH2Research(raw.(*tls.Conn), serverTrust, serverKey, serverClock)
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), clientCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if conn.SetDeadline(time.Now().Add(14*time.Second)) != nil {
			t.Fatal("test deadline")
		}
		clientErr := client(conn)
		conn.Close()
		return clientErr, <-served
	}
	probe := func(tr twoScopeTransportTrust, key *mldsa.PrivateKey, payload twoScopeTransportRequest, c func() time.Time) func(*tls.Conn) error {
		return func(conn *tls.Conn) error {
			r, err := probeTwoScopeH2Research(conn, tr, key, payload, c)
			if err == nil && (r.H2BlockHash != originalScope.ExecutedH2BlockHash ||
				r.H2StateRoot != originalScope.ExecutedH2StateRoot ||
				r.H2PrevoteQC != sha256.Sum256(bundle.H2PrevoteQC) ||
				r.H2PrecommitQC != sha256.Sum256(bundle.H2PrecommitQC)) {
				t.Fatal("real response did not bind original A H2")
			}
			return err
		}
	}
	if c, s := exchange(trust, responder, clock, probe(trust, requester, req, clock)); c != nil || s != nil {
		t.Fatalf("genuine A/B hybrid exchange failed: client=%v server=%v", c, s)
	}
	// Capture an actual request signed with its negotiated exporter,
	// then replay the identical bytes on a second real TLS session.
	var captured twoScopeTransportRequest
	send := func(conn *tls.Conn) error {
		exporter, err := hybrid(conn, true)
		if err != nil {
			return err
		}
		captured = req
		if _, err := rand.Read(captured.Nonce[:]); err != nil {
			return err
		}
		captured.Signature, err = signTwoScopeTransport(requester, g, trust.Deployment.PinnedGHKeyHash,
			twoScopeTransportTarget("request", g, trust.ResponderSHA256, captured.Nonce, exporter, [32]byte{}))
		if err != nil {
			return err
		}
		if err := json.NewEncoder(conn).Encode(captured); err != nil {
			return err
		}
		var response twoScopeTransportResponse
		return read(conn, &response)
	}
	if c, s := exchange(trust, responder, clock, send); c != nil || s != nil {
		t.Fatal("capture on original TLS connection failed")
	}
	if c, s := exchange(trust, responder, clock, func(conn *tls.Conn) error {
		if err := json.NewEncoder(conn).Encode(captured); err != nil {
			return err
		}
		var r twoScopeTransportResponse
		return read(conn, &r)
	}); c == nil || s == nil {
		t.Fatal("captured B transport signature replayed across TLS sessions")
	}
	wrongPermit := trust
	wrongPermit.PermitSHA256[0] ^= 1
	wrongB := trust
	wrongB.Deployment.Run = "67891"
	expired := func() time.Time { return time.Unix(v.ValidUntilUnix, 0) }
	for _, tc := range []struct {
		tr    twoScopeTransportTrust
		key   *mldsa.PrivateKey
		clock func() time.Time
	}{
		{wrongPermit, responder, clock},
		{wrongB, responder, clock},
		{trust, responder, expired},
	} {
		if c, s := exchange(tc.tr, tc.key, tc.clock, probe(trust, requester, req, clock)); c == nil || s == nil {
			t.Fatal("foreign permit/run or expired operator permit accepted")
		}
	}
	if c, _ := exchange(trust, responder, clock, probe(trust, sourceKey, req, clock)); c == nil {
		t.Fatal("original A requester signed for later B")
	}
	otherResponder := newKey()
	otherTrust := trust
	otherTrust.ResponderSHA256 = sha256.Sum256(otherResponder.PublicKey().Bytes())
	if c, s := exchange(otherTrust, otherResponder, clock, probe(trust, requester, req, clock)); c == nil || s == nil {
		t.Fatal("unapproved responder substituted")
	}
	alias := trust
	alias.ResponderSHA256 = trust.Deployment.PinnedGHKeyHash
	if _, err := verifyTwoScopeTransportEvidence(alias, req, now); err == nil {
		t.Fatal("responder aliases B")
	}
	alias.ResponderSHA256 = sha256.Sum256(bundle.H1.Boots[0].PublicKey)
	if _, err := verifyTwoScopeTransportEvidence(alias, req, now); err == nil {
		t.Fatal("responder aliases original A validator")
	}
}
