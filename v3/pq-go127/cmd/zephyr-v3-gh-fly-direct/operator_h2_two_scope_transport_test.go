package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func TestV3GHFlyTwoScopeDistinctABActualHybridTLSAndPinnedResponder(t *testing.T) {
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
	// The separate responder grant is issued by the SAME off-path
	// authority, not by B, the responder or any original validator.
	unsignedReq, unsignedTrust := req, trust
	grant, err := signTwoScopeResponderGrant(trust, req, operator, now.Unix(), v.ValidUntilUnix, now)
	if err != nil || len(grant) != twoScopeResponderGrantSize {
		t.Fatal("operator did not authorize exact responder", err)
	}
	req.ResponderGrant = grant
	trust.ResponderGrantSHA256 = sha256.Sum256(grant)
	g, err := verifyTwoScopeTransportEvidence(trust, req, now)
	if err != nil || g.Source.network() == g.Deployment.network() || g.ValidUntilUnix != v.ValidUntilUnix {
		t.Fatal("invalid separate A/B fixture")
	}
	t.Run("independent responder attestation after full verification", func(t *testing.T) {
		verifier := newKey()
		pin := sha256.Sum256(verifier.PublicKey().Bytes())
		loads := 0
		load := func() (*mldsa.PrivateKey, error) {
			loads++
			return verifier, nil
		}
		a, err := verifyAndAttestResponderBoundH2(trust, req, pin, now, load)
		if err != nil || loads != 1 || a.Protocol != h2ResponderAttestationProtocol ||
			a.Receipt.ResponderSHA256 != fmt.Sprintf("%x", trust.ResponderSHA256) ||
			a.Receipt.ResponderGrantSHA256 != fmt.Sprintf("%x", trust.ResponderGrantSHA256) ||
			a.Receipt.GrantFromUnix != now.Unix() || a.Receipt.GrantUntilUnix != v.ValidUntilUnix ||
			a.Receipt.PermitSHA256 != fmt.Sprintf("%x", trust.PermitSHA256) {
			t.Fatal("verified responder attestation missing exact grant", err)
		}
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var fields struct {
			Receipt map[string]any `json:"receipt"`
		}
		if json.Unmarshal(raw, &fields) != nil || len(fields.Receipt) != 18 {
			t.Fatal("unexpected native responder receipt shape")
		}
		for _, bad := range []twoScopeTransportRequest{unsignedReq, {Protocol: req.Protocol, Original: req.Original, SourceEnvelope: req.SourceEnvelope, Permit: req.Permit, ResponderGrant: []byte("bad")}} {
			loads = 0
			if got, err := verifyAndAttestResponderBoundH2(trust, bad, pin, now, load); err == nil || got != (h2ResponderAttestation{}) || loads != 0 {
				t.Fatal("invalid grant reached independent verifier loader")
			}
		}
		loads = 0
		if got, err := verifyAndAttestResponderBoundH2(trust, req, trust.ResponderSHA256, now, load); err == nil || got != (h2ResponderAttestation{}) || loads != 0 {
			t.Fatal("responder used as independent verifier")
		}
	})
	t.Run("operator responder grant fail closed", func(t *testing.T) {
		reject := func(tr twoScopeTransportTrust, r twoScopeTransportRequest, at time.Time) {
			t.Helper()
			if got, err := verifyTwoScopeTransportEvidence(tr, r, at); err == nil || got != (verifiedTwoScopeH2Research{}) {
				t.Fatal("unapproved responder grant accepted")
			}
		}
		reject(unsignedTrust, unsignedReq, now)
		reject(trust, unsignedReq, now)
		reject(unsignedTrust, req, now)
		foreign := trust
		foreign.ResponderSHA256 = sha256.Sum256(newKey().PublicKey().Bytes())
		reject(foreign, req, now)
		foreign = trust
		foreign.ResponderGrantSHA256[0] ^= 1
		reject(foreign, req, now)
		// Even an altered packet with a matching configured hash must
		// still carry a valid operator signature over the exact target.
		tampered := req
		tampered.ResponderGrant = append([]byte(nil), grant...)
		tampered.ResponderGrant[len(grant)-1] ^= 1
		foreign = trust
		foreign.ResponderGrantSHA256 = sha256.Sum256(tampered.ResponderGrant)
		reject(foreign, tampered, now)
		for _, k := range []*mldsa.PrivateKey{requester, responder, sourceKey, nil} {
			if raw, err := signTwoScopeResponderGrant(unsignedTrust, unsignedReq, k, now.Unix(), v.ValidUntilUnix, now); err == nil || raw != nil {
				t.Fatal("wrong authority issued responder grant")
			}
		}
		for _, bounds := range [][2]int64{
			{v.ValidFromUnix - 1, v.ValidUntilUnix},
			{now.Unix(), v.ValidUntilUnix + 1},
			{now.Unix() + 1, v.ValidUntilUnix},
			{now.Unix() - 1, now.Unix()},
		} {
			if raw, err := signTwoScopeResponderGrant(unsignedTrust, unsignedReq, operator, bounds[0], bounds[1], now); err == nil || raw != nil {
				t.Fatal("invalid grant time interval signed")
			}
		}
		// Independently valid alternate grant, but not the exact pinned
		// one. Its narrower expiry must also constrain the exchange.
		short, err := signTwoScopeResponderGrant(unsignedTrust, unsignedReq, operator, now.Unix(), now.Unix()+10, now)
		if err != nil {
			t.Fatal(err)
		}
		alt := req
		alt.ResponderGrant = short
		reject(trust, alt, now)
		shortTrust := trust
		shortTrust.ResponderGrantSHA256 = sha256.Sum256(short)
		shortG, err := verifyTwoScopeTransportEvidence(shortTrust, alt, now)
		if err != nil || shortG.ValidUntilUnix != now.Unix()+10 ||
			shortG.ResponderGrantHash != shortTrust.ResponderGrantSHA256 {
			t.Fatal("narrower operator grant not enforced")
		}
		reject(shortTrust, alt, now.Add(10*time.Second))
		// Original permit witness is not a responder grant, even if
		// signed by the very same operator.
		decoded, err := decodeStrictTwoScopeH2Permit(permit)
		if err != nil {
			t.Fatal(err)
		}
		reflected := append(append([]byte(nil), grant[:20]...), decoded.SignedWitness...)
		alt.ResponderGrant = reflected
		shortTrust.ResponderGrantSHA256 = sha256.Sum256(reflected)
		reject(shortTrust, alt, now)
	})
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
	t.Run("separate responder OS process", func(t *testing.T) {
		runTwoScopeTransportChild(t, trust, responder, certB64, keyB64, now, clientCfg, probe(trust, requester, req, clock))
	})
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
	// Use a genuine alternate grant for the same responder and permit.
	// The server independently pins that valid alternate grant. The
	// request signature nevertheless binds the ORIGINAL grant, using
	// the correct exporter of this very connection. Reject substitution
	// because of the grant binding, not a bad exporter or signature key.
	alternateGrant, err := signTwoScopeResponderGrant(unsignedTrust, unsignedReq, operator, now.Unix(), now.Unix()+60, now)
	if err != nil {
		t.Fatal(err)
	}
	alternateTrust, alternateReq := trust, req
	alternateTrust.ResponderGrantSHA256 = sha256.Sum256(alternateGrant)
	alternateReq.ResponderGrant = alternateGrant
	if c, s := exchange(alternateTrust, responder, clock, probe(alternateTrust, requester, alternateReq, clock)); c != nil || s != nil {
		t.Fatal("genuine independently pinned alternate grant failed")
	}
	if c, s := exchange(alternateTrust, responder, clock, func(conn *tls.Conn) error {
		exporter, err := hybrid(conn, true)
		if err != nil {
			return err
		}
		mixed := alternateReq
		if _, err := rand.Read(mixed.Nonce[:]); err != nil {
			return err
		}
		mixed.Signature, err = signTwoScopeTransport(requester, g, trust.Deployment.PinnedGHKeyHash,
			twoScopeTransportTarget("request", g, trust.ResponderSHA256, mixed.Nonce, exporter, [32]byte{}))
		if err != nil {
			return err
		}
		if err := json.NewEncoder(conn).Encode(mixed); err != nil {
			return err
		}
		var response twoScopeTransportResponse
		return read(conn, &response)
	}); c == nil || s == nil {
		t.Fatal("valid alternate grant substituted into original-grant TLS transcript")
	}
	wrongPermit := trust
	wrongPermit.PermitSHA256[0] ^= 1
	noGrant := req
	noGrant.ResponderGrant = nil
	if c, _ := exchange(trust, responder, clock, probe(trust, requester, noGrant, clock)); c == nil {
		t.Fatal("missing responder grant accepted by transport")
	}
	wrongGrant := trust
	wrongGrant.ResponderGrantSHA256[0] ^= 1
	if c, s := exchange(wrongGrant, responder, clock, probe(trust, requester, req, clock)); c == nil || s == nil {
		t.Fatal("mismatched operator responder grant accepted")
	}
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
	// Time moves forward, then backward but remains later than the
	// original observation. The old start-only comparison missed this.
	sequence := func(times ...time.Time) func() time.Time {
		i := 0
		return func() time.Time {
			if i == len(times) {
				return times[i-1]
			}
			n := times[i]
			i++
			return n
		}
	}
	rollback := sequence(now, now.Add(5*time.Second), now.Add(2*time.Second))
	if c, s := exchange(trust, responder, rollback, probe(trust, requester, req, clock)); c == nil || s == nil {
		t.Fatal("server accepted rollback between successive observations")
	}
	crossExpiry := sequence(now, now, time.Unix(v.ValidUntilUnix, 0))
	if c, s := exchange(trust, responder, crossExpiry, probe(trust, requester, req, clock)); c == nil || s == nil {
		t.Fatal("server accepted permit expiring during request verification")
	}
	clientRollback := sequence(now, now.Add(5*time.Second), now.Add(2*time.Second))
	if c, _ := exchange(trust, responder, clock, probe(trust, requester, req, clientRollback)); c == nil {
		t.Fatal("client accepted rollback between successive observations")
	}
	clientExpiry := sequence(now, now, now, time.Unix(v.ValidUntilUnix, 0))
	if c, _ := exchange(trust, responder, clock, probe(trust, requester, req, clientExpiry)); c == nil {
		t.Fatal("client accepted response after permit expiry")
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

// The child fixture receives ONLY its own disposable responder seed,
// certificate and externally supplied public trust pins. It does not
// receive A's original validator/operator/requester seeds or B's seed.
// This is OS process isolation on one host, not independent ownership.
type twoScopeResponderChildConfig struct {
	Trust   twoScopeTransportTrust
	Seed    []byte
	CertB64 string
	KeyB64  string
	Unix    int64
}

func TestV3GHFlyDistinctABResponderChild(t *testing.T) {
	name := os.Getenv("ZEPHYR_TEST_AB_RESPONDER_CONFIG")
	if name == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var f twoScopeResponderChildConfig
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), f.Seed)
	if err != nil {
		t.Fatal(err)
	}
	clear(f.Seed)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	cfg, err := serverConfig(f.CertB64, f.KeyB64)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fmt.Printf("AB_READY %d %s\n", os.Getpid(), ln.Addr().String())
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := serveTwoScopeH2Research(conn.(*tls.Conn), f.Trust, key, func() time.Time { return time.Unix(f.Unix, 0) }); err != nil {
		t.Fatal(err)
	}
	fmt.Println("AB_CHILD_VERIFIED")
}

func runTwoScopeTransportChild(t *testing.T, trust twoScopeTransportTrust, key *mldsa.PrivateKey, certB64, keyB64 string, now time.Time, clientCfg *tls.Config, probe func(*tls.Conn) error) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "disposable-responder.json")
	raw, err := json.Marshal(twoScopeResponderChildConfig{
		Trust: trust, Seed: key.Bytes(), CertB64: certB64, KeyB64: keyB64, Unix: now.Unix(),
	})
	if err != nil || os.WriteFile(name, raw, 0o600) != nil {
		t.Fatal("cannot create disposable responder configuration")
	}
	clear(raw)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3GHFlyDistinctABResponderChild$")
	cmd.Env = append(os.Environ(), "ZEPHYR_TEST_AB_RESPONDER_CONFIG="+name)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		t.Fatal("cannot start separate responder process")
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	var pid int
	var address string
	if err != nil {
		t.Fatal("responder did not become ready")
	}
	if _, err := fmt.Sscanf(line, "AB_READY %d %s", &pid, &address); err != nil || pid == os.Getpid() || pid != cmd.Process.Pid {
		t.Fatal("responder process identity mismatch")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	clientErr := probe(conn)
	conn.Close()
	output, err := io.ReadAll(reader)
	waitErr := cmd.Wait()
	waited = true
	if clientErr != nil || err != nil || waitErr != nil || !bytes.Contains(output, []byte("AB_CHILD_VERIFIED")) {
		t.Fatalf("separate responder failed: client=%v read=%v process=%v stderr=%s", clientErr, err, waitErr, stderr.String())
	}
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("disposable responder configuration was not removed")
	}
	t.Log("DISTINCT_AB_TWO_PID_HYBRID_TLS_PASS")
}
