package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// RESEARCH ONLY. This is deliberately separate from the deployed serve
// CLI and controller. A is the original consensus domain; B is the
// later transport requester. Neither can supply the other domain's
// expected trust configuration. All pins below are off-path inputs.
const twoScopeTransportProtocol = "zephyr/v3/gh-fly/distinct-a-b-inner-hybrid/2"

type twoScopeTransportTrust struct {
	Source, Deployment   scope
	OperatorSHA256       [32]byte
	PermitSHA256         [32]byte
	ResponderSHA256      [32]byte
	ResponderGrantSHA256 [32]byte
}

type twoScopeTransportRequest struct {
	Protocol       string
	Nonce          [32]byte
	SourceEnvelope []byte
	Original       *pqwire.GHRunnerExecutedTwoHeightBundle
	Permit         []byte
	ResponderGrant []byte
	Signature      []byte
}

type twoScopeTransportResponse struct {
	Protocol      string
	Nonce         [32]byte
	H1BlockHash   [32]byte
	H1StateRoot   [32]byte
	H2BlockHash   [32]byte
	H2StateRoot   [32]byte
	H2PrevoteQC   [32]byte
	H2PrecommitQC [32]byte
	Signature     []byte
}

func verifyTwoScopeTransportPermit(trust twoScopeTransportTrust, req twoScopeTransportRequest, now time.Time) (verifiedTwoScopeH2Research, error) {
	if req.Protocol != twoScopeTransportProtocol || trust.ResponderSHA256 == ([32]byte{}) ||
		trust.PermitSHA256 == ([32]byte{}) || trust.PermitSHA256 != sha256.Sum256(req.Permit) ||
		trust.ResponderSHA256 == trust.OperatorSHA256 ||
		trust.ResponderSHA256 == trust.Source.PinnedGHKeyHash ||
		trust.ResponderSHA256 == trust.Deployment.PinnedGHKeyHash {
		return verifiedTwoScopeH2Research{}, rejected
	}
	g, err := verifyTwoScopeH2ResearchGate(
		trust.Source, trust.Deployment, trust.OperatorSHA256,
		req.SourceEnvelope, req.Original, req.Permit, now,
	)
	if err != nil {
		return verifiedTwoScopeH2Research{}, rejected
	}
	for _, boot := range req.Original.H1.Boots {
		if sha256.Sum256(boot.PublicKey) == trust.ResponderSHA256 {
			return verifiedTwoScopeH2Research{}, rejected
		}
	}
	return g, nil
}

// Admission requires the separately pinned, operator-signed responder
// grant in addition to the B deployment permit. There is no legacy
// permit-only fallback. Both endpoints call this same strict verifier.
func verifyTwoScopeTransportEvidence(trust twoScopeTransportTrust, req twoScopeTransportRequest, now time.Time) (verifiedTwoScopeH2Research, error) {
	if trust.ResponderGrantSHA256 == ([32]byte{}) || len(req.ResponderGrant) != twoScopeResponderGrantSize ||
		sha256.Sum256(req.ResponderGrant) != trust.ResponderGrantSHA256 {
		return verifiedTwoScopeH2Research{}, rejected
	}
	g, err := verifyTwoScopeTransportPermit(trust, req, now)
	if err != nil {
		return verifiedTwoScopeH2Research{}, rejected
	}
	return verifyTwoScopeResponderGrant(g, trust, req.ResponderGrant, now)
}

// Fixed-width domain-separated target binds both exact run networks,
// both requester identities, independent operator and responder pins,
// original verified packet, exact permit bytes, nonce, INNER TLS exporter
// and (for the response) hash of the actual request signature wire.
func twoScopeTransportTarget(role string, g verifiedTwoScopeH2Research, responder, nonce, exporter, prior [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(twoScopeTransportProtocol + "/" + role))
	h.Write([]byte{0})
	for _, x := range [][32]byte{
		g.Source.network(), g.Deployment.network(),
		g.Source.PinnedGHKeyHash, g.Deployment.PinnedGHKeyHash,
		g.Source.OperatorPinAuthoritySHA256, responder, g.PermitHash,
		g.ResponderGrantHash, g.Original.binding, nonce, exporter, prior,
	} {
		h.Write(x[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func verifyTwoScopeTransportSignature(raw []byte, g verifiedTwoScopeH2Research, keyPin, target [32]byte) error {
	if len(raw) != pqwire.WireSize || keyPin == ([32]byte{}) {
		return rejected
	}
	e, err := pqwire.ParseBinary(raw)
	if err != nil || e.Purpose != pqwire.PurposeWitness || e.Network != g.Deployment.network() ||
		e.Epoch != 0 || e.Height != 2 || e.Round != 0 || e.Target != target ||
		sha256.Sum256(e.PublicKey) != keyPin ||
		e.VerifyCryptographic(g.Deployment.network(), 0, pqwire.PurposeWitness) != nil {
		return rejected
	}
	return nil
}

func signTwoScopeTransport(key *mldsa.PrivateKey, g verifiedTwoScopeH2Research, pin, target [32]byte) ([]byte, error) {
	if key == nil || pin == ([32]byte{}) || sha256.Sum256(key.PublicKey().Bytes()) != pin {
		return nil, rejected
	}
	e, err := pqwire.SignExperimental(key, pqwire.PurposeWitness, g.Deployment.network(), 0, 2, 0, target)
	if err != nil {
		return nil, rejected
	}
	return e.MarshalBinary()
}

// Check every observed instant against the PREVIOUS observation, not
// merely the initial time. A clock moving back within the valid interval
// is still a failure. Strip the Go monotonic component before comparing
// wall-clock observations, since the permit expiry uses Unix time.
// The clock itself must be independently trusted.
func twoScopeTransportTimeOK(g verifiedTwoScopeH2Research, last *time.Time, now time.Time) bool {
	if last == nil || last.IsZero() || now.IsZero() || now.Round(0).Before(last.Round(0)) || now.Unix() >= g.ValidUntilUnix {
		return false
	}
	*last = now
	return true
}

// serveTwoScopeH2Research receives the complete A packet and operator
// envelopes over a genuinely negotiated B hybrid TLS session. It
// independently revalidates the original A proof and exact permit before
// verifying B's possession signature. Responder key is pre-pinned, NOT
// minted by the server after seeing the request. No Fly launch or CLI.
func serveTwoScopeH2Research(conn *tls.Conn, trust twoScopeTransportTrust, responder *mldsa.PrivateKey, clock func() time.Time) error {
	defer conn.Close()
	if clock == nil || responder == nil || sha256.Sum256(responder.PublicKey().Bytes()) != trust.ResponderSHA256 {
		return rejected
	}
	if conn.SetDeadline(time.Now().Add(14*time.Second)) != nil || conn.Handshake() != nil {
		return rejected
	}
	exporter, err := hybrid(conn, false)
	if err != nil {
		return rejected
	}
	var req twoScopeTransportRequest
	if read(conn, &req) != nil || req.Nonce == ([32]byte{}) || len(req.Signature) != pqwire.WireSize {
		return rejected
	}
	start := clock()
	g, err := verifyTwoScopeTransportEvidence(trust, req, start)
	if err != nil || !twoScopeTransportTimeOK(g, &start, clock()) {
		return rejected
	}
	want := twoScopeTransportTarget("request", g, trust.ResponderSHA256, req.Nonce, exporter, [32]byte{})
	if verifyTwoScopeTransportSignature(req.Signature, g, trust.Deployment.PinnedGHKeyHash, want) != nil ||
		!twoScopeTransportTimeOK(g, &start, clock()) {
		return rejected
	}
	response := twoScopeTransportResponse{
		Protocol: twoScopeTransportProtocol, Nonce: req.Nonce,
		H1BlockHash: g.Original.executedHash, H1StateRoot: g.Original.executedRoot,
		H2BlockHash: g.Original.h2Hash, H2StateRoot: g.Original.h2Root,
		H2PrevoteQC: g.Original.h2PrevoteSHA, H2PrecommitQC: g.Original.h2PrecommitSHA,
	}
	response.Signature, err = signTwoScopeTransport(responder, g, trust.ResponderSHA256,
		twoScopeTransportTarget("response", g, trust.ResponderSHA256, req.Nonce, exporter, sha256.Sum256(req.Signature)))
	if err != nil || !twoScopeTransportTimeOK(g, &start, clock()) {
		return rejected
	}
	if json.NewEncoder(conn).Encode(response) != nil || !twoScopeTransportTimeOK(g, &start, clock()) {
		return rejected
	}
	return nil
}

// probeTwoScopeH2Research independently verifies A and B before signing
// or accepting a response. Returning this research result is not proof
// of one-shot provider admission, independent custody or WAN finality.
func probeTwoScopeH2Research(conn *tls.Conn, trust twoScopeTransportTrust, requester *mldsa.PrivateKey, req twoScopeTransportRequest, clock func() time.Time) (twoScopeTransportResponse, error) {
	fail := func() (twoScopeTransportResponse, error) { return twoScopeTransportResponse{}, rejected }
	defer conn.Close()
	if clock == nil || requester == nil || conn.SetDeadline(time.Now().Add(14*time.Second)) != nil ||
		conn.Handshake() != nil || req.Nonce != ([32]byte{}) || len(req.Signature) != 0 {
		return fail()
	}
	exporter, err := hybrid(conn, true)
	if err != nil {
		return fail()
	}
	start := clock()
	g, err := verifyTwoScopeTransportEvidence(trust, req, start)
	if err != nil || !twoScopeTransportTimeOK(g, &start, clock()) {
		return fail()
	}
	if _, err := rand.Read(req.Nonce[:]); err != nil || req.Nonce == ([32]byte{}) {
		return fail()
	}
	req.Signature, err = signTwoScopeTransport(requester, g, trust.Deployment.PinnedGHKeyHash,
		twoScopeTransportTarget("request", g, trust.ResponderSHA256, req.Nonce, exporter, [32]byte{}))
	if err != nil || !twoScopeTransportTimeOK(g, &start, clock()) || json.NewEncoder(conn).Encode(req) != nil {
		return fail()
	}
	var response twoScopeTransportResponse
	if read(conn, &response) != nil || response.Protocol != twoScopeTransportProtocol || response.Nonce != req.Nonce ||
		response.H1BlockHash != g.Original.executedHash || response.H1StateRoot != g.Original.executedRoot ||
		response.H2BlockHash != g.Original.h2Hash || response.H2StateRoot != g.Original.h2Root ||
		response.H2PrevoteQC != g.Original.h2PrevoteSHA || response.H2PrecommitQC != g.Original.h2PrecommitSHA ||
		verifyTwoScopeTransportSignature(response.Signature, g, trust.ResponderSHA256,
			twoScopeTransportTarget("response", g, trust.ResponderSHA256, req.Nonce, exporter, sha256.Sum256(req.Signature))) != nil ||
		!twoScopeTransportTimeOK(g, &start, clock()) {
		return fail()
	}
	return response, nil
}
