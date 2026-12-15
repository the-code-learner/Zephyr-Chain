// V3 research-only GH -> Fly original application TLS and FIPS204 peer proof.
// Fly Proxy TLS handler terminates OUTER TLS over shared IPv4; its
// TCP payload is a NEW independent TLS 1.3/X25519MLKEM768 channel
// all the way from original GitHub PID to original Fly PID.
// Cloudflare is administrative-only, NOT a data relay or TLS terminator.
// Ephemeral GH-provisioned Ed25519 test TLS key is NOT PQ x509 nor custody.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const peerName = "zephyr-v3-fly-direct-research.invalid"
const peerALPN = "zephyr-v3-gh-fly-direct-mldsa/1"
const peerExporter = "EXPORTER-zephyr-v3-gh-fly-direct-mlkem768/1"

var rejected = errors.New("source-only GH-to-Fly direct hybrid TLS and ML-DSA peer verification rejected")
var validSHA = regexp.MustCompile("^[0-9a-f]{40}$")
var validRun = regexp.MustCompile("^[1-9][0-9]{0,17}$")
var validFlyAddr = regexp.MustCompile("^zephyr-v3-fly-[0-9]{1,10}-[0-9a-f]{8}\\.fly\\.dev:443$")

type scope struct {
	SHA, Run, Attempt string
	// Enrolled out of band in the original GH runner's short-lived research
	// x509 test certificate by the OIDC-authenticated Fly control plane.
	PinnedGHKeyHash [32]byte
	// The actual Fly server must require an original four-GH-runner
	// signature bundle, endorsed by the separately pinned GH sender.
	RequireGHRunnerPolka bool
	// Executed H1 admission is DISABLED unless a separately trusted
	// provider config installs these exact pin values before accepting
	// the packet. Never copy a network peer's own proof into these pins.
	RequireExecutedProof    bool
	ExecutedParentPin       pqwire.ExperimentalCheckpoint
	ExecutedParentStateRoot [32]byte
	ExecutedTipStateRoot    [32]byte
	ExecutedTipBlockHash    [32]byte
	// A separate reviewed opt-in for FULL H1->H2 verification. Both H2
	// expected pins are provisioned independently, NEVER from a peer packet.
	// The deployed Fly 'serve' CLI intentionally never enables this.
	RequireExecutedH2   bool
	ExecutedH2BlockHash [32]byte
	ExecutedH2StateRoot [32]byte
	// Only off-path verified ML-DSA operator enrollment may arm H2.
	// Never set this based on the received peer packet or GH artifacts.
	OperatorPinEnrollmentVerified bool
	OperatorPinAuthoritySHA256    [32]byte
}

func (s scope) ok() bool {
	return validSHA.MatchString(s.SHA) && validRun.MatchString(s.Run) && validRun.MatchString(s.Attempt)
}
func (s scope) network() [32]byte {
	return sha256.Sum256([]byte("zephyr/v3/gh-fly-direct/network/1:" + s.SHA + ":" + s.Run + ":" + s.Attempt))
}
func target(domain string, s scope, nonce, exporter [32]byte, prior []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("zephyr/v3/gh-fly-direct/" + domain + "/1:"))
	h.Write([]byte(s.SHA))
	h.Write([]byte(s.Run))
	h.Write([]byte(s.Attempt))
	h.Write(nonce[:])
	h.Write(exporter[:])
	h.Write(prior)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type message struct {
	SHA, Run, Attempt         string
	Nonce                     [32]byte
	Prevote                   []byte
	OriginalRunnerPolka       *pqwire.GHRunnerPolkaBundle
	OriginalConditionalPolka  *pqwire.GHRunnerConditionalPhaseBundle
	OriginalExecutedBlock     *pqwire.GHRunnerExecutedPhaseBundle
	OriginalExecutedTwoHeight *pqwire.GHRunnerExecutedTwoHeightBundle
	Production                bool
}
type answer struct {
	SHA, Run, Attempt                    string
	Nonce                                [32]byte
	PrevoteSHA                           [32]byte
	Witness                              []byte
	RealHybrid, NoCloudflare, NoMainnet  bool
	OriginalFourRunnerPolkaVerified      bool
	FourDistinctSignedBootsVerified      bool
	OriginalRunnerPrevoteQCSHA256        [32]byte
	OriginalRunnerPrecommitQCSHA256      [32]byte
	OriginalRunnerRosterRoot             [32]byte
	OriginalConditionalPrecommitVerified bool
	OriginalFourPolkaWitnessesVerified   bool
	OriginalExecutedBlockVerified        bool
	OriginalExecutedStateRoot            [32]byte
	OriginalExecutedBlockHash            [32]byte
	OriginalExecutedH2Verified           bool
	OriginalH2BlockHash                  [32]byte
	OriginalH2StateRoot                  [32]byte
	OriginalH2PrevoteQCSHA256            [32]byte
	OriginalH2PrecommitQCSHA256          [32]byte
}
type report struct {
	Protocol, SourceSHA, RunID, RunAttempt                                               string
	DirectGHFlyTCP, NegotiatedHybridTLS, PinnedGHProvisionedTestCertificate              bool
	OriginalGHMLDSAPrevoteVerifiedByFly, OriginalFlyMLDSAWitnessVerifiedByGH             bool
	TLSSessionExporterBound, FlyGeneratedIndependentEphemeralKey                         bool
	CloudflareDataRelayUsed, IndependentOperatorsVerified, ExecutedBFTFinalityVerified   bool
	GloballyNonrollbackableSignerCustody, MainnetAuthorized                              bool
	FlyProxyOuterTLSUsed, FlySharedIPv4Used, OuterTLS13HybridWebPKIVerified              bool
	OriginalGHMLDSAKeyPinnedBeforeFlyStart                                               bool
	InnerEndToEndHybridTLSVerified, RealCrossProviderApplicationExchange                 bool
	OriginalFourRunnerPrevoteQCVerifiedOnFly, FourOriginalRunnerSignedBootsVerifiedOnFly bool
	OriginalRunnerPrevoteQCSHA256, OriginalRunnerRosterRootSHA256                        string
	OriginalRunnerPrecommitQCSHA256                                                      string
	OriginalConditionalPrecommitVerified, OriginalFourPolkaWitnessesVerified             bool
	ExternalValidatorRosterPinned                                                        bool
	OriginalExecutedBlockVerified, FlyReexecutedSignedWalletTransfer                     bool
	OriginalExecutedBlockHashSHA256, OriginalExecutedStateRootSHA256                     string
	OriginalExecutedH2Verified                                                           bool
	OriginalH2BlockHashSHA256, OriginalH2StateRootSHA256                                 string
	OriginalH2PrevoteQCSHA256, OriginalH2PrecommitQCSHA256                               string
}

// GitHub creates a fresh short-lived self-signed TEST certificate + private
// key and provisions Fly through the private administrative controller.
// The direct TLS channel and GH client never trust a public network-supplied
// certificate. This is classical x509 preproduction enrollment, NOT PQ WebPKI.
func serverConfig(certB64, keyB64 string) (*tls.Config, error) {
	rawCert, err := base64.StdEncoding.Strict().DecodeString(certB64)
	if err != nil || len(rawCert) < 200 || len(rawCert) > 4096 {
		return nil, rejected
	}
	rawKey, err := base64.StdEncoding.Strict().DecodeString(keyB64)
	if err != nil || len(rawKey) < 60 || len(rawKey) > 4096 {
		return nil, rejected
	}
	cert, err := tls.X509KeyPair(rawCert, rawKey)
	if err != nil {
		return nil, rejected
	}
	if len(cert.Certificate) != 1 {
		return nil, rejected
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.VerifyHostname(peerName) != nil {
		return nil, rejected
	}
	return &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{peerALPN}}, nil
}
func clientConfig(certPEM []byte) (*tls.Config, error) {
	if len(certPEM) < 200 || len(certPEM) > 4096 {
		return nil, rejected
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) || len(roots.Subjects()) != 1 {
		return nil, rejected
	}
	return &tls.Config{RootCAs: roots, ServerName: peerName,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{peerALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 ||
				cs.CurveID != tls.X25519MLKEM768 || cs.NegotiatedProtocol != peerALPN ||
				cs.DidResume || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) != 1 {
				return rejected
			}
			return nil
		}}, nil
}

// flyOuterTLSConfig verifies ONLY the publicly routed Fly Proxy outer
// transport. End-to-end trust requires the entirely separate pinned
// hybrid TLS session negotiated with original Fly Go inside this tunnel.
// No caller-controlled CA bypass, P-256 leaf override or classical KEM.
func flyOuterTLSConfig(host string) (*tls.Config, error) {
	if !validFlyAddr.MatchString(host + ":443") {
		return nil, rejected
	}
	return &tls.Config{
		ServerName: host, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 ||
				cs.DidResume || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return rejected
			}
			return cs.PeerCertificates[0].VerifyHostname(host)
		},
	}, nil
}

func hybrid(conn *tls.Conn, client bool) ([32]byte, error) {
	cs := conn.ConnectionState()
	if !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 ||
		cs.NegotiatedProtocol != peerALPN || cs.DidResume || (client && (len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) != 1)) {
		return [32]byte{}, rejected
	}
	raw, err := cs.ExportKeyingMaterial(peerExporter, nil, 32)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, rejected
	}
	var out [32]byte
	copy(out[:], raw)
	return out, nil
}
func read(conn *tls.Conn, v any) error {
	// The bounded two-phase packet is larger than the PREVOTE-only
	// packet. Keep a strict single-line cap, including the transport ML-DSA
	// vote and JSON envelope, without permitting unbounded stream reads.
	// Executed H1 includes a full signed transfer, four complete
	// original vote wires per phase, two indexed QCs and four witnesses.
	// Still reject overlong frames before decoding/cryptographic work.
	line, err := bufio.NewReader(io.LimitReader(conn, 600001)).ReadBytes('\n')
	if err != nil || len(line) > 600000 || len(line) < 20 ||
		rejectAmbiguousBridgeJSON(line) != nil {
		return rejected
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return rejected
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return rejected
	}
	return nil
}
func verify(v pqwire.Evidence, s scope, purpose pqwire.Purpose, expected [32]byte) error {
	if v.Purpose != purpose || v.Network != s.network() || v.Epoch != 0 || v.Height != 1 || v.Round != 0 ||
		v.Target != expected || v.VerifyCryptographic(s.network(), 0, purpose) != nil {
		return rejected
	}
	return nil
}
func serveOne(conn *tls.Conn, s scope) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(14 * time.Second))
	if conn.Handshake() != nil {
		return rejected
	}
	exporter, err := hybrid(conn, false)
	if err != nil {
		return rejected
	}
	var msg message
	if read(conn, &msg) != nil || msg.Production || msg.SHA != s.SHA || msg.Run != s.Run || msg.Attempt != s.Attempt ||
		msg.Nonce == ([32]byte{}) || len(msg.Prevote) != pqwire.WireSize {
		return rejected
	}
	// The four validators were real distinct original GH-hosted signing jobs;
	// the source-bound roster is SELF-ASSEMBLED, NOT independently governed.
	// It is authorized for this disposable Fly experiment ONLY by the
	// original GH requester key pinned before Fly started, which signs the
	// complete bundle hash within this exact end-to-end TLS exporter.
	var proof originalBridgeProof
	if s.RequireGHRunnerPolka {
		// The two packet shapes are mutually exclusive. In the conditional
		// path Fly verifies the PREVOTE QC, four original polka witnesses
		// and genuine 3/4 PRECOMMIT QC against the same source/roster.
		if msg.OriginalExecutedTwoHeight != nil {
			// The only allowed H1->H2 packet is the exact original signed
			// bundle with six separately pinned trust commitments. Never
			// mix a weaker H1/legacy packet or permit an H2->H1 downgrade.
			if msg.OriginalExecutedBlock != nil ||
				msg.OriginalRunnerPolka != nil || msg.OriginalConditionalPolka != nil {
				return rejected
			}
			verified, err := verifyOriginalExecutedTwoHeightBridgeProof(s, msg.OriginalExecutedTwoHeight)
			if err != nil {
				return rejected
			}
			proof = verified
		} else if msg.OriginalExecutedBlock != nil {
			if s.RequireExecutedH2 || msg.OriginalRunnerPolka != nil ||
				msg.OriginalConditionalPolka != nil {
				return rejected
			}
			verified, err := verifyOriginalExecutedBridgeProof(s, msg.OriginalExecutedBlock)
			if err != nil {
				return rejected
			}
			proof = verified
		} else {
			if s.RequireExecutedProof || s.RequireExecutedH2 {
				return rejected
			}
			verified, err := verifyOriginalBridgeProof(
				s, msg.OriginalRunnerPolka, msg.OriginalConditionalPolka,
			)
			if err != nil {
				return rejected
			}
			proof = verified
		}
	} else if msg.OriginalRunnerPolka != nil || msg.OriginalConditionalPolka != nil ||
		msg.OriginalExecutedBlock != nil || msg.OriginalExecutedTwoHeight != nil {
		return rejected
	}
	prevote, err := pqwire.ParseBinary(msg.Prevote)
	if err != nil || (s.PinnedGHKeyHash != ([32]byte{}) &&
		sha256.Sum256(prevote.PublicKey) != s.PinnedGHKeyHash) ||
		verify(prevote, s, pqwire.PurposePrevote, target("prevote", s, msg.Nonce, exporter, proof.bindingBytes())) != nil {
		return rejected
	}
	flyKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil || bytes.Equal(flyKey.PublicKey().Bytes(), prevote.PublicKey) {
		return rejected
	}
	witnessBinding := append(append([]byte(nil), msg.Prevote...), proof.bindingBytes()...)
	witness, err := pqwire.SignExperimental(flyKey, pqwire.PurposeWitness, s.network(), 0, 1, 0,
		target("witness", s, msg.Nonce, exporter, witnessBinding))
	if err != nil {
		return rejected
	}
	wire, err := witness.MarshalBinary()
	if err != nil {
		return rejected
	}
	response := answer{SHA: s.SHA, Run: s.Run, Attempt: s.Attempt, Nonce: msg.Nonce,
		PrevoteSHA: sha256.Sum256(msg.Prevote), Witness: wire, RealHybrid: true, NoCloudflare: true, NoMainnet: true,
		OriginalFourRunnerPolkaVerified:      s.RequireGHRunnerPolka,
		FourDistinctSignedBootsVerified:      s.RequireGHRunnerPolka,
		OriginalRunnerPrevoteQCSHA256:        proof.prevoteSHA,
		OriginalRunnerPrecommitQCSHA256:      proof.precommitSHA,
		OriginalRunnerRosterRoot:             proof.rosterRoot,
		OriginalConditionalPrecommitVerified: proof.conditional,
		OriginalFourPolkaWitnessesVerified:   proof.conditional,
		OriginalExecutedBlockVerified:        proof.executed,
		OriginalExecutedStateRoot:            proof.executedRoot,
		OriginalExecutedBlockHash:            proof.executedHash,
		OriginalExecutedH2Verified:           proof.executedH2,
		OriginalH2BlockHash:                  proof.h2Hash,
		OriginalH2StateRoot:                  proof.h2Root,
		OriginalH2PrevoteQCSHA256:            proof.h2PrevoteSHA,
		OriginalH2PrecommitQCSHA256:          proof.h2PrecommitSHA}
	if json.NewEncoder(conn).Encode(response) != nil {
		return rejected
	}
	return nil
}
func runServer(s scope, certB64, keyB64, bind string) error {
	// Existing physical Fly controller remains H1/H2-DISABLED by default.
	return runServerWithOperatorEnrollment(s, certB64, keyB64, bind, "", "")
}

// Only a separately reviewed administrative Fly config is allowed to supply
// the independent operator key fingerprint AND the signer-authenticated
// source-run-scoped H0/H1/H2 enrollment. Verify them before net.Listen.
// The default Fly -mode=serve calls the disabled wrapper above.
func runServerWithOperatorEnrollment(
	s scope, certB64, keyB64, bind, externalOperatorKeySHA256, enrollmentB64 string,
) error {
	if !s.ok() || s.RequireExecutedProof || s.RequireExecutedH2 ||
		s.OperatorPinEnrollmentVerified ||
		s.OperatorPinAuthoritySHA256 != ([32]byte{}) ||
		(externalOperatorKeySHA256 == "") != (enrollmentB64 == "") {
		return rejected
	}
	cfg, err := serverConfig(certB64, keyB64)
	if err != nil {
		return rejected
	}
	// The production-shaped public lab entry point MUST never answer any
	// arbitrary self-asserted ML-DSA key. Only the original GH-created key
	// committed through the existing signed OIDC control plane may PREVOTE.
	pin, err := pinnedRequesterFromDER(cfg.Certificates[0].Certificate[0])
	if err != nil {
		return rejected
	}
	s.PinnedGHKeyHash = pin
	s.RequireGHRunnerPolka = true
	if externalOperatorKeySHA256 != "" {
		// Never populate expected trust from peer bytes, report hashes or
		// even the signed enrollment's own OperatorKey field. The first
		// independent argument must be a pre-pinned provider authority.
		s, err = parseProviderOperatorEnrollment(
			s, externalOperatorKeySHA256, enrollmentB64,
		)
		if err != nil {
			return rejected
		}
	}
	base, err := net.Listen("tcp", bind)
	if err != nil {
		return rejected
	}
	defer base.Close()
	listener := tls.NewListener(base, cfg)
	defer listener.Close()
	started := time.Now()
	for i := 0; i < 32 && time.Since(started) < 6*time.Minute; i++ {
		if tcp, ok := base.(*net.TCPListener); ok {
			_ = tcp.SetDeadline(time.Now().Add(12 * time.Second))
		}
		raw, err := listener.Accept()
		if err != nil {
			if n, ok := err.(net.Error); ok && n.Timeout() {
				continue
			}
			return rejected
		}
		conn, ok := raw.(*tls.Conn)
		if !ok {
			_ = raw.Close()
			continue
		}
		if serveOne(conn, s) == nil {
			return nil
		}
	}
	return rejected
}
func probe(ctx context.Context, s scope, certPEM []byte, address string, throughFlyProxy bool, ghKey *mldsa.PrivateKey, runnerPolka *pqwire.GHRunnerPolkaBundle) (report, error) {
	return probeProof(ctx, s, certPEM, address, throughFlyProxy, ghKey, runnerPolka, nil, nil)
}
func probeConditional(ctx context.Context, s scope, certPEM []byte, address string, throughFlyProxy bool, ghKey *mldsa.PrivateKey, conditional *pqwire.GHRunnerConditionalPhaseBundle) (report, error) {
	return probeProof(ctx, s, certPEM, address, throughFlyProxy, ghKey, nil, conditional, nil)
}

// The executed packet requires a separately reviewed opt-in GH runner CLI
// and off-path original source-run trust; existing Fly workflow never calls it. All three authenticated remote pins
// must be configured before this helper may succeed.
func probeExecuted(ctx context.Context, s scope, certPEM []byte, address string, throughFlyProxy bool, ghKey *mldsa.PrivateKey, b *pqwire.GHRunnerExecutedPhaseBundle) (report, error) {
	return probeProof(ctx, s, certPEM, address, throughFlyProxy, ghKey, nil, nil, b)
}

// Research-only original H1->H2 verification over INNER hybrid TLS.
// The opt-in GH workflow_dispatch CLI calls this only after original six-VM
// public QC re-execution and separately signed operator H0/H1/H2 enrollment.
// No deployment, production trust root or unsigned mainnet activation.
func probeExecutedTwoHeight(ctx context.Context, s scope, certPEM []byte, address string, throughFlyProxy bool, ghKey *mldsa.PrivateKey, b *pqwire.GHRunnerExecutedTwoHeightBundle) (report, error) {
	return probeProofTwoHeight(ctx, s, certPEM, address, throughFlyProxy, ghKey, nil, nil, nil, b)
}
func probeProof(ctx context.Context, s scope, certPEM []byte, address string, throughFlyProxy bool, ghKey *mldsa.PrivateKey, runnerPolka *pqwire.GHRunnerPolkaBundle, conditional *pqwire.GHRunnerConditionalPhaseBundle, executed *pqwire.GHRunnerExecutedPhaseBundle) (report, error) {
	return probeProofTwoHeight(ctx, s, certPEM, address, throughFlyProxy, ghKey, runnerPolka, conditional, executed, nil)
}
func probeProofTwoHeight(ctx context.Context, s scope, certPEM []byte, address string, throughFlyProxy bool, ghKey *mldsa.PrivateKey, runnerPolka *pqwire.GHRunnerPolkaBundle, conditional *pqwire.GHRunnerConditionalPhaseBundle, executed *pqwire.GHRunnerExecutedPhaseBundle, h2 *pqwire.GHRunnerExecutedTwoHeightBundle) (report, error) {
	if !originalGHRunner(s) || !validFlyAddr.MatchString(address) || ghKey == nil {
		return report{}, rejected
	}
	// Verify both the independently pinned test TLS certificate and the
	// exact original GH ML-DSA signer commitment BEFORE dialing Fly.
	pin, err := pinnedRequesterFromPEM(certPEM)
	if err != nil || pin != sha256.Sum256(ghKey.PublicKey().Bytes()) {
		return report{}, rejected
	}
	if !throughFlyProxy {
		return report{}, rejected
	}
	var proof originalBridgeProof
	if h2 != nil {
		if executed != nil || runnerPolka != nil || conditional != nil {
			return report{}, rejected
		}
		proof, err = verifyOriginalExecutedTwoHeightBridgeProof(s, h2)
	} else if executed != nil {
		if runnerPolka != nil || conditional != nil || s.RequireExecutedH2 {
			return report{}, rejected
		}
		proof, err = verifyOriginalExecutedBridgeProof(s, executed)
	} else {
		if s.RequireExecutedProof || s.RequireExecutedH2 {
			return report{}, rejected
		}
		proof, err = verifyOriginalBridgeProof(s, runnerPolka, conditional)
	}
	if err != nil {
		return report{}, rejected
	}
	cfg, err := clientConfig(certPEM)
	if err != nil {
		return report{}, rejected
	}
	var conn *tls.Conn
	if throughFlyProxy {
		// Real GitHub runner -> public Fly shared IPv4 TLS handler.
		// Verify the outer public Fly domain with the system WebPKI.
		// This edge WebPKI authentication is NOT post-quantum signatures
		// and MUST NOT be a substitute for inner pinned ML-DSA/TLS proof.
		host := strings.TrimSuffix(address, ":443")
		outerConfig, err := flyOuterTLSConfig(host)
		if err != nil {
			return report{}, rejected
		}
		outerRaw, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 7 * time.Second},
			Config: outerConfig}).DialContext(ctx, "tcp", address)
		if err != nil {
			return report{}, rejected
		}
		outer, ok := outerRaw.(*tls.Conn)
		if !ok {
			_ = outerRaw.Close()
			return report{}, rejected
		}
		defer outer.Close()
		// Fly's single TLS handler sends the decrypted opaque payload to
		// port 8080 without HTTP parsing. The INNER TLS handshake goes
		// through that opaque stream end-to-end to Fly Go, with its OWN
		// ephemeral pinned GH-provisioned research-only certificate.
		conn = tls.Client(outer, cfg)
		_ = conn.SetDeadline(time.Now().Add(14 * time.Second))
		if conn.HandshakeContext(ctx) != nil {
			return report{}, rejected
		}
	} else {
		raw, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 7 * time.Second},
			Config: cfg}).DialContext(ctx, "tcp", address)
		if err != nil {
			return report{}, rejected
		}
		var ok bool
		conn, ok = raw.(*tls.Conn)
		if !ok {
			_ = raw.Close()
			return report{}, rejected
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(14 * time.Second))
	exporter, err := hybrid(conn, true)
	if err != nil {
		return report{}, rejected
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([32]byte{}) {
		return report{}, rejected
	}
	prevote, err := pqwire.SignExperimental(ghKey, pqwire.PurposePrevote, s.network(), 0, 1, 0, target("prevote", s, nonce, exporter, proof.bindingBytes()))
	if err != nil {
		return report{}, rejected
	}
	wire, err := prevote.MarshalBinary()
	if err != nil {
		return report{}, rejected
	}
	if json.NewEncoder(conn).Encode(message{SHA: s.SHA, Run: s.Run, Attempt: s.Attempt, Nonce: nonce, Prevote: wire, OriginalRunnerPolka: runnerPolka, OriginalConditionalPolka: conditional, OriginalExecutedBlock: executed, OriginalExecutedTwoHeight: h2}) != nil {
		return report{}, rejected
	}
	var ans answer
	if read(conn, &ans) != nil || ans.SHA != s.SHA || ans.Run != s.Run || ans.Attempt != s.Attempt || ans.Nonce != nonce ||
		ans.PrevoteSHA != sha256.Sum256(wire) || !ans.RealHybrid || !ans.NoCloudflare || !ans.NoMainnet ||
		len(ans.Witness) != pqwire.WireSize ||
		!ans.OriginalFourRunnerPolkaVerified || !ans.FourDistinctSignedBootsVerified ||
		ans.OriginalRunnerPrevoteQCSHA256 != proof.prevoteSHA ||
		ans.OriginalRunnerPrecommitQCSHA256 != proof.precommitSHA ||
		ans.OriginalRunnerRosterRoot != proof.rosterRoot ||
		ans.OriginalConditionalPrecommitVerified != proof.conditional ||
		ans.OriginalFourPolkaWitnessesVerified != proof.conditional ||
		ans.OriginalExecutedBlockVerified != proof.executed ||
		ans.OriginalExecutedStateRoot != proof.executedRoot ||
		ans.OriginalExecutedBlockHash != proof.executedHash ||
		ans.OriginalExecutedH2Verified != proof.executedH2 ||
		ans.OriginalH2BlockHash != proof.h2Hash ||
		ans.OriginalH2StateRoot != proof.h2Root ||
		ans.OriginalH2PrevoteQCSHA256 != proof.h2PrevoteSHA ||
		ans.OriginalH2PrecommitQCSHA256 != proof.h2PrecommitSHA {
		return report{}, rejected
	}
	fly, err := pqwire.ParseBinary(ans.Witness)
	if err != nil || bytes.Equal(fly.PublicKey, ghKey.PublicKey().Bytes()) ||
		verify(fly, s, pqwire.PurposeWitness, target("witness", s, nonce, exporter, append(append([]byte(nil), wire...), proof.bindingBytes()...))) != nil {
		return report{}, rejected
	}
	precommitDigestText := ""
	if proof.conditional {
		precommitDigestText = fmt.Sprintf("%x", proof.precommitSHA)
	}
	executedHashText, executedStateText := "", ""
	if proof.executed {
		executedHashText = fmt.Sprintf("%x", proof.executedHash)
		executedStateText = fmt.Sprintf("%x", proof.executedRoot)
	}
	h2HashText, h2RootText, h2PrevoteText, h2PrecommitText := "", "", "", ""
	if proof.executedH2 {
		h2HashText = fmt.Sprintf("%x", proof.h2Hash)
		h2RootText = fmt.Sprintf("%x", proof.h2Root)
		h2PrevoteText = fmt.Sprintf("%x", proof.h2PrevoteSHA)
		h2PrecommitText = fmt.Sprintf("%x", proof.h2PrecommitSHA)
	}
	return report{Protocol: "zephyr/v3/gh-fly/nested-end-to-end-hybrid-tls-research", SourceSHA: s.SHA, RunID: s.Run, RunAttempt: s.Attempt,
		DirectGHFlyTCP: !throughFlyProxy, NegotiatedHybridTLS: true, PinnedGHProvisionedTestCertificate: true,
		OriginalGHMLDSAPrevoteVerifiedByFly: true, OriginalFlyMLDSAWitnessVerifiedByGH: true,
		TLSSessionExporterBound: true, FlyGeneratedIndependentEphemeralKey: true,
		FlyProxyOuterTLSUsed: throughFlyProxy, FlySharedIPv4Used: throughFlyProxy,
		OuterTLS13HybridWebPKIVerified: throughFlyProxy,
		InnerEndToEndHybridTLSVerified: true, RealCrossProviderApplicationExchange: throughFlyProxy,
		OriginalGHMLDSAKeyPinnedBeforeFlyStart:     true,
		OriginalFourRunnerPrevoteQCVerifiedOnFly:   true,
		FourOriginalRunnerSignedBootsVerifiedOnFly: true,
		OriginalRunnerPrevoteQCSHA256:              fmt.Sprintf("%x", proof.prevoteSHA),
		OriginalRunnerRosterRootSHA256:             fmt.Sprintf("%x", proof.rosterRoot),
		OriginalConditionalPrecommitVerified:       proof.conditional,
		OriginalFourPolkaWitnessesVerified:         proof.conditional,
		ExternalValidatorRosterPinned:              false,
		OriginalRunnerPrecommitQCSHA256:            precommitDigestText,
		OriginalExecutedBlockVerified:              proof.executed,
		FlyReexecutedSignedWalletTransfer:          proof.executed,
		OriginalExecutedBlockHashSHA256:            executedHashText,
		OriginalExecutedStateRootSHA256:            executedStateText,
		OriginalExecutedH2Verified:                 proof.executedH2,
		OriginalH2BlockHashSHA256:                  h2HashText,
		OriginalH2StateRootSHA256:                  h2RootText,
		OriginalH2PrevoteQCSHA256:                  h2PrevoteText,
		OriginalH2PrecommitQCSHA256:                h2PrecommitText}, nil
}
func run(args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("zephyr-v3-gh-fly-direct", flag.ContinueOnError)
	f.SetOutput(stderr)
	mode := f.String("mode", "", "serve/probe")
	sha := f.String("sha", "", "")
	rid := f.String("run", "", "")
	attempt := f.String("attempt", "", "")
	addr := f.String("addr", "", "")
	certFile := f.String("cert-file", "", "")
	polkaFile := f.String("polka-file", "", "authenticated four-original-GH-runner public polka bundle")
	approvalFile := f.String("approval-file", "", "separately reviewed offline H0/H1/H2 pins JSON, never a GitHub artifact")
	sourceEnrollmentFile := f.String("source-enrollment-file", "", "preapproved original A-run signed public H0/H1/H2 enrollment; offline only")
	operatorKeyFile := f.String("operator-key-file", "", "preexisting independently held ML-DSA-65 private key; offline only")
	permitFile := f.String("permit-file", "", "public signed B permit; offline verifier only")
	verifierKeyFile := f.String("verifier-key-file", "", "independently controlled verifier seed; offline only")
	verifierSHA := f.String("verifier-sha256", "", "independently pinned verifier public key SHA-256; offline only")
	out := f.String("out", "", "")
	challenge := f.String("b-challenge", "", "public provider challenge SHA256-sized hex")
	requesterPin := f.String("b-requester-sha256", "", "public requester key fingerprint")
	jwtDigest := f.String("b-oidc-sha256", "", "SHA256 of compact JWT; never the token itself")
	bPermitDigest := f.String("b-permit-sha256", "", "public canonical signed B permit digest; permit proof only")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return 2
	}
	s := scope{SHA: *sha, Run: *rid, Attempt: *attempt}
	if !s.ok() {
		return 2
	}
	if *mode != "prove-b-requester" && *mode != "prove-b-requester-lab" && *mode != "prove-b-requester-permit" &&
		(*challenge != "" || *requesterPin != "" || *jwtDigest != "") {
		return 2
	}
	if (*mode != "prove-b-requester-permit" && *bPermitDigest != "") ||
		(*mode == "prove-b-requester-permit" && !validBRequesterDigest(*bPermitDigest)) {
		return 2
	}
	if *mode == "offline-verifier-attest-h2" {
		if *addr != "" || *certFile != "" || *operatorKeyFile != "" ||
			*approvalFile == "" || *sourceEnrollmentFile == "" ||
			*polkaFile == "" || *permitFile == "" || *verifierKeyFile == "" ||
			*verifierSHA == "" || *out == "" {
			return 2
		}
		fingerprint, err := attestOfflineH2Deployment(
			s, *approvalFile, *sourceEnrollmentFile, *polkaFile, *permitFile,
			*verifierKeyFile, *verifierSHA, *out, time.Now(),
		)
		if err != nil {
			fmt.Fprintln(stderr, "NO-GO: independently reviewed offline H2 verifier attestation refused")
			return 2
		}
		fmt.Fprintln(stdout, fingerprint) // only the PUBLIC verifier key fingerprint
		return 0
	}
	if *permitFile != "" || *verifierKeyFile != "" || *verifierSHA != "" {
		return 2
	}
	if *mode == "offline-operator-sign-h2" {
		if *addr != "" || *certFile != "" || *polkaFile == "" ||
			*sourceEnrollmentFile != "" ||
			*approvalFile == "" || *operatorKeyFile == "" || *out == "" {
			return 2
		}
		fingerprint, err := signOfflineOperatorH2Approval(s, *approvalFile, *polkaFile, *operatorKeyFile, *out)
		if err != nil {
			fmt.Fprintln(stderr, "NO-GO: independently reviewed offline ML-DSA H0/H1/H2 approval refused")
			return 2
		}
		fmt.Fprintln(stdout, fingerprint) // only PUBLIC fingerprint; never operator seed or admin pins
		return 0
	}
	if *mode == "offline-operator-sign-deployment" {
		// Never sign a source→deployment binding on the GH runner,
		// from a transport or Fly environment, or without the actual
		// original signed consensus packet and original operator anchor.
		if *addr != "" || *certFile != "" || *polkaFile == "" ||
			*approvalFile == "" || *sourceEnrollmentFile == "" ||
			*operatorKeyFile == "" || *out == "" {
			return 2
		}
		fingerprint, err := signOfflineTwoScopeH2Deployment(
			s, *approvalFile, *sourceEnrollmentFile, *polkaFile,
			*operatorKeyFile, *out, time.Now(),
		)
		if err != nil {
			fmt.Fprintln(stderr, "NO-GO: independently reviewed offline ML-DSA source→deployment permit refused")
			return 2
		}
		fmt.Fprintln(stdout, fingerprint) // only public SHA-256, never operator private seed
		return 0
	}
	// An offline approval path is NEVER permissible in any CI/Fly/GH
	// server, probe, issuance or transport mode.
	if *approvalFile != "" || *operatorKeyFile != "" || *sourceEnrollmentFile != "" {
		return 2
	}
	if *mode == "prove-b-requester" || *mode == "prove-b-requester-lab" || *mode == "prove-b-requester-permit" {
		lab := *mode == "prove-b-requester-lab"
		if *addr != "" || *certFile != "" || *polkaFile != "" || *out != "" ||
			(lab && !originalBRequesterLabRunner(s)) ||
			(!lab && (!originalGHRunner(s) || os.Getenv("GITHUB_WORKFLOW_REF") != bRequesterMainWorkflow)) ||
			!validBRequesterDigest(*challenge) || !validBRequesterDigest(*requesterPin) ||
			!validBRequesterDigest(*jwtDigest) {
			return 2
		}
		key, err := loadPinnedGHKey()
		if err != nil {
			return 2
		}
		var proof bRequesterProof
		if *mode == "prove-b-requester-permit" {
			proof, err = makeBRequesterPermitProof(s, *challenge, *requesterPin, *jwtDigest, *bPermitDigest, key)
		} else {
			proof, err = makeBRequesterProof(s, *challenge, *requesterPin, *jwtDigest, key)
		}
		if err != nil || json.NewEncoder(stdout).Encode(proof) != nil {
			return 2
		}
		return 0
	}
	if *challenge != "" || *requesterPin != "" || *jwtDigest != "" {
		return 2
	}
	if *mode == "issue-b-requester-lab-key" {
		if !originalBRequesterLabRunner(s) || *addr != "" || *certFile != "" ||
			*out != pinnedGHKeyFile() || *polkaFile != "" {
			return 2
		}
		publicDigest, err := issuePinnedGHKey(*out)
		if err != nil {
			return 2
		}
		fmt.Fprintln(stdout, publicDigest)
		return 0
	}
	if *mode == "issue-key" {
		if !originalGHRunner(s) || *addr != "" || *certFile != "" ||
			*out != pinnedGHKeyFile() || *polkaFile != "" {
			return 2
		}
		publicDigest, err := issuePinnedGHKey(*out)
		if err != nil {
			return 2
		}
		fmt.Fprintln(stdout, publicDigest) // public commitment only, never seed
		return 0
	}
	// Historical H2 listened on a SINGLE GitHub run with only source-run
	// operator enrollment. That is insufficient once an independent source
	// run A must be reviewed BEFORE a distinct deployment run B can exist.
	// Keep the internal H2 TLS/reexecution code testable, but deny the
	// public CLI until the provider verifies A+B, authenticates B's OIDC,
	// atomically consumes its short-lived permit and preserves separate
	// A consensus / B TLS identities. A source-only preflight alone
	// MUST NOT enable a paid Fly listener.
	if *mode == "serve-executed-h2" {
		fmt.Fprintln(stderr, "NO-GO: H2 listener requires provider-verified dual-run operator permit, B OIDC, durable one-use CAS and split transport scopes")
		return 2
	}
	if *mode == "serve" {
		certB64 := os.Getenv("ZEPHYR_V3_DIRECT_CERT_B64")
		keyB64 := os.Getenv("ZEPHYR_V3_DIRECT_KEY_B64")
		operatorKeyHash := os.Getenv("ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256")
		signedEnrollment := os.Getenv("ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64")
		if os.Getenv("ZEPHYR_V3_DIRECT_SOURCE_SHA") != s.SHA ||
			os.Getenv("ZEPHYR_V3_DIRECT_RUN_ID") != s.Run ||
			os.Getenv("ZEPHYR_V3_DIRECT_ATTEMPT") != s.Attempt ||
			*addr != "" || *certFile != "" || *out != "" || *polkaFile != "" ||
			operatorKeyHash != "" || signedEnrollment != "" ||
			os.Getenv("ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY") != "" {
			return 2
		}
		if runServer(s, certB64, keyB64, ":8080") != nil {
			fmt.Fprintln(stderr, "NO-GO: Fly direct source-only peer proof failed")
			return 1
		}
		fmt.Fprintln(stdout, "PASS: Fly directly authenticated GH ML-DSA PREVOTE over source-bound hybrid TLS (NO BFT FINALITY)")
		return 0
	}
	if *mode == "verify-executed-h2" {
		// The sixth GH VM only emits a source-verified signed public H1/H2
		// packet. This strict separate-admin enrollment preflight refuses
		// untrusted H0/H1/H2 pins BEFORE a billable Fly Machine is launched.
		if *addr != "" || *certFile != "" || *out != "" {
			return 2
		}
		ghKey, err := loadPinnedGHKey()
		if err != nil {
			return 2
		}
		if _, _, err := preflightOriginalH2Outbound(s, ghKey, *polkaFile); err != nil {
			return 2
		}
		fmt.Fprintln(stdout, "PASS: exact source-run six-GH-VM original H1-H2 signed transfer/3-of-4 two-phase QCs verified against separate operator ML-DSA H0-H1-H2 trust, NO Fly launched or MAINNET")
		return 0
	}
	if *mode == "verify-conditional" {
		// Check the public original-host packet BEFORE incurring ANY Fly
		// resources. This mode never exports a private key or contacts Fly.
		if !originalGHRunner(s) || *addr != "" || *certFile != "" || *out != "" ||
			*polkaFile != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "public", "conditional-gh-fly-polka.json") {
			return 2
		}
		if _, err := readOriginalConditionalFile(s, *polkaFile); err != nil {
			return 2
		}
		fmt.Fprintln(stdout, "PASS: exact source-run four original GH keys, 3/4 PREVOTE, four polka witnesses and 3/4 PRECOMMIT verified before Fly; no executable state, custody or mainnet.")
		return 0
	}
	if (*mode != "probe" && *mode != "probe-proxy" && *mode != "probe-proxy-conditional" && *mode != "probe-proxy-executed-h2") || *out != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "v3-gh-fly-direct-report.json") ||
		*certFile != filepath.Join(os.Getenv("RUNNER_TEMP"), "zephyr-v3-gh-fly-direct-cert.pem") {
		return 2
	}
	stat, err := os.Lstat(*certFile)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || stat.Size() < 200 || stat.Size() > 4096 {
		return 2
	}
	certPEM, err := os.ReadFile(*certFile)
	if err != nil {
		return 2
	}
	ghKey, err := loadPinnedGHKey()
	if err != nil {
		return 2
	}
	// The OIDC/Fly credential, GH transport key, and original validator
	// private seeds are NEVER part of this public artifact. The new
	// conditional mode accepts only the stronger same-original-key bundle,
	// and cannot silently fall back to the PREVOTE-only packet.
	conditionalMode := *mode == "probe-proxy-conditional"
	executedH2Mode := *mode == "probe-proxy-executed-h2"
	var runnerPolka *pqwire.GHRunnerPolkaBundle
	var conditional *pqwire.GHRunnerConditionalPhaseBundle
	var executedH2 *pqwire.GHRunnerExecutedTwoHeightBundle
	if executedH2Mode {
		// Never rely on GH bundle self-pins. Load and authenticate the
		// separately authorized operator signature, then independently
		// reexecute H1/H2 original QCs BEFORE dialing Fly Proxy.
		s, executedH2, err = preflightOriginalH2Outbound(s, ghKey, *polkaFile)
		if err != nil {
			return 2
		}
	} else if conditionalMode {
		if *polkaFile != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "public", "conditional-gh-fly-polka.json") {
			return 2
		}
		conditional, err = readOriginalConditionalFile(s, *polkaFile)
		if err != nil {
			return 2
		}
	} else {
		if *polkaFile != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "public", "gh-fly-polka.json") {
			return 2
		}
		stat, err = os.Lstat(*polkaFile)
		if err != nil || !stat.Mode().IsRegular() || stat.Size() <= 0 || stat.Size() > 80000 {
			return 2
		}
		bundleRaw, err := os.ReadFile(*polkaFile)
		if err != nil {
			return 2
		}
		var original pqwire.GHRunnerPolkaBundle
		decoder := json.NewDecoder(bytes.NewReader(bundleRaw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&original) != nil || decoder.Decode(new(any)) != io.EOF {
			return 2
		}
		if _, _, err := pqwire.VerifyOriginalGHRunnerPolka(original, s.SHA, s.Run, s.Attempt); err != nil {
			return 2
		}
		runnerPolka = &original
	}
	var verified report
	for i := 0; i < 18; i++ {
		if executedH2Mode {
			verified, err = probeExecutedTwoHeight(context.Background(), s, certPEM, *addr, true, ghKey, executedH2)
		} else if conditionalMode {
			verified, err = probeConditional(context.Background(), s, certPEM, *addr, true, ghKey, conditional)
		} else {
			verified, err = probe(context.Background(), s, certPEM, *addr, *mode == "probe-proxy", ghKey, runnerPolka)
		}
		if err == nil {
			break
		}
		time.Sleep(8 * time.Second)
	}
	if err != nil {
		fmt.Fprintln(stderr, "NO-GO: GH could not directly verify Fly raw TCP hybrid ML-DSA")
		return 1
	}
	data, err := json.MarshalIndent(verified, "", "  ")
	if err != nil {
		return 1
	}
	file, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 1
	}
	defer file.Close()
	if _, err := file.Write(append(data, '\n')); err != nil || file.Sync() != nil {
		return 1
	}
	if executedH2Mode {
		fmt.Fprintln(stdout, "PASS: physical GH-to-Fly application INNER TLS1.3/X25519MLKEM768 authenticated all original signed H1/H2 ML-DSA-65 proposer, 3/4 PREVOTE/PRECOMMIT QCs and executed H1 wallet state against separately operator-authenticated H0/H1/H2 pins; Fly source-witness bound to TLS exporter. Synthetic genesis, no independent WAN validators, BFT or mainnet.")
	} else if conditionalMode {
		fmt.Fprintln(stdout, "PASS: GH-to-Fly application inner hybrid TLS authenticated all four original GH polka witnesses and genuine 3/4 ML-DSA PREVOTE+PRECOMMIT; separately enrolled GH transport signer endorsed exact packet on this channel. No executed state, trusted genesis, HSM or mainnet.")
	} else if *mode == "probe-proxy" {
		fmt.Fprintln(stdout, "PASS: REAL GH-to-Fly two-provider application TCP over Fly shared IPv4 OUTER hybrid TLS and separate INNER pinned end-to-end TLS1.3/X25519MLKEM768, original GH ML-DSA PREVOTE and Fly ML-DSA WITNESS bound to INNER exporter. Fly Proxy used, Cloudflare admin-only, NO BFT.")
	} else {
		fmt.Fprintln(stdout, "PASS: REAL GH-to-Fly DIRECT raw TCP hybrid TLS and bilateral ML-DSA. Cloudflare admin-only, NO BFT.")
	}
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
