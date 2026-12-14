// zephyr-v3-cloudflare-live is a research-only public-message courier.
// Its REAL GitHub VM -> Cloudflare request uses verified WebPKI TLS1.3,
// X25519MLKEM768-only and ALPN HTTP/1.1; no proxy, redirect, resumption,
// fallback or private keys. Cloudflare WebPKI and GitHub OIDC remain classical.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const (
	liveHost      = "zephyr-v3-live-polka-relay.partnerships-536.workers.dev"
	liveEndpoint  = "https://" + liveHost + "/_zephyr/v3/live/v1/message"
	maxPublicData = 32768
	maxWireReply  = 65000
	maxJWTBytes   = 14000
)

var (
	errLiveHTTPS = errors.New("V3 research live public transport refused insecure, unscoped or malformed data")
	errNotYet    = errors.New("V3 public message has not been published")
	jwtShape     = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	shaShape     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	numericShape = regexp.MustCompile(`^[1-9][0-9]*$`)
)

var errImmutableConflict = errors.New("V3 untrusted public phase slot is already permanently occupied by different bytes")

// Retryable GET transport edge failure is NEVER an authenticated phase,
// never POST-retry authorization, and never an ML-DSA/QC acceptance.
var errLiveTemporaryGet = errors.New("V3 source-only GET had a transient network/edge failure")

type identity struct {
	Commit  string
	RunID   string
	Attempt string
}

type publicRequest struct {
	Commit     string `json:"commit_sha"`
	RunID      string `json:"github_run_id"`
	Attempt    string `json:"github_attempt"`
	Phase      string `json:"phase"`
	Slot       int    `json:"slot"`
	PayloadB64 string `json:"payload_b64"`
	Production bool   `json:"production"`
}

type publicReply struct {
	State                  string `json:"state"`
	Commit                 string `json:"commit_sha"`
	RunID                  string `json:"github_run_id"`
	Attempt                string `json:"github_attempt"`
	Phase                  string `json:"phase"`
	Slot                   int    `json:"slot"`
	PayloadB64             string `json:"payload_b64"`
	PayloadDigest          string `json:"payload_sha256_hex"`
	VerifiedMLDSAByWorker  bool   `json:"verified_ml_dsa_by_worker"`
	MainnetAuthorized      bool   `json:"mainnet_authorized"`
	ExecutedBFTFinality    bool   `json:"executed_bft_finality_verified"`
	DirectPeerHybridTLS    bool   `json:"direct_peer_hybrid_tls_verified"`
	IndependentOperators   bool   `json:"independent_provider_operators_verified"`
	NonrollbackableCustody bool   `json:"globally_nonrollbackable_signing_custody"`
	DurablePublicStorage   bool   `json:"durable_public_message_storage"`
}

func (id identity) valid() bool {
	return shaShape.MatchString(id.Commit) &&
		numericShape.MatchString(id.RunID) &&
		numericShape.MatchString(id.Attempt) &&
		len(id.RunID) <= 18 && len(id.Attempt) <= 18
}

func (id identity) originalGHRunner() bool {
	return id.valid() && os.Getenv("GITHUB_ACTIONS") == "true" &&
		os.Getenv("RUNNER_OS") == "Linux" &&
		os.Getenv("GITHUB_REPOSITORY") == "the-code-learner/Zephyr-Chain" &&
		os.Getenv("GITHUB_SHA") == id.Commit &&
		os.Getenv("GITHUB_RUN_ID") == id.RunID &&
		os.Getenv("GITHUB_RUN_ATTEMPT") == id.Attempt
}

func validPhaseSlot(phase string, slot int) bool {
	switch phase {
	case "prevote", "precommit", "witness":
		return slot >= 0 && slot < 4
	case "polka":
		return slot == 4
	}
	return false
}

func expectedFilename(phase string, slot int) string {
	switch phase {
	case "prevote":
		return fmt.Sprintf("validator-%d.json", slot)
	case "polka":
		return "polka.zpc3"
	case "precommit":
		return fmt.Sprintf("precommit-%d.zpq3", slot)
	case "witness":
		return fmt.Sprintf("polka-witness-%d.zpq3", slot)
	}
	return ""
}

func pinnedPublicPath(path, phase string, slot int) bool {
	root := os.Getenv("GITHUB_WORKSPACE")
	return filepath.IsAbs(root) && path == filepath.Join(root, "public", expectedFilename(phase, slot))
}

func verifiedHybridConnection(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 ||
		cs.NegotiatedProtocol != "http/1.1" || cs.DidResume ||
		len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return errLiveHTTPS
	}
	return nil
}

func completedHybridConnection(cs tls.ConnectionState) error {
	if !cs.HandshakeComplete {
		return errLiveHTTPS
	}
	return verifiedHybridConnection(cs)
}

func newPublicClient() *http.Client {
	c := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         liveHost,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: nil,
		VerifyConnection:   verifiedHybridConnection,
	}
	tr := &http.Transport{
		TLSClientConfig:   c,
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		MaxConnsPerHost:   1,
		Proxy:             nil,
	}
	return &http.Client{
		Timeout: 28 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errLiveHTTPS },
	}
}

func readJWT(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxJWTBytes+1))
	if err != nil || len(data) < 300 || len(data) > maxJWTBytes ||
		!jwtShape.Match(data) {
		return "", errLiveHTTPS
	}
	return string(data), nil
}

func publicBytesValid(raw []byte, phase string) bool {
	if len(raw) < 100 || len(raw) > maxPublicData {
		return false
	}
	switch phase {
	case "prevote":
		return json.Valid(raw)
	case "polka":
		_, err := pqwire.ParseExperimentalPhaseCertificate(raw)
		return err == nil
	case "precommit", "witness":
		e, err := pqwire.ParseBinary(raw)
		if err != nil || len(raw) != pqwire.WireSize {
			return false
		}
		if phase == "precommit" {
			return e.Purpose == pqwire.PurposePrecommit
		}
		return e.Purpose == pqwire.PurposeWitness
	default:
		return false
	}
}

func readPublic(path, phase string, slot int) ([]byte, error) {
	if !pinnedPublicPath(path, phase, slot) {
		return nil, errLiveHTTPS
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() ||
		st.Size() < 100 || st.Size() > maxPublicData {
		return nil, errLiveHTTPS
	}
	raw, err := os.ReadFile(path)
	if err != nil || !publicBytesValid(raw, phase) {
		return nil, errLiveHTTPS
	}
	return raw, nil
}

func validateReply(p publicReply, id identity, phase string, slot int, state string) bool {
	return p.State == state && p.Commit == id.Commit &&
		p.RunID == id.RunID && p.Attempt == id.Attempt &&
		p.Phase == phase && p.Slot == slot &&
		len(p.PayloadDigest) == 64 &&
		hexDigest(p.PayloadDigest) &&
		p.DurablePublicStorage && !p.VerifiedMLDSAByWorker &&
		!p.MainnetAuthorized && !p.ExecutedBFTFinality &&
		!p.DirectPeerHybridTLS && !p.IndependentOperators && !p.NonrollbackableCustody
}

func hexDigest(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == s
}

func parseReply(raw []byte) (publicReply, error) {
	var parsed publicReply
	if len(raw) == 0 || len(raw) > maxWireReply || !json.Valid(raw) {
		return parsed, errLiveHTTPS
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return publicReply{}, errLiveHTTPS
	}
	return parsed, nil
}

// Exact TLS validation precedes status and JSON parsing: even a 404 pending
// must arrive over verified TLS1.3 and the expected hybrid key exchange.
// For GET, a 404 is an expected bounded poll state, never success.
func exchange(ctx context.Context, client *http.Client, token string,
	id identity, phase string, slot int, post []byte,
) ([]byte, error) {
	if ctx == nil || client == nil || !id.valid() ||
		!validPhaseSlot(phase, slot) || token == "" {
		return nil, errLiveHTTPS
	}
	method := http.MethodGet
	endpoint := liveEndpoint
	var body io.Reader
	if post != nil {
		if !publicBytesValid(post, phase) {
			return nil, errLiveHTTPS
		}
		method = http.MethodPost
		packet, err := json.Marshal(publicRequest{
			Commit: id.Commit, RunID: id.RunID, Attempt: id.Attempt,
			Phase: phase, Slot: slot,
			PayloadB64: base64.StdEncoding.EncodeToString(post),
			Production: false,
		})
		if err != nil || len(packet) > 50000 {
			return nil, errLiveHTTPS
		}
		body = bytes.NewReader(packet)
	} else {
		endpoint += "?phase=" + url.QueryEscape(phase) +
			"&slot=" + strconv.Itoa(slot)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, errLiveHTTPS
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if post != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		// GETs are read-only and use one-shot exact GH run/phase pins.
		// Only a network TIMEOUT may be retried by a bounded caller;
		// a certificate/group downgrade or forged response remains fatal.
		var networkErr net.Error
		if post == nil && errors.As(err, &networkErr) && networkErr.Timeout() {
			return nil, errLiveTemporaryGet
		}
		return nil, errLiveHTTPS
	}
	defer resp.Body.Close()
	if resp.TLS == nil || completedHybridConnection(*resp.TLS) != nil {
		return nil, errLiveHTTPS
	}
	if post == nil && (resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusBadGateway ||
		resp.StatusCode == http.StatusServiceUnavailable ||
		resp.StatusCode == http.StatusGatewayTimeout) {
		// Even a recoverable edge status must arrive over verified hybrid
		// TLS, and no response body or peer claim is accepted as evidence.
		return nil, errLiveTemporaryGet
	}
	if !bytes.Contains([]byte(resp.Header.Get("Content-Type")), []byte("application/json")) {
		return nil, errLiveHTTPS
	}
	if post == nil && resp.StatusCode == http.StatusNotFound {
		// 404 cannot authorize state change; other non-200 states fail closed.
		return nil, errNotYet
	}
	if post != nil && resp.StatusCode == http.StatusConflict {
		// A genuine conflicting attempt must not be interpreted as
		// publication. Only the exact immutable D1 state is a negative
		// WAN test; it cannot authorize a consensus transition.
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWireReply+1))
		if err != nil {
			return nil, errLiveHTTPS
		}
		p, err := parseReply(raw)
		if err != nil || p.State != "ZEPHYR_V3_LIVE_IMMUTABLE_SLOT_CONFLICT" ||
			p.MainnetAuthorized || p.ExecutedBFTFinality ||
			p.VerifiedMLDSAByWorker || p.DirectPeerHybridTLS {
			return nil, errLiveHTTPS
		}
		return nil, errImmutableConflict
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errLiveHTTPS
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWireReply+1))
	if err != nil {
		return nil, errLiveHTTPS
	}
	reply, err := parseReply(raw)
	if err != nil {
		return nil, errLiveHTTPS
	}
	expected := "ZEPHYR_V3_LIVE_UNTRUSTED_PUBLIC_MESSAGE"
	if post != nil {
		expected = "ZEPHYR_V3_LIVE_PUBLIC_MESSAGE_STORED"
	}
	if !validateReply(reply, id, phase, slot, expected) {
		return nil, errLiveHTTPS
	}
	var content []byte
	if post == nil {
		content, err = base64.StdEncoding.Strict().DecodeString(reply.PayloadB64)
		if err != nil || !publicBytesValid(content, phase) {
			return nil, errLiveHTTPS
		}
	} else {
		content = post
		if reply.PayloadB64 != "" {
			return nil, errLiveHTTPS
		}
	}
	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != reply.PayloadDigest {
		return nil, errLiveHTTPS
	}
	return content, nil
}

func writeExclusive(path string, data []byte) error {
	if path == "" || len(data) == 0 {
		return errLiveHTTPS
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errLiveHTTPS
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return errLiveHTTPS
	}
	return f.Sync()
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("zephyr-v3-cloudflare-live", flag.ContinueOnError)
	flags.SetOutput(stderr)
	action := flags.String("action", "", "get or post PUBLIC-only source-bound evidence")
	phase := flags.String("phase", "", "prevote, polka, precommit, witness")
	slot := flags.Int("slot", -1, "original 0..3 VM slot; polka = 4")
	sha := flags.String("sha", "", "exact GitHub checkout source")
	runID := flags.String("run", "", "exact source run")
	attempt := flags.String("attempt", "", "exact run attempt")
	input := flags.String("in", "", "exclusive known public-only source")
	output := flags.String("out", "", "exclusive new public-only destination")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		(*action != "get" && *action != "post") ||
		!validPhaseSlot(*phase, *slot) {
		fmt.Fprintln(stderr, "refused: unknown V3 public-only live courier operation")
		return 2
	}
	id := identity{Commit: *sha, RunID: *runID, Attempt: *attempt}
	if !id.originalGHRunner() {
		fmt.Fprintln(stderr, "refused: no original source-scoped GitHub-hosted Linux runner")
		return 2
	}
	token, err := readJWT(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "refused: no safe bounded GitHub OIDC token on stdin")
		return 2
	}
	var raw []byte
	if *action == "post" {
		if *input == "" || *output != "" {
			return 2
		}
		raw, err = readPublic(*input, *phase, *slot)
		if err != nil {
			fmt.Fprintln(stderr, "refused: private, unpinned or malformed phase material")
			return 2
		}
	} else if *input != "" || !pinnedPublicPath(*output, *phase, *slot) {
		return 2
	}
	content, err := exchange(context.Background(), newPublicClient(),
		token, id, *phase, *slot, raw)
	if errors.Is(err, errNotYet) {
		fmt.Fprintln(stdout, "V3 public phase not yet published; bounded poll may retry")
		return 3
	}
	if errors.Is(err, errLiveTemporaryGet) {
		// Distinguish a few bounded, never-success GET edge retries from
		// signature/certificate/role/identity failures. A POST is never retried.
		fmt.Fprintln(stderr, "V3 verified-hybrid GET edge not yet available; bounded retry required")
		return 5
	}
	if errors.Is(err, errImmutableConflict) {
		fmt.Fprintln(stdout, "V3 research D1 public phase is already immutable: conflicting signed-payload rewrite REFUSED")
		return 4
	}
	if err != nil {
		fmt.Fprintln(stderr, "refused: live Cloudflare source-only relay not authenticated over exact hybrid TLS")
		return 1
	}
	if *action == "get" {
		if err := writeExclusive(*output, content); err != nil {
			fmt.Fprintln(stderr, "refused: cannot exclusively persist public phase")
			return 1
		}
	}
	fmt.Fprintf(stdout, "V3 research public %s %s slot %d over verified hybrid TLS: NO direct peer TLS, NO finality\n",
		*action, *phase, *slot)
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
