package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sort"
	"syscall"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// ONLY a disposable classical x509 test server identity. The real peer
// voting key in every independently launched child is FIPS204 ML-DSA65.
// This classical signer may NEVER be moved to a production V3 .go file.
func newHybridQuorumTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(os.Getpid())),
		Subject:               pkix.Name{CommonName: "zephyr-v3-lab-localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}
}

type hybridQuorumIdentity struct {
	signerIdentity
	TestCertDER []byte `json:"classical_test_cert_der"`
}

type hybridQuorumProcess struct {
	id         hybridQuorumIdentity
	cmd        *exec.Cmd
	cancel     context.CancelFunc
	controller *mldsa.PrivateKey // parent-owned, LAB-ONLY authorization key
}

// A real FOURTH operating-system binary instance runs this test-child mode.
// The child creates its OWN ML-DSA signing secret and TLS x509 TEST secret,
// never sends either secret to the parent and refuses public/WAN listeners.
func TestV3HybridQuorumTLSChild(t *testing.T) {
	if os.Getenv("ZEPHYR_V3_HYBRID_QUORUM_CHILD") != "1" {
		return
	}
	s, err := newLabSigner()
	if err != nil {
		t.Fatal(err)
	}
	// The separate admission key is pre-pinned at process creation, not
	// accepted from untrusted TLS requests or a late /configure body.
	controllerPub, err := base64.StdEncoding.DecodeString(
		os.Getenv("ZEPHYR_V3_HYBRID_CONTROLLER_PUB_B64"))
	if err != nil || len(controllerPub) != pqwire.PublicKeySize {
		t.Fatal("invalid source-only admission controller public key")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), controllerPub); err != nil {
		t.Fatal(err)
	}
	journal := pqwire.NewExperimentalPeerResponderMemoryJournal()
	cert := newHybridQuorumTestCertificate(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{pqwire.ExperimentalV3HybridALPN},
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	tcp, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		t.Fatal("lab signer attempted non-loopback TLS")
	}
	// A TLS downgrade must be refused by the server before ANY
	// voting/signing HTTP handler becomes reachable.
	existing := s.handlers()
	if os.Getenv("ZEPHYR_V3_HYBRID_VERIFIED_ONLY") == "1" {
		// Run the same real hybrid TLS + ML-DSA mutual admission path,
		// but expose ONLY the execution-checked source-only BFT endpoints.
		// The raw hash-only lab voter is never reachable in this mode.
		existing = newHybridVerifiedHandler(s)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.TLS == nil {
			labFail(w)
			return
		}
		if _, err := pqwire.ExperimentalV3HybridTLSExporter(*req.TLS); err != nil {
			labFail(w)
			return
		}
		existing.ServeHTTP(w, req)
	})
	hello := hybridQuorumIdentity{
		signerIdentity: signerIdentity{
			Addr: listener.Addr().String(), PublicKey: s.key.PublicKey().Bytes(),
			PID: os.Getpid(), Production: false,
		},
		TestCertDER: cert.Certificate[0],
	}
	if err := json.NewEncoder(os.Stdout).Encode(hello); err != nil {
		t.Fatal(err)
	}
	// net/http.Server deliberately does not implement a custom Zephyr ALPN.
	// Use a single bounded HTTP/1.1 frame only AFTER accepting and checking
	// the actual hybrid TLS connection; never disable/replace the ALPN.
	for {
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		go serveHybridQuorumTestFrame(conn, h, s, controllerPub, journal)
	}
}

const (
	// The TLS research frame is intentionally NOT a general HTTP server.
	// Keep the headers separate from the bounded JSON request body.
	maxHybridQuorumHeaderBytes     = 16 << 10
	maxHybridQuorumHeaderLineBytes = 4 << 10
)

// readHybridQuorumTestFrame bounds the raw TLS frame to 1 MiB JSON body
// plus 16 KiB of headers. A second request is never dispatched on this
// connection. Refuse chunked/implicit-length messages and header bloat
// rather than permitting an ambiguous framing interpretation.
func readHybridQuorumTestFrame(input io.Reader) (*http.Request, error) {
	limited := bufio.NewReaderSize(
		io.LimitReader(input, int64(maxLabRequestBytes+maxHybridQuorumHeaderBytes)),
		maxHybridQuorumHeaderLineBytes,
	)
	var header bytes.Buffer
	for {
		line, err := limited.ReadSlice('\n')
		if err != nil || header.Len()+len(line) > maxHybridQuorumHeaderBytes {
			return nil, errLabRefusal
		}
		_, _ = header.Write(line)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	request, err := http.ReadRequest(bufio.NewReader(
		io.MultiReader(bytes.NewReader(header.Bytes()), limited),
	))
	if err != nil {
		return nil, errLabRefusal
	}
	if request.ProtoMajor != 1 || request.ProtoMinor != 1 ||
		request.Method != http.MethodPost || !request.Close ||
		request.ContentLength <= 0 || request.ContentLength > maxLabRequestBytes ||
		len(request.TransferEncoding) != 0 {
		// The TCP/TLS connection is immediately closed by the caller.
		// Do not drain an untrusted, oversized or ambiguous request body.
		return nil, errLabRefusal
	}
	return request, nil
}

// Research-only single-request adapter for Zephyr's nonstandard ALPN.
// Go's normal net/http.Server does not serve arbitrary custom ALPNs.
// This never negotiates HTTP/1.1 ALPN as a cryptographic fallback;
// it merely decodes ONE bounded HTTP/1.1-formatted frame inside the
// already authenticated TLS1.3 hybrid transport, then closes it.
func serveHybridQuorumTestFrame(
	raw net.Conn, handler http.Handler, s *signer, controllerPub []byte,
	journal *pqwire.ExperimentalPeerResponderMemoryJournal,
) {
	defer raw.Close()
	conn, ok := raw.(*tls.Conn)
	if !ok {
		return
	}
	if err := conn.SetDeadline(time.Now().Add(13 * time.Second)); err != nil {
		return
	}
	if err := conn.Handshake(); err != nil {
		return
	}
	state := conn.ConnectionState()
	if _, err := pqwire.ExperimentalV3HybridTLSExporter(state); err != nil {
		return
	}
	// Complete both independently signed FIPS204 peer-role attestations
	// against THIS connection's hybrid TLS exporter BEFORE dispatching a
	// single voting/configuration HTTP frame. No classical fallback path.
	if hybridQuorumAuthorizeServer(conn, s, controllerPub, journal) != nil {
		return
	}
	// This is an exact byte budget (body + headers), never
	// (maxLabRequestBytes+16)<<10 (which would permit ~1 GiB).
	request, err := readHybridQuorumTestFrame(conn)
	if err != nil {
		return
	}
	defer request.Body.Close()
	request.TLS = &state
	responseRecorder := httptest.NewRecorder()
	handler.ServeHTTP(responseRecorder, request)
	response := responseRecorder.Result()
	defer response.Body.Close()
	response.Close = true
	_ = response.Write(conn)
}

func startHybridQuorumChild(t *testing.T) hybridQuorumProcess {
	return startHybridQuorumChildMode(t, false)
}

func startHybridVerifiedQuorumChild(t *testing.T) hybridQuorumProcess {
	return startHybridQuorumChildMode(t, true)
}

func startHybridQuorumChildMode(t *testing.T, verifiedOnly bool) hybridQuorumProcess {
	t.Helper()
	controller, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 135*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3HybridQuorumTLSChild$")
	cmd.Env = append(os.Environ(),
		"ZEPHYR_V3_HYBRID_QUORUM_CHILD=1",
		"ZEPHYR_V3_HYBRID_CONTROLLER_PUB_B64="+base64.StdEncoding.EncodeToString(controller.PublicKey().Bytes()),
	)
	if verifiedOnly {
		cmd.Env = append(cmd.Env, "ZEPHYR_V3_HYBRID_VERIFIED_ONLY=1")
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(io.LimitReader(pipe, 64<<10)).ReadBytes('\n')
	var id hybridQuorumIdentity
	if err != nil || json.Unmarshal(line, &id) != nil ||
		id.PID <= 0 || id.PID == os.Getpid() || id.Production ||
		len(id.PublicKey) != pqwire.PublicKeySize ||
		len(id.TestCertDER) == 0 {
		t.Fatalf("failed child signer bootstrap: %v %q stderr=%q", err, line, stderr.String())
	}
	host, _, err := net.SplitHostPort(id.Addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() ||
		host != "127.0.0.1" {
		t.Fatalf("hybrid signer child escaped numeric loopback: %s", id.Addr)
	}
	if _, err := x509.ParseCertificate(id.TestCertDER); err != nil {
		t.Fatalf("child did not provide parseable disposable x509 test cert: %v", err)
	}
	return hybridQuorumProcess{id: id, cmd: cmd, cancel: cancel, controller: controller}
}

// isHybridQuorumRefusalDisconnect recognizes only transport closure
// following a successfully authenticated test session. Its callers return
// status 0 (NEVER success), and every positive signing call must demand 200.
// This helper does not retry, skip signature checks, or weaken TLS admission.
func isHybridQuorumRefusalDisconnect(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// hybridQuorumReadSignedResponse never consumes an error response body.
// A rejecting, single-shot test server can reset TLS while closing an
// intentionally forbidden endpoint; only the HTTP status is relevant there.
// A purported successful (200) signing response MUST have a complete,
// bounded, readable body. Transport error and oversize stay fail-closed.
func hybridQuorumReadSignedResponse(response *http.Response) (int, []byte, error) {
	if response == nil {
		return 0, nil, errLabRefusal
	}
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil, nil
	}
	if response.Body == nil {
		return 0, nil, errLabRefusal
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxLabRequestBytes+1))
	if err != nil {
		return 0, nil, err
	}
	if len(raw) > maxLabRequestBytes {
		return 0, nil, errLabRefusal
	}
	return http.StatusOK, raw, nil
}

// Each call performs a REAL independent TLS1.3/X25519MLKEM768
// handshake to the pinned numerical loopback address. The exact
// per-PID classical TEST certificate is pinned via an offline local
// parent/child startup pipe, NOT fetched from untrusted network HTTP.
// HTTP/1.1 framing is written explicitly because the research-only
// Zephyr ALPN is intentionally NOT "http/1.1" or "h2".
func hybridQuorumPost(t *testing.T, child hybridQuorumProcess, path string, body any) (int, []byte) {
	t.Helper()
	conn := openAuthorizedHybridQuorumSession(t, child)
	defer conn.Close()
	payload, err := json.Marshal(body)
	if err != nil || len(payload) > maxLabRequestBytes {
		t.Fatalf("outbound hybrid quorum request exceeds test bounds: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost,
		"https://localhost"+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "localhost"
	request.Header.Set("Content-Type", "application/json")
	request.Close = true
	if err := request.Write(conn); err != nil {
		// A rejecting test-only peer may close immediately after mutual
		// admission, before the client finishes writing its HTTP frame.
		// Never interpret such a close as an accepted signature/vote.
		if isHybridQuorumRefusalDisconnect(err) {
			return 0, nil
		}
		t.Fatalf("could not write HTTP frame over verified hybrid TLS: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		// An intentionally REFUSED test-only endpoint may close the
		// authenticated one-request TLS session without an HTTP frame.
		// Report a non-success status, never a successful signature.
		// Positive callers require StatusOK and will fail closed.
		if isHybridQuorumRefusalDisconnect(err) {
			return 0, nil
		}
		t.Fatalf("could not read signed vote over verified hybrid TLS: %v", err)
	}
	defer response.Body.Close()
	status, raw, err := hybridQuorumReadSignedResponse(response)
	if err != nil {
		t.Fatalf("hybrid TLS signer sent oversized or unreadable successful response: %v", err)
	}
	return status, raw
}

func hybridQuorumPhase(t *testing.T, child hybridQuorumProcess, endpoint string, req phaseRequest) pqwire.Evidence {
	t.Helper()
	status, raw := hybridQuorumPost(t, child, endpoint, req)
	if status != http.StatusOK {
		t.Fatalf("hybrid signer PID %d refused expected %s at H1: %d %q",
			child.id.PID, endpoint, status, raw)
	}
	var reply signedReply
	if json.Unmarshal(raw, &reply) != nil {
		t.Fatal("invalid TLS framed signed evidence")
	}
	evidence, err := pqwire.ParseBinary(reply.Evidence)
	if err != nil || !bytes.Equal(evidence.PublicKey, child.id.PublicKey) {
		t.Fatalf("hybrid signer PID %d did not use independently pinned FIPS204 key: %v", child.id.PID, err)
	}
	return evidence
}

func TestV3FourRealHybridTLSProcessesThreeOfFourExecutedTwoPhaseQCAndSIGKILL(t *testing.T) {
	// Source-only experiment, NOT distributed physical hosts. Four OS PIDs
	// own four DIFFERENT genuine FIPS204 ML-DSA private signing keys.
	var children [4]hybridQuorumProcess
	var roster [4]pqwire.Validator
	pids := make(map[int]bool, 4)
	keys := make(map[string]bool, 4)
	for i := range children {
		children[i] = startHybridQuorumChild(t)
		c := children[i]
		if pids[c.id.PID] || keys[string(c.id.PublicKey)] {
			t.Fatal("two TLS signer identities reused a PID or ML-DSA private key")
		}
		pids[c.id.PID] = true
		keys[string(c.id.PublicKey)] = true
		roster[i] = pqwire.Validator{PublicKey: append([]byte(nil), c.id.PublicKey...), Power: 1}
	}
	network, chain := [32]byte{0x73, 0x33, 0xa1}, [32]byte{0x76, 0x53, 0x17}
	accounts := make([]pqwire.ExperimentalAccount, 2)
	for i := range accounts {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		accounts[i] = pqwire.ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(), Balance: uint64(40 + i*20),
		}
	}
	authorityKeys := make([]*mldsa.PrivateKey, 4)
	for i := range authorityKeys {
		var err error
		authorityKeys[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(authorityKeys, func(i, j int) bool {
		return bytes.Compare(authorityKeys[i].PublicKey().Bytes(),
			authorityKeys[j].PublicKey().Bytes()) < 0
	})
	council := make([][]byte, len(authorityKeys))
	for i := range council {
		council[i] = authorityKeys[i].PublicKey().Bytes()
	}
	manifest, err := pqwire.NewExperimentalGenesisManifest(
		chain, network, [32]byte{0x21}, [32]byte{0x93}, accounts, roster[:], council,
	)
	if err != nil {
		t.Fatal(err)
	}
	manifestHash, err := manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	pin := pqwire.ExperimentalGenesisPin{
		ChainID: chain, Network: network,
		ManifestCommitment:   manifestHash,
		AuthorityCouncilRoot: manifest.AuthorityCouncilRoot,
		ReleaseDigest:        manifest.ReleaseDigest,
		ProtocolPolicyDigest: manifest.ProtocolPolicyDigest,
	}
	genesisCert := pqwire.ExperimentalGenesisCertificate{Manifest: manifest}
	for i := 0; i < 3; i++ {
		a, err := pqwire.SignExperimentalGenesisApproval(authorityKeys[i], manifest, uint16(i))
		if err != nil {
			t.Fatal(err)
		}
		genesisCert.Approvals = append(genesisCert.Approvals, a)
	}
	genesis, genesisState, err := pqwire.VerifyPinnedExperimentalGenesis(
		genesisCert, pin, council, roster[:], accounts,
	)
	if err != nil {
		t.Fatalf("true ML-DSA 3/4 signed bootstrap fixture rejected: %v", err)
	}
	// Each independent PID computes its full pinned roster root ONCE;
	// this is local test provisioning, NOT independent remote trust.
	for _, child := range children {
		status, raw := hybridQuorumPost(t, child, "/configure", signerConfig{
			Network: network, Epoch: 0, Height: 1, Roster: roster[:],
		})
		var got struct {
			RosterRoot [32]byte `json:"roster_root"`
			Production bool     `json:"production"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &got) != nil ||
			got.Production || got.RosterRoot != genesis.ActiveRosterRoot {
			t.Fatalf("hybrid TLS signer PID %d failed exact pinned roster: %d", child.id.PID, status)
		}
	}
	bodyRoot, err := pqwire.ExperimentalTransfersRoot(network, 0, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	header := pqwire.ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 1,
		ParentHash: genesis.BlockHash,
		StateRoot:  genesisState, TransfersRoot: bodyRoot,
		RosterRoot: genesis.ActiveRosterRoot,
	}
	target, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	intent := phaseRequest{Round: 2, Target: target}
	if status, _ := hybridQuorumPost(t, children[0], "/precommit", intent); status == http.StatusOK {
		t.Fatal("independent hybrid TLS signer PRECOMMITTED without any pinned PREVOTE QC")
	}
	// A genuine SIGKILL removes the 4th OS process; it cannot vote.
	killed := children[3]
	if err := killed.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = killed.cmd.Wait()
	killed.cancel()
	if conn, err := net.DialTimeout("tcp", killed.id.Addr, 200*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("SIGKILLed validator still accepted inbound TCP")
	}
	var prevotes []pqwire.Evidence
	for _, child := range children[:3] {
		e := hybridQuorumPhase(t, child, "/prevote", intent)
		if e.VerifyCryptographic(network, 0, pqwire.PurposePrevote) != nil ||
			e.Height != 1 || e.Round != 2 || e.Target != target {
			t.Fatal("real hybrid TLS FIPS204 PREVOTE was not pinned to H1/R2")
		}
		prevotes = append(prevotes, e)
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster[:], prevotes[:2],
	); err == nil {
		t.Fatal("only 2/4 real hybrid TLS PREVOTEs produced falsely valid QC")
	}
	prevoteQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster[:], prevotes,
	)
	if err != nil {
		t.Fatal(err)
	}
	qcBytes, err := prevoteQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := hybridQuorumPost(t, children[0], "/prevote",
		phaseRequest{Round: 2, Target: [32]byte{0xff}}); status == http.StatusOK {
		t.Fatal("live TLS signer double-signed competing H1/R2 PREVOTEs")
	}
	var precommits []pqwire.Evidence
	for _, child := range children[:3] {
		commitReq := intent
		commitReq.PrevoteQC = qcBytes
		e := hybridQuorumPhase(t, child, "/precommit", commitReq)
		if e.VerifyCryptographic(network, 0, pqwire.PurposePrecommit) != nil {
			t.Fatal("live hybrid TLS PRECOMMIT did not use distinct FIPS204 signature domain")
		}
		precommits = append(precommits, e)
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster[:], precommits[:2],
	); err == nil {
		t.Fatal("only 2/4 real hybrid TLS PRECOMMIT signatures finalized")
	}
	commitQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster[:], precommits,
	)
	if err != nil {
		t.Fatal(err)
	}
	tip := genesis
	tip.Height = 1
	tip.BlockHash = target
	proof := pqwire.ExperimentalPhaseOnlyExecutedBlock{
		Header: header,
		Phases: pqwire.ExperimentalTwoPhaseCommit{
			PrevoteQC: prevoteQC, PrecommitQC: commitQC,
		},
	}
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, accounts, roster[:],
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{proof},
		tip, genesisState,
	); err != nil {
		t.Fatalf("genuine hybrid TLS 3/4 signed V3 executed H1 ancestry failed: %v", err)
	}
	// Deliberate hostile phase reflection and post-PRECOMMIT unlock.
	bad := proof
	bad.Phases.PrecommitQC = prevoteQC
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, accounts, roster[:],
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{bad},
		tip, genesisState,
	); err == nil {
		t.Fatal("authenticated TLS PREVOTE was reflected as a PRECOMMIT")
	}
	if status, _ := hybridQuorumPost(t, children[0], "/prevote",
		phaseRequest{Round: 3, Target: [32]byte{0x44}}); status == http.StatusOK {
		t.Fatal("live hybrid TLS signer unlocked conflicting precommitted H1")
	}
	t.Logf("V3 LOCAL TEST ONLY: 4 distinct PIDs / independent FIPS204 voting keys, TLS1.3 hybrid X25519MLKEM768, three real PREVOTE and PRECOMMIT signatures, H1 genesis-pinned executed QC, fourth SIGKILL, NO-GO")
}
