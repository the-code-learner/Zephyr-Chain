package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Each child keeps a genuinely different ML-DSA private key in its own PID.
func TestV3PeerAuthChild(t *testing.T) {
	if os.Getenv("ZEPHYR_V3_PEER_CHILD") != "1" {
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := servePeerLab(listener, os.Stdout); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}

func startV3PeerChild(t *testing.T) peerLabIdentity {
	t.Helper()
	id, _ := startV3PeerChildManaged(t)
	return id
}

// Managed child can be really SIGKILLed and reaped during peer tests.
func startV3PeerChildManaged(t *testing.T) (peerLabIdentity, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3PeerAuthChild$")
	cmd.Env = append(os.Environ(), "ZEPHYR_V3_PEER_CHILD=1")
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
	var stopped sync.Once
	stop := func() {
		stopped.Do(func() {
			cancel()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
	}
	t.Cleanup(stop)
	line, err := bufio.NewReader(io.LimitReader(pipe, 8<<10)).ReadBytes('\n')
	var id peerLabIdentity
	if err != nil || json.Unmarshal(line, &id) != nil ||
		id.PID <= 0 || id.PID == os.Getpid() || id.Production ||
		len(id.PublicKey) != pqwire.PublicKeySize {
		t.Fatalf("child did not provide independently generated V3 identity: %v, %q, %q", err, line, stderr.String())
	}
	host, _, err := net.SplitHostPort(id.Addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("unexpected peer address %q", id.Addr)
	}
	return id, stop
}

func v3PeerPost(t *testing.T, client *http.Client, id peerLabIdentity, path string, body any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+id.Addr+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("real TCP request to different peer PID %d failed: %v", id.PID, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, data
}

func v3PeerWire(t *testing.T, client *http.Client, id peerLabIdentity, path string, input any) []byte {
	t.Helper()
	status, data := v3PeerPost(t, client, id, path, input)
	if status != http.StatusOK {
		t.Fatalf("distinct PID %d rejected %s status=%d body=%s", id.PID, path, status, data)
	}
	var output peerLabWire
	if json.Unmarshal(data, &output) != nil || len(output.Wire) == 0 {
		t.Fatal("invalid V3 wire response")
	}
	return output.Wire
}

func TestV3TwoRealOSProcessMutualPeerIdentityWireAndReplayRefusal(t *testing.T) {
	// Real OS processes exchange signed binary through genuine TCP sockets,
	// but both remain on ONE GitHub VM and use INSECURE localhost plaintext.
	a := startV3PeerChild(t)
	b := startV3PeerChild(t)
	if a.PID == b.PID || bytes.Equal(a.PublicKey, b.PublicKey) {
		t.Fatal("peer signers are not separate OS processes and ML-DSA keys")
	}
	client := &http.Client{Timeout: 6 * time.Second}
	network, epoch := [32]byte{0x73, 0x33}, uint64(17)
	roster := []pqwire.Validator{
		{PublicKey: append([]byte(nil), a.PublicKey...), Power: 1},
		{PublicKey: append([]byte(nil), b.PublicKey...), Power: 1},
	}
	root, err := pqwire.RosterCommitment(network, epoch, roster)
	if err != nil {
		t.Fatal(err)
	}
	// The ONE local coordinator supplies research-only pins. NOT a public
	// independently trusted genesis or a production roster ceremony.
	config := peerLabConfig{
		Network: network, Epoch: epoch, Root: root, Roster: roster,
		PeerAddrs: []peerLabPinnedEndpoint{
			{PublicKey: a.PublicKey, Addr: a.Addr},
			{PublicKey: b.PublicKey, Addr: b.Addr},
		},
	}
	// The signer publishes its one-time, randomly generated bootstrap token
	// only through a private child STDOUT pipe; it is never returned by HTTP.
	badConfig := config
	badConfig.ConfigToken = append([]byte(nil), b.ConfigToken...)
	if status, _ := v3PeerPost(t, client, a, "/configure", badConfig); status == http.StatusOK {
		t.Fatal("second process's bootstrap token configured a different signer")
	}
	badConfig = config
	badConfig.ConfigToken = append([]byte(nil), a.ConfigToken...)
	badConfig.PeerAddrs = []peerLabPinnedEndpoint{
		{PublicKey: a.PublicKey, Addr: a.Addr},
		{PublicKey: b.PublicKey, Addr: "8.8.8.8:443"},
	}
	if status, _ := v3PeerPost(t, client, a, "/configure", badConfig); status == http.StatusOK {
		t.Fatal("unsafe public endpoint was enrolled as a pinned V3 destination")
	}
	for _, node := range []peerLabIdentity{a, b} {
		if status, _ := v3PeerPost(t, client, node, "/challenge",
			peerLabChallenge{ExpectedResponder: b.PublicKey}); status == http.StatusOK {
			t.Fatal("unconfigured peer produced a real identity challenge")
		}
		pinnedConfig := config
		pinnedConfig.ConfigToken = append([]byte(nil), node.ConfigToken...)
		status, data := v3PeerPost(t, client, node, "/configure", pinnedConfig)
		if status != http.StatusOK {
			t.Fatalf("child PID %d did not pin the expected roster: %s", node.PID, data)
		}
		if status, _ := v3PeerPost(t, client, node, "/configure", pinnedConfig); status == http.StatusOK {
			t.Fatal("unauthenticated peer reconfiguration unexpectedly accepted")
		}
	}
	// A initiates exact requester/responder-bound ZPH3: no self-declared
	// root or key copied from any network answer authorizes it.
	requestBytes := v3PeerWire(t, client, a, "/challenge", peerLabChallenge{ExpectedResponder: b.PublicKey})
	request, err := pqwire.ParseExperimentalPeerRequest(requestBytes)
	if err != nil || pqwire.VerifyPinnedExperimentalPeerRequest(
		request, network, epoch, root, roster, b.PublicKey,
	) != nil || !bytes.Equal(request.RequesterKey, a.PublicKey) {
		t.Fatal("actual TCP ZPH3 request was not signed by independently expected PID A")
	}
	// A live public-key roster member B authenticates and one-time reserves
	// the requester BEFORE signing a different-context ML-DSA response.
	answerBytes := v3PeerWire(t, client, b, "/answer", peerLabWire{Wire: requestBytes})
	answer, err := pqwire.ParseExperimentalPeerAnswer(answerBytes)
	if err != nil || pqwire.VerifyPinnedExperimentalPeerAnswer(
		answer, request, network, epoch, root, roster, b.PublicKey,
	) != nil {
		t.Fatal("actual TCP ZPA3 response did not bind both separate real ML-DSA keys")
	}
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: answerBytes}); status != http.StatusOK {
		t.Fatal("the locally outstanding requester challenge was not consumed once")
	}
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: answerBytes}); status == http.StatusOK {
		t.Fatal("same authentic response accepted twice by requester")
	}
	if status, _ := v3PeerPost(t, client, b, "/answer", peerLabWire{Wire: requestBytes}); status == http.StatusOK {
		t.Fatal("responder signed same authentic requester challenge twice")
	}
	// A forged changed request must not poison responder's new challenge;
	// it fails before the respondent's atomic reservation.
	fresh := v3PeerWire(t, client, a, "/challenge", peerLabChallenge{ExpectedResponder: b.PublicKey})
	if bytes.Equal(fresh, requestBytes) {
		t.Fatal("separate challenge was not random and fresh")
	}
	forgedRequest := append([]byte(nil), fresh...)
	forgedRequest[len(forgedRequest)-1] ^= 0x80
	if status, _ := v3PeerPost(t, client, b, "/answer", peerLabWire{Wire: forgedRequest}); status == http.StatusOK {
		t.Fatal("forged signed requester challenge authorized responder ML-DSA signing")
	}
	validAnswer := v3PeerWire(t, client, b, "/answer", peerLabWire{Wire: fresh})
	forgedAnswer := append([]byte(nil), validAnswer...)
	forgedAnswer[len(forgedAnswer)-1] ^= 0x80
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: forgedAnswer}); status == http.StatusOK {
		t.Fatal("forged network response accepted by requester")
	}
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: validAnswer}); status == http.StatusOK {
		t.Fatal("valid response reused after uncertain / forged response burned nonce")
	}
	// A stale but GENUINELY signed B response for an older challenge
	// MUST NOT be accepted under a newer active challenge, even when the
	// older nonce still exists in the issuer's bounded in-memory cache.
	abandoned := v3PeerWire(t, client, a, "/challenge", peerLabChallenge{ExpectedResponder: b.PublicKey})
	abandonedAnswer := v3PeerWire(t, client, b, "/answer", peerLabWire{Wire: abandoned})
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: []byte{1, 2}}); status == http.StatusOK {
		t.Fatal("malformed response was accepted for abandoned signed challenge")
	}
	active := v3PeerWire(t, client, a, "/challenge", peerLabChallenge{ExpectedResponder: b.PublicKey})
	if bytes.Equal(active, abandoned) {
		t.Fatal("new active challenge was not freshly signed")
	}
	activeAnswer := v3PeerWire(t, client, b, "/answer", peerLabWire{Wire: active})
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: abandonedAnswer}); status == http.StatusOK {
		t.Fatal("old valid B signature consumed the newer locally active A challenge")
	}
	if status, _ := v3PeerPost(t, client, a, "/consume", peerLabWire{Wire: activeAnswer}); status == http.StatusOK {
		t.Fatal("disputed current challenge was not burned after stale-response injection")
	}
	// Prove opposite direction, too: B holds its own ML-DSA challenger
	// identity and A only signs when exact enrolled requester is genuine.
	reverse := v3PeerWire(t, client, b, "/challenge", peerLabChallenge{ExpectedResponder: a.PublicKey})
	reverseAnswer := v3PeerWire(t, client, a, "/answer", peerLabWire{Wire: reverse})
	if status, _ := v3PeerPost(t, client, b, "/consume", peerLabWire{Wire: reverseAnswer}); status != http.StatusOK {
		t.Fatal("separate respondent A failed real reverse-direction challenge")
	}
	if status, _ := v3PeerPost(t, client, a, "/answer", peerLabWire{Wire: reverse}); status == http.StatusOK {
		t.Fatal("reverse responder did not enforce signed request replay prevention")
	}
	// Further prove an independent peer itself initiates its own real TCP
	// outgoing connection to the separately running remote signer PID.
	// The coordinator only provides the lab's bootstrap address and pins.
	if status, data := v3PeerPost(t, client, a, "/dial", peerLabDirectDial{
		ExpectedResponder: b.PublicKey,
	}); status != http.StatusOK {
		t.Fatalf("actual peer A TCP direct dial to B and signed identity check failed: %s", data)
	}
	if status, data := v3PeerPost(t, client, b, "/dial", peerLabDirectDial{
		ExpectedResponder: a.PublicKey,
	}); status != http.StatusOK {
		t.Fatalf("actual peer B TCP direct dial to A and signed identity check failed: %s", data)
	}
	// The caller may NEVER supply an arbitrary URL or port. Unknown JSON
	// fields are rejected, and /dial can ONLY look up a pre-pinned key.
	if status, _ := v3PeerPost(t, client, a, "/dial", struct {
		Addr              string
		ExpectedResponder []byte
	}{
		Addr: "8.8.8.8:443", ExpectedResponder: b.PublicKey,
	}); status == http.StatusOK {
		t.Fatal("V3 lab /dial accepted an untrusted public URL field")
	}
	if status, _ := v3PeerPost(t, client, a, "/dial", peerLabDirectDial{
		ExpectedResponder: a.PublicKey,
	}); status == http.StatusOK {
		t.Fatal("V3 direct dial accepted itself as expected responder")
	}
	if status, _ := v3PeerPost(t, client, a, "/dial", peerLabDirectDial{
		ExpectedResponder: make([]byte, pqwire.PublicKeySize),
	}); status == http.StatusOK {
		t.Fatal("unknown expected peer was accepted as an outbound URL target")
	}
	t.Logf("V3 LOCAL ONLY: distinct ML-DSA OS PIDs %d and %d; coordinator-relayed and direct TCP ZPH3/ZPA3 in BOTH directions, replay and forged responses rejected; mainnet NO-GO", a.PID, b.PID)
}

func TestV3PeerLabRejectsPublicListeningAndInvalidUnconfiguredRequest(t *testing.T) {
	public, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	if err := servePeerLab(public, io.Discard); !errors.Is(err, errUnsafePeerLab) {
		t.Fatalf("V3 peer identity lab may not listen on a public WAN: %v", err)
	}
	child := startV3PeerChild(t)
	client := &http.Client{Timeout: 4 * time.Second}
	if status, _ := v3PeerPost(t, client, child, "/answer", peerLabWire{Wire: []byte{1, 2, 3}}); status == http.StatusOK {
		t.Fatal("unconfigured peer signed malformed classical/short data")
	}
	if status, _ := v3PeerPost(t, client, child, "/configure", peerLabConfig{
		Network: [32]byte{7}, Roster: []pqwire.Validator{{PublicKey: make([]byte, 65), Power: 1}},
	}); status == http.StatusOK {
		t.Fatal("classical sized public key configured as V3 peer")
	}
}
