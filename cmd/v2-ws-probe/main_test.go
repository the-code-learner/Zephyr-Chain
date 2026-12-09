package main

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

const testSHA = "abcdef0123456789abcdef0123456789abcdef01"
const testNonce = "0123456789abcdef0123456789abcdef"

func sampleChallenge() challenge {
	return challenge{Kind: probeKind, RunSHA: testSHA, RunID: 42, Nonce: testNonce}
}

func randomPeerID(t *testing.T) peer.ID {
	t.Helper()
	key, _, err := p2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestProbeChallengeFailsClosed(t *testing.T) {
	c := sampleChallenge()
	if err := validateChallenge(c); err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*challenge){
		"wrong-sha":   func(c *challenge) { c.RunSHA = strings.ToUpper(c.RunSHA) },
		"missing-run": func(c *challenge) { c.RunID = 0 },
		"bad-nonce":   func(c *challenge) { c.Nonce = "1234" },
		"wrong-kind":  func(c *challenge) { c.Kind = "V2_MAINNET" },
	} {
		t.Run(name, func(t *testing.T) {
			test := c
			modify(&test)
			if validateChallenge(test) == nil {
				t.Fatal("invalid challenge accepted")
			}
		})
	}
}

func TestStrictWSSPinAndHostAllowlist(t *testing.T) {
	serverID := randomPeerID(t)
	otherID := randomPeerID(t)
	good := "/dns4/random-tunnel.trycloudflare.com/tcp/443/wss/p2p/" + serverID.String()
	parsed, err := strictPublicDialAddr(good, serverID)
	if err != nil || parsed.ID != serverID || len(parsed.Addrs) != 1 {
		t.Fatalf("valid exact transport rejected: %v", err)
	}
	for _, bad := range []string{
		"/ip4/127.0.0.1/tcp/443/wss/p2p/" + serverID.String(),
		"/dns4/evil.example.com/tcp/443/wss/p2p/" + serverID.String(),
		"/dns4/random-tunnel.trycloudflare.com/tcp/80/ws/p2p/" + serverID.String(),
		"/dns4/random-tunnel.trycloudflare.com/tcp/443/wss/p2p/" + otherID.String(),
		"/dns4/random-tunnel.trycloudflare.com/tcp/443/wss/p2p/" + serverID.String() + "/ws",
	} {
		t.Run(bad, func(t *testing.T) {
			if _, err := strictPublicDialAddr(bad, serverID); err == nil {
				t.Fatal("unpinned dial address accepted")
			}
		})
	}
}

func TestFlyOnlyExactLabDNSAndPinnedPeer(t *testing.T) {
	id, wrongID := randomPeerID(t), randomPeerID(t)
	good := "/dns4/zephyr-v2-lab-20261209.fly.dev/tcp/443/wss/p2p/" + id.String()
	if parsed, err := strictPublicDialAddr(good, id); err != nil || parsed.ID != id {
		t.Fatalf("source-pinned Fly lab hostname refused: %v", err)
	}
	for _, host := range []string{
		"cortex-24b.fly.dev",
		"zephyr-v2-lab-20261209.fly.dev.evil.invalid",
		"zephyr-v2-lab-20261209.evil.fly.dev",
		"zephyr-v2-lab-.fly.dev",
		"zephyr-v2-lab-20261209.FLY.DEV",
	} {
		value := "/dns4/" + host + "/tcp/443/wss/p2p/" + id.String()
		if _, err := strictPublicDialAddr(value, id); err == nil {
			t.Fatalf("untrusted Fly app/domain accepted: %s", host)
		}
	}
	for _, addr := range []string{
		"/dns4/zephyr-v2-lab-20261209.fly.dev/tcp/80/ws/p2p/" + id.String(),
		"/dns4/zephyr-v2-lab-20261209.fly.dev/tcp/443/wss/p2p/" + wrongID.String(),
		"/dns4/zephyr-v2-lab-20261209.fly.dev/tcp/443/wss/p2p/" + id.String() + "/extra",
	} {
		if _, err := strictPublicDialAddr(addr, id); err == nil {
			t.Fatalf("untrusted Fly transport accepted: %s", addr)
		}
	}
}

func TestPublicListenRequiresDedicatedFlyAppAndExplicitOptIn(t *testing.T) {
	const loopback = "/ip4/127.0.0.1/tcp/18891/ws"
	const fly = "/ip4/0.0.0.0/tcp/18891/ws"
	if !validServerListen(loopback) {
		t.Fatal("previous loopback-only behavior removed")
	}
	t.Setenv("FLY_APP_NAME", "zephyr-v2-lab-20261209")
	t.Setenv("ZEPHYR_FLY_LAB_ENABLE", "0")
	if validServerListen(fly) {
		t.Fatal("fly public listener activated without opt-in")
	}
	t.Setenv("ZEPHYR_FLY_LAB_ENABLE", "1")
	if !validServerListen(fly) {
		t.Fatal("explicit dedicated Fly lab refused")
	}
	for _, app := range []string{"cortex-24b", "zephyr-mainnet", "zephyr-v2-lab-", "zephyr-v2-lab-foo.evil"} {
		t.Setenv("FLY_APP_NAME", app)
		if validServerListen(fly) {
			t.Fatalf("unrelated app could bind public lab port: %s", app)
		}
	}
	for _, addr := range []string{"/ip4/0.0.0.0/tcp/18892/ws", "/ip4/0.0.0.0/udp/18891/quic-v1", "/ip4/127.0.0.1/tcp/18892/ws"} {
		if validServerListen(addr) {
			t.Fatalf("arbitrary server listener accepted: %s", addr)
		}
	}
}

func TestReceiptBindsBothAuthenticatedPeerIDsAndRun(t *testing.T) {
	c := sampleChallenge()
	srv, cli, another := randomPeerID(t), randomPeerID(t), randomPeerID(t)
	r := makeReceipt(c, srv, cli)
	if r.Status != "PASS" || r.ClientPeerID != cli.String() || r.ServerPeerID != srv.String() {
		t.Fatal("incorrect authenticated peer IDs in proof")
	}
	if r.NetworkID != networkID().String() || r.NonceSHA256 != digest(c.Nonce) {
		t.Fatal("unbound source or challenge")
	}
	if r.ProofSHA256 == makeReceipt(c, srv, another).ProofSHA256 {
		t.Fatal("client identity not bound to digest")
	}
	if r.ProofSHA256 == makeReceipt(c, another, cli).ProofSHA256 {
		t.Fatal("server identity not bound to digest")
	}
	c.RunID++
	if r.ProofSHA256 == makeReceipt(c, srv, cli).ProofSHA256 {
		t.Fatal("run ID not bound to digest")
	}
}

func TestEvidenceExclusiveWriteAndNoKeyDisclosure(t *testing.T) {
	c := sampleChallenge()
	r := makeReceipt(c, randomPeerID(t), randomPeerID(t))
	path := filepath.Join(t.TempDir(), "receipt.json")
	if err := writeOnce(path, r); err != nil {
		t.Fatal(err)
	}
	if err := writeOnce(path, r); err == nil {
		t.Fatal("evidence overwritten after first authenticated request")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("evidence permissions unsafe: %v", err)
	}
	serialized, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var observed receipt
	if err := json.Unmarshal(serialized, &observed); err != nil || observed != r {
		t.Fatal("noncanonical or corrupted one-time evidence")
	}
}
