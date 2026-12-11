package main

import (
	"bytes"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// TestV3FourRealOSProcessDirectPeerMeshAndOneSIGKILL exercises actual
// FIPS204 identity signatures and DIRECT localhost TCP peer-to-peer dials
// between FOUR independently keyed OS processes. This is a one-host-only
// transport identity research test, NOT multi-host BFT consensus or mainnet.
func TestV3FourRealOSProcessDirectPeerMeshAndOneSIGKILL(t *testing.T) {
	var nodes [4]peerLabIdentity
	var stop [4]func()
	pids := make(map[int]struct{}, len(nodes))
	keys := make(map[string]struct{}, len(nodes))
	roster := make([]pqwire.Validator, len(nodes))
	for i := range nodes {
		nodes[i], stop[i] = startV3PeerChildManaged(t)
		if _, ok := pids[nodes[i].PID]; ok {
			t.Fatal("two V3 peer validators share an operating system process")
		}
		if _, ok := keys[string(nodes[i].PublicKey)]; ok {
			t.Fatal("two independent V3 peer PIDs share an ML-DSA private-key identity")
		}
		pids[nodes[i].PID] = struct{}{}
		keys[string(nodes[i].PublicKey)] = struct{}{}
		roster[i] = pqwire.Validator{
			PublicKey: append([]byte(nil), nodes[i].PublicKey...), Power: 1,
		}
	}
	network, epoch := [32]byte{0x73, 0x34}, uint64(41)
	root, err := pqwire.RosterCommitment(network, epoch, roster)
	if err != nil {
		t.Fatal(err)
	}
	cfg := peerLabConfig{Network: network, Epoch: epoch, Root: root, Roster: roster}
	for _, node := range nodes {
		cfg.PeerAddrs = append(cfg.PeerAddrs, peerLabPinnedEndpoint{
			PublicKey: append([]byte(nil), node.PublicKey...), Addr: node.Addr,
		})
	}
	client := &http.Client{Timeout: 6 * time.Second}
	for _, node := range nodes {
		bootstrap := cfg
		bootstrap.ConfigToken = append([]byte(nil), node.ConfigToken...)
		status, raw := v3PeerPost(t, client, node, "/configure", bootstrap)
		if status != http.StatusOK {
			t.Fatalf("real V3 PID %d refused expected one-time roster: %s", node.PID, raw)
		}
	}
	// All TWELVE directed edges are actual child-originated outbound
	// TCP requests followed by separate real requester/responder ML-DSA
	// signatures, replay journal and exact local nonce verification.
	for i := range nodes {
		for j := range nodes {
			if i == j {
				continue
			}
			status, raw := v3PeerPost(t, client, nodes[i], "/dial", peerLabDirectDial{
				ExpectedResponder: nodes[j].PublicKey,
			})
			if status != http.StatusOK {
				t.Fatalf("V3 4-process direct peer edge %d->%d rejected: %s", i, j, raw)
			}
		}
	}
	// Unknown fields cannot override a pinned key's authorized destination.
	if status, _ := v3PeerPost(t, client, nodes[0], "/dial", struct {
		Addr              string
		ExpectedResponder []byte
	}{
		Addr: nodes[1].Addr, ExpectedResponder: nodes[2].PublicKey,
	}); status == http.StatusOK {
		t.Fatal("caller-supplied URL overrode authorized ML-DSA peer pin")
	}
	// SIGKILL the actual fourth Linux process, and REAP it. Its old
	// endpoint cannot be impersonated by any surviving member.
	deadAddr := nodes[3].Addr
	stop[3]()
	if c, err := net.DialTimeout("tcp", deadAddr, time.Second); err == nil {
		c.Close()
		t.Fatal("SIGKILLed fourth signer still accepted TCP connections")
	}
	// Surviving three distinct PIDs must complete six NEW genuine
	// mutual-identity handshakes, without importing/replaying dead key D.
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			if i == j {
				continue
			}
			status, raw := v3PeerPost(t, client, nodes[i], "/dial", peerLabDirectDial{
				ExpectedResponder: nodes[j].PublicKey,
			})
			if status != http.StatusOK {
				t.Fatalf("surviving peer %d->%d failed post-SIGKILL identity: %s", i, j, raw)
			}
		}
	}
	// No network peer can magically become the killed identity just by
	// supplying its old pinned public key: the live peer must sign as D.
	if status, _ := v3PeerPost(t, client, nodes[0], "/dial", peerLabDirectDial{
		ExpectedResponder: nodes[3].PublicKey,
	}); status == http.StatusOK {
		t.Fatal("surviving key impersonated the SIGKILLed V3 validator identity")
	}
	if bytes.Equal(nodes[0].PublicKey, nodes[3].PublicKey) {
		t.Fatal("independent peer identity changed after signer loss")
	}
	t.Logf("V3 LAB ONLY: %d independent OS PIDs, 12 direct FIPS204 signed TCP handshakes + 6 survivor edges after one real SIGKILL; no cross-host operator independence, BFT or mainnet GO", len(pids))
}
