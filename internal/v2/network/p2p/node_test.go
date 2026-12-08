package p2p

import (
	"bytes"
	"errors"
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

func TestQUICNodesUseNetworkScopedProtocolsAndBoundedFrames(t *testing.T) {
	networkID := types.NetworkID(types.HashBytes("network", []byte("p2p-test")))
	server, err := New(Config{
		Network:     networkID,
		ListenAddrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Handlers: Handlers{Transaction: func(_ context.Context, _ peer.ID, payload []byte) ([]byte, error) {
			return append([]byte("ok:"), payload...), nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := New(Config{Network: networkID, ListenAddrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx, server.AddrInfo()); err != nil {
		t.Fatal(err)
	}
	got, err := client.SendTransaction(ctx, server.ID(), []byte("tx"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("ok:tx")) {
		t.Fatalf("unexpected response %q", got)
	}
	if client.TransactionProtocol() == client.ConsensusProtocol() {
		t.Fatal("protocol roles not separated")
	}
}

// TCP is an intentionally explicit LAB transport option for public TCP
// forwarding (e.g. a future Modal tunnel). This does not claim that public
// Kaggle/GitHub runners accept inbound TCP, or that a third-party relay is
// authenticated as a validator. Network scopes and pinned PeerIDs still apply.
func TestTCPNodesCommunicateOverExplicitLoopbackTransport(t *testing.T) {
	networkID := types.NetworkID(types.HashBytes("network", []byte("zephyr-cross-provider-tcp-lab")))
	server, err := New(Config{
		Network:     networkID,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Handlers: Handlers{Consensus: func(_ context.Context, id peer.ID, payload []byte) ([]byte, error) {
			if id == "" || !bytes.Equal(payload, []byte("bounded-lab-message")) {
				return nil, ErrConfig
			}
			return []byte("verified-tcp-reply"), nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := New(Config{
		Network: networkID, ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := client.Connect(ctx, server.AddrInfo()); err != nil {
		t.Fatal(err)
	}
	if server.ID() == client.ID() {
		t.Fatal("distinct peer processes must not share identity")
	}
	got, err := client.SendConsensus(ctx, server.ID(), []byte("bounded-lab-message"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("verified-tcp-reply")) {
		t.Fatalf("unexpected TCP consensus reply %q", got)
	}
}


// A Cloudflare Quick Tunnel forwards HTTP/WebSocket upgrades but not raw
// libp2p TCP or QUIC packets. These are LOCAL websocket transport regressions,
// not evidence of an actual Cloudflare gateway or cross-provider peers.
// The libp2p handshake must still authenticate the expected PeerID and
// the application protocol remains scoped to the pinned NetworkID.
func TestWebSocketNodesNetworkScopedAndPeerIDPinned(t *testing.T) {
    networkID := types.NetworkID(types.HashBytes("network", []byte("zephyr-websocket-proxy-lab")))
    differentNetwork := types.NetworkID(types.HashBytes("network", []byte("zephyr-websocket-wrong-network")))
    server, err := New(Config{
        Network: networkID,
        ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"},
        MaxMessageBytes: 512,
        Handlers: Handlers{Consensus: func(_ context.Context, id peer.ID, payload []byte) ([]byte, error) {
            if id == "" || !bytes.Equal(payload, []byte("ws-protocol-probe")) {
                return nil, ErrConfig
            }
            return []byte("authenticated-ws-peer"), nil
        }},
    })
    if err != nil {
        t.Fatal(err)
    }
    defer server.Close()
    addresses := server.Addrs()
    if len(addresses) == 0 {
        t.Fatal("websocket listener has no address")
    }
    for _, address := range addresses {
        if !bytes.Contains([]byte(address.String()), []byte("/ws")) {
            t.Fatalf("unexpected non-websocket address %s", address)
        }
    }
    client, err := New(Config{
        Network: networkID,
        ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"},
        MaxMessageBytes: 512,
    })
    if err != nil {
        t.Fatal(err)
    }
    defer client.Close()
    ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
    defer cancel()
    if err := client.Connect(ctx, server.AddrInfo()); err != nil {
        t.Fatal(err)
    }
    reply, err := client.SendConsensus(ctx, server.ID(), []byte("ws-protocol-probe"))
    if err != nil || !bytes.Equal(reply, []byte("authenticated-ws-peer")) {
        t.Fatalf("websocket identity-scoped exchange failed: reply=%q err=%v", reply, err)
    }
    if _, err := client.SendConsensus(ctx, server.ID(), bytes.Repeat([]byte{0xab}, 513)); !errors.Is(err, ErrFrameTooLarge) {
        t.Fatalf("unbounded websocket message accepted: %v", err)
    }
    outsider, err := New(Config{
        Network: differentNetwork,
        ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"},
        StreamTimeout: 2 * time.Second,
    })
    if err != nil {
        t.Fatal(err)
    }
    defer outsider.Close()
    if err := outsider.Connect(ctx, server.AddrInfo()); err != nil {
        t.Fatal(err)
    }
    if _, err := outsider.SendConsensus(ctx, server.ID(), []byte("ws-protocol-probe")); err == nil {
        t.Fatal("wrong NetworkID negotiated a valid consensus protocol")
    }
    // A libp2p connection to the same listening address under an incorrect
    // claimed PeerID must fail the authenticated transport handshake.
    ctxWrong, cancelWrong := context.WithTimeout(context.Background(), 2*time.Second)
    defer cancelWrong()
    if err := outsider.Connect(ctxWrong, peer.AddrInfo{ID: client.ID(), Addrs: server.Addrs()}); err == nil {
        t.Fatal("incorrect pinned PeerID accepted as target websocket host")
    }
}
