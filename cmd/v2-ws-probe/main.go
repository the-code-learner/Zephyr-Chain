// Command v2-ws-probe checks real authenticated libp2p WebSocket
// connectivity across ephemeral lab hosts. It holds NO blockchain keys,
// cannot vote or finalize and must never be treated as a validator.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

const (
	probeKind      = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
	networkDomain  = "zephyr-lab-websocket-cross-vm-only"
	maxProbeBytes  = 1024
	maxProbeWindow = 10 * time.Minute
)

var (
	errInvalidProbe = errors.New("invalid or untrusted lab-only WebSocket probe arguments")
	hex40           = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hex32           = regexp.MustCompile(`^[a-f0-9]{32}$`)
	tunnelAddr      = regexp.MustCompile(`^/dns4/([a-z0-9-]{4,80}\.trycloudflare\.com)/tcp/443/wss/p2p/([^/]+)// Command v2-ws-probe checks real authenticated libp2p WebSocket
// connectivity across ephemeral lab hosts. It holds NO blockchain keys,
// cannot vote or finalize and must never be treated as a validator.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

const (
	probeKind      = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
	networkDomain  = "zephyr-lab-websocket-cross-vm-only"
	maxProbeBytes  = 1024
	maxProbeWindow = 10 * time.Minute
)

var (
	errInvalidProbe = errors.New("invalid or untrusted lab-only WebSocket probe arguments")
	hex40           = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hex32           = regexp.MustCompile(`^[a-f0-9]{32}$`)
	)
	flyAddr         = regexp.MustCompile(`^/dns4/(zephyr-v2-lab-[a-z0-9][a-z0-9-]{0,40}\.fly\.dev)/tcp/443/wss/p2p/([^/]+)// Command v2-ws-probe checks real authenticated libp2p WebSocket
// connectivity across ephemeral lab hosts. It holds NO blockchain keys,
// cannot vote or finalize and must never be treated as a validator.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

const (
	probeKind      = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
	networkDomain  = "zephyr-lab-websocket-cross-vm-only"
	maxProbeBytes  = 1024
	maxProbeWindow = 10 * time.Minute
)

var (
	errInvalidProbe = errors.New("invalid or untrusted lab-only WebSocket probe arguments")
	hex40           = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hex32           = regexp.MustCompile(`^[a-f0-9]{32}$`)
	)
	flyAppName      = regexp.MustCompile(`^zephyr-v2-lab-[a-z0-9][a-z0-9-]{0,40}// Command v2-ws-probe checks real authenticated libp2p WebSocket
// connectivity across ephemeral lab hosts. It holds NO blockchain keys,
// cannot vote or finalize and must never be treated as a validator.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

const (
	probeKind      = "ZEPHYR_V2_LAB_WS_TRANSPORT_V1"
	networkDomain  = "zephyr-lab-websocket-cross-vm-only"
	maxProbeBytes  = 1024
	maxProbeWindow = 10 * time.Minute
)

var (
	errInvalidProbe = errors.New("invalid or untrusted lab-only WebSocket probe arguments")
	hex40           = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hex32           = regexp.MustCompile(`^[a-f0-9]{32}$`)
	)
)

type challenge struct {
	Kind   string `json:"kind"`
	RunSHA string `json:"run_sha"`
	RunID  uint64 `json:"run_id"`
	Nonce  string `json:"nonce"`
}

type receipt struct {
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	Scope        string `json:"scope"`
	RunSHA       string `json:"run_sha"`
	RunID        uint64 `json:"run_id"`
	NetworkID    string `json:"network_id"`
	ServerPeerID string `json:"server_peer_id"`
	ClientPeerID string `json:"client_peer_id"`
	NonceSHA256  string `json:"nonce_sha256"`
	ProofSHA256  string `json:"proof_sha256"`
}

func networkID() types.NetworkID {
	return types.NetworkID(types.HashBytes("network", []byte(networkDomain)))
}

func validateChallenge(c challenge) error {
	if c.Kind != probeKind || !hex40.MatchString(c.RunSHA) || c.RunID == 0 || !hex32.MatchString(c.Nonce) {
		return errInvalidProbe
	}
	return nil
}

func challengeBytes(c challenge) ([]byte, error) {
	if err := validateChallenge(c); err != nil {
		return nil, err
	}
	return json.Marshal(c)
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func makeReceipt(c challenge, serverID, clientID peer.ID) receipt {
	proof := digest(strings.Join([]string{
		"zephyr-live-ws-transport-v1", c.Nonce, c.RunSHA,
		fmt.Sprint(c.RunID), networkID().String(), serverID.String(), clientID.String(),
	}, "\x00"))
	return receipt{
		Kind: probeKind, Status: "PASS",
		Scope:  "authenticated_libp2p_ws_transport_only_no_bft_or_independent_operator",
		RunSHA: c.RunSHA, RunID: c.RunID,
		NetworkID: networkID().String(), ServerPeerID: serverID.String(),
		ClientPeerID: clientID.String(), NonceSHA256: digest(c.Nonce), ProofSHA256: proof,
	}
}

func strictPublicDialAddr(value string, expectedPeer peer.ID) (peer.AddrInfo, error) {
	if expectedPeer == "" || !(tunnelAddr.MatchString(value) || flyAddr.MatchString(value)) {
		return peer.AddrInfo{}, errInvalidProbe
	}
	addr, err := ma.NewMultiaddr(value)
	if err != nil {
		return peer.AddrInfo{}, errInvalidProbe
	}
	info, err := peer.AddrInfoFromP2pAddr(addr)
	if err != nil || info.ID != expectedPeer || len(info.Addrs) != 1 {
		return peer.AddrInfo{}, errInvalidProbe
	}
	return *info, nil
}

func writeOnce(path string, value receipt) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Ext(path) != ".json" {
		return errInvalidProbe
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func validServerListen(addr string) bool {
	if addr == "/ip4/127.0.0.1/tcp/18891/ws" {
		return true
	}
	return addr == "/ip4/0.0.0.0/tcp/18891/ws" &&
		os.Getenv("ZEPHYR_FLY_LAB_ENABLE") == "1" &&
		flyAppName.MatchString(os.Getenv("FLY_APP_NAME"))
}

func server(ctx context.Context, c challenge, evidence, listen string) error {
	if evidence == "" || !validServerListen(listen) {
		return errInvalidProbe
	}
	request, err := challengeBytes(c)
	if err != nil {
		return err
	}
	var node *p2p.Node
	var admission sync.Mutex
	node, err = p2p.New(p2p.Config{
		Network: networkID(), MaxMessageBytes: maxProbeBytes,
		StreamTimeout: 8 * time.Second,
		ListenAddrs:   []string{listen},
		Handlers: p2p.Handlers{Consensus: func(_ context.Context, remote peer.ID, payload []byte) ([]byte, error) {
			if !bytes.Equal(payload, request) || remote == "" {
				return nil, errInvalidProbe
			}
			admission.Lock()
			defer admission.Unlock()
			r := makeReceipt(c, node.ID(), remote)
			if err := writeOnce(evidence, r); err != nil {
				return nil, err
			}
			return json.Marshal(r)
		}},
	})
	if err != nil {
		return err
	}
	defer node.Close()
	addresses := node.Addrs()
	if len(addresses) == 0 {
		return errInvalidProbe
	}
	if listen == "/ip4/127.0.0.1/tcp/18891/ws" {
		if len(addresses) != 1 || addresses[0].String() != listen {
			return errInvalidProbe
		}
	} else {
		for _, addr := range addresses {
			if !strings.HasSuffix(addr.String(), "/tcp/18891/ws") {
				return errInvalidProbe
			}
		}
	}
	boot := struct {
		Kind         string `json:"kind"`
		RunSHA       string `json:"run_sha"`
		RunID        uint64 `json:"run_id"`
		ServerPeerID string `json:"server_peer_id"`
		NetworkID    string `json:"network_id"`
		Listen       string `json:"listen"`
	}{probeKind, c.RunSHA, c.RunID, node.ID().String(), networkID().String(), addresses[0].String()}
	raw, _ := json.Marshal(boot)
	fmt.Println("ZEPHYR_LAB_WS_SERVER_READY_JSON=" + string(raw))
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	// Keep the socket alive briefly after the receipt is durably written so
	// the peer can read the reply. Never accept another successful receipt.
	acceptedAt := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := os.Stat(evidence); err == nil {
				if acceptedAt.IsZero() {
					acceptedAt = time.Now()
				} else if time.Since(acceptedAt) >= 3*time.Second {
					return nil
				}
			}
		}
	}
}

func client(ctx context.Context, c challenge, dialAddr string, expectedPeer peer.ID) error {
	remote, err := strictPublicDialAddr(dialAddr, expectedPeer)
	if err != nil {
		return err
	}
	payload, err := challengeBytes(c)
	if err != nil {
		return err
	}
	node, err := p2p.New(p2p.Config{
		Network: networkID(), MaxMessageBytes: maxProbeBytes,
		StreamTimeout: 12 * time.Second,
		ListenAddrs:   []string{"/ip4/127.0.0.1/tcp/0/ws"},
	})
	if err != nil {
		return err
	}
	defer node.Close()
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	if err := node.Connect(ctx, remote); err != nil {
		return err
	}
	answer, err := node.SendConsensus(ctx, remote.ID, payload)
	if err != nil {
		return err
	}
	var got receipt
	if err := json.Unmarshal(answer, &got); err != nil {
		return err
	}
	expected := makeReceipt(c, remote.ID, node.ID())
	if got != expected {
		return errInvalidProbe
	}
	raw, _ := json.Marshal(got)
	fmt.Println("ZEPHYR_LAB_WS_CLIENT_RECEIPT_JSON=" + string(raw))
	return nil
}

func run(args []string) error {
	flags := flag.NewFlagSet("v2-ws-probe", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	role := flags.String("role", "", "server or client")
	sha := flags.String("run-sha", "", "source-pinned GitHub Actions commit")
	runID := flags.Uint64("run-id", 0, "source-pinned GitHub Actions run")
	nonce := flags.String("nonce", "", "ephemeral public challenge")
	evidence := flags.String("evidence", "", "server-only absolute JSON receipt location")
	dial := flags.String("dial", "", "client-only exact pinned trycloudflare.com or zephyr-v2-lab-*.fly.dev WSS PeerID")
	listen := flags.String("listen", "/ip4/127.0.0.1/tcp/18891/ws", "server-only: loopback or guarded Fly.io port 18891")
	expected := flags.String("expected-peer-id", "", "client-only pinned server libp2p PeerID")
	ack := flags.Bool("acknowledge-lab-only", false, "required; cannot run on mainnet")
	if err := flags.Parse(args); err != nil || !*ack || flags.NArg() != 0 {
		return errInvalidProbe
	}
	c := challenge{Kind: probeKind, RunSHA: *sha, RunID: *runID, Nonce: *nonce}
	if err := validateChallenge(c); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch *role {
	case "server":
		if *dial != "" || *expected != "" {
			return errInvalidProbe
		}
		ctx, cancel := context.WithTimeout(ctx, maxProbeWindow)
		defer cancel()
		return server(ctx, c, *evidence, *listen)
	case "client":
		if *evidence != "" || *expected == "" || *dial == "" || *listen != "/ip4/127.0.0.1/tcp/18891/ws" {
			return errInvalidProbe
		}
		id, err := peer.Decode(*expected)
		if err != nil {
			return errInvalidProbe
		}
		return client(ctx, c, *dial, id)
	default:
		return errInvalidProbe
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "V2 websocket transport lab refused:", err)
		os.Exit(1)
	}
}
