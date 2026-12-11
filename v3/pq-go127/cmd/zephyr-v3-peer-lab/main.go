// zephyr-v3-peer-lab is a disposable local-only FIPS204 identity-wire lab.
// It is NOT production, TLS, a deployed P2P service or a BFT node.
package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

var errUnsafePeerLab = errors.New("V3 disposable peer identity lab refused unsafe request")

const peerLabMaxRequestBytes = 256 << 10

type peerLabIdentity struct {
	Addr        string
	PID         int
	PublicKey   []byte
	ConfigToken []byte `json:"config_token,omitempty"` // Sent via child STDOUT, NEVER the HTTP /identity endpoint.
	Production  bool
}

type peerLabConfig struct {
	Network     [32]byte
	Epoch       uint64
	Root        [32]byte
	Roster      []pqwire.Validator
	PeerAddrs   []peerLabPinnedEndpoint
	ConfigToken []byte // Lab parent's per-child one-time bearer, NOT a production trust store.
}

type peerLabPinnedEndpoint struct {
	PublicKey []byte
	Addr      string
}

type peerLabWire struct {
	Wire []byte
}

type peerLabChallenge struct {
	ExpectedResponder []byte
}

// Direct TCP destinations are NEVER accepted from an HTTP /dial caller.
// Only a previously pinned, exact ML-DSA key can select an installed
// endpoint. The caller cannot provide an address or URL.
type peerLabDirectDial struct {
	ExpectedResponder []byte
}

type peerLabAccepted struct {
	Accepted   bool
	Production bool
}

type peerLabNode struct {
	mu              sync.Mutex
	key             *mldsa.PrivateKey
	configToken     [32]byte
	ownAddr         string
	peerAddrs       map[string]string
	pins            peerLabConfig
	configured      bool
	cache           *pqwire.ExperimentalPeerSessionCache
	responder       *pqwire.ExperimentalPeerResponderMemoryJournal
	pending         bool
	dialing         bool
	pendingExpected []byte
	pendingWire     []byte // exact ONLY ACTIVE locally signed ZPH3, not any cache entry
}

func newPeerLabNode() (*peerLabNode, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, errUnsafePeerLab
	}
	n := &peerLabNode{
		key: key, cache: pqwire.NewExperimentalPeerSessionCache(),
		responder: pqwire.NewExperimentalPeerResponderMemoryJournal(),
	}
	if _, err := rand.Read(n.configToken[:]); err != nil {
		return nil, errUnsafePeerLab
	}
	return n, nil
}

func peerLabParse(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Method != http.MethodPost || r.Body == nil {
		return errUnsafePeerLab
	}
	r.Body = http.MaxBytesReader(w, r.Body, peerLabMaxRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errUnsafePeerLab
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errUnsafePeerLab
	}
	return nil
}

func peerLabRefuse(w http.ResponseWriter) {
	http.Error(w, "experimental V3-only peer identity refused; mainnet NO-GO", http.StatusConflict)
}

func peerLabReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func labMember(roster []pqwire.Validator, pub []byte) bool {
	for _, validator := range roster {
		if bytes.Equal(validator.PublicKey, pub) {
			return true
		}
	}
	return false
}

// validatePeerLabPinnedEndpoints refuses a destination that was not
// preprovisioned against an exact enrolled ML-DSA key. Only canonical
// numeric loopback TCP addresses are accepted. This one-host test
// bootstrap is NOT an independent authenticated genesis.
func validatePeerLabPinnedEndpoints(
	c peerLabConfig, ownKey []byte, ownAddr string,
) (map[string]string, error) {
	if len(c.PeerAddrs) != len(c.Roster) {
		return nil, errUnsafePeerLab
	}
	endpoints := make(map[string]string, len(c.PeerAddrs))
	usedAddresses := make(map[string]struct{}, len(c.PeerAddrs))
	for _, e := range c.PeerAddrs {
		if !labMember(c.Roster, e.PublicKey) || len(e.PublicKey) != pqwire.PublicKeySize {
			return nil, errUnsafePeerLab
		}
		host, portText, err := net.SplitHostPort(e.Addr)
		ip := net.ParseIP(host)
		port, portErr := strconv.Atoi(portText)
		if err != nil || portErr != nil || ip == nil || !ip.IsLoopback() ||
			port < 1 || port > 65535 ||
			e.Addr != net.JoinHostPort(ip.String(), strconv.Itoa(port)) {
			return nil, errUnsafePeerLab
		}
		key := string(e.PublicKey)
		if _, ok := endpoints[key]; ok {
			return nil, errUnsafePeerLab
		}
		if _, ok := usedAddresses[e.Addr]; ok {
			return nil, errUnsafePeerLab
		}
		endpoints[key] = e.Addr
		usedAddresses[e.Addr] = struct{}{}
	}
	if endpoints[string(ownKey)] != ownAddr {
		return nil, errUnsafePeerLab
	}
	return endpoints, nil
}

// The locally installed pins come from a SINGLE UNTRUSTED TEST COORDINATOR.
// Production must instead authenticate immutable genesis and roster ancestry.
func (n *peerLabNode) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			peerLabRefuse(w)
			return
		}
		peerLabReply(w, peerLabIdentity{PID: os.Getpid(), PublicKey: n.key.PublicKey().Bytes(), Production: false})
	})
	mux.HandleFunc("/configure", func(w http.ResponseWriter, r *http.Request) {
		var c peerLabConfig
		if peerLabParse(w, r, &c) != nil {
			peerLabRefuse(w)
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.configured || c.Network == ([32]byte{}) || c.Root == ([32]byte{}) ||
			len(c.ConfigToken) != len(n.configToken) ||
			subtle.ConstantTimeCompare(c.ConfigToken, n.configToken[:]) != 1 {
			peerLabRefuse(w)
			return
		}
		root, err := pqwire.RosterCommitment(c.Network, c.Epoch, c.Roster)
		if err != nil || root != c.Root || !labMember(c.Roster, n.key.PublicKey().Bytes()) {
			peerLabRefuse(w)
			return
		}
		endpoints, err := validatePeerLabPinnedEndpoints(
			c, n.key.PublicKey().Bytes(), n.ownAddr,
		)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		for i := range c.Roster {
			c.Roster[i].PublicKey = append([]byte(nil), c.Roster[i].PublicKey...)
		}
		c.ConfigToken = nil
		n.pins = c
		n.peerAddrs = endpoints
		clear(n.configToken[:]) // Cannot replay the privileged local bootstrap token.
		n.configured = true     // No rollback, reconfigure or peer-pinned trust at runtime.
		peerLabReply(w, peerLabAccepted{Accepted: true, Production: false})
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		var input peerLabChallenge
		if peerLabParse(w, r, &input) != nil {
			peerLabRefuse(w)
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if !n.configured || n.pending || !labMember(n.pins.Roster, input.ExpectedResponder) ||
			bytes.Equal(input.ExpectedResponder, n.key.PublicKey().Bytes()) {
			peerLabRefuse(w)
			return
		}
		req, err := n.cache.IssueExperimentalPeerChallenge(
			n.key, n.pins.Network, n.pins.Epoch, n.pins.Root,
			n.pins.Roster, input.ExpectedResponder, time.Minute,
		)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		wire, err := req.MarshalBinary()
		if err != nil {
			peerLabRefuse(w)
			return
		}
		n.pending = true
		n.pendingExpected = append([]byte(nil), input.ExpectedResponder...)
		n.pendingWire = append([]byte(nil), wire...)
		peerLabReply(w, peerLabWire{Wire: wire})
	})
	// Unlike the coordinator-relayed /challenge and /answer test, /dial
	// makes THIS peer OS process open an outbound real TCP connection to
	// the named loopback peer and independently verify the signed answer.
	// Transport is PLAINTEXT lab-only; signature verification does not
	// protect traffic confidentiality or bind a TLS exporter.
	mux.HandleFunc("/dial", func(w http.ResponseWriter, r *http.Request) {
		var input peerLabDirectDial
		if peerLabParse(w, r, &input) != nil {
			peerLabRefuse(w)
			return
		}
		n.mu.Lock()
		targetAddr, pinned := n.peerAddrs[string(input.ExpectedResponder)]
		if !n.configured || n.pending || n.dialing || !pinned ||
			!labMember(n.pins.Roster, input.ExpectedResponder) ||
			bytes.Equal(input.ExpectedResponder, n.key.PublicKey().Bytes()) {
			n.mu.Unlock()
			peerLabRefuse(w)
			return
		}
		req, err := n.cache.IssueExperimentalPeerChallenge(
			n.key, n.pins.Network, n.pins.Epoch, n.pins.Root,
			n.pins.Roster, input.ExpectedResponder, time.Minute,
		)
		if err != nil {
			n.mu.Unlock()
			peerLabRefuse(w)
			return
		}
		wire, err := req.MarshalBinary()
		if err != nil {
			n.mu.Unlock()
			peerLabRefuse(w)
			return
		}
		n.pending = true
		n.dialing = true
		n.pendingExpected = append([]byte(nil), input.ExpectedResponder...)
		n.pendingWire = append([]byte(nil), wire...)
		n.mu.Unlock()
		// ALL uncertain network, parse or signing outcomes burn local
		// challenge ownership. Never silently retry a signed nonce.
		defer func() {
			n.mu.Lock()
			n.pending, n.dialing = false, false
			n.pendingExpected = nil
			n.pendingWire = nil
			n.mu.Unlock()
		}()
		body, err := json.Marshal(peerLabWire{Wire: wire})
		if err != nil {
			peerLabRefuse(w)
			return
		}
		outbound, err := http.NewRequestWithContext(
			r.Context(), http.MethodPost, "http://"+targetAddr+"/answer",
			bytes.NewReader(body),
		)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		outbound.Header.Set("Content-Type", "application/json")
		// Defense in depth: no proxy, redirect, alternate hostname, DNS
		// lookup or second destination can leave the exact pre-pinned
		// numeric loopback endpoint, even if a peer returns a 3xx.
		transport := &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != targetAddr {
					return nil, errUnsafePeerLab
				}
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", targetAddr)
			},
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{
			Timeout: 5 * time.Second, Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		response, err := client.Do(outbound)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			peerLabRefuse(w)
			return
		}
		limited, err := io.ReadAll(io.LimitReader(response.Body, peerLabMaxRequestBytes+1))
		if err != nil || len(limited) > peerLabMaxRequestBytes {
			peerLabRefuse(w)
			return
		}
		var payload peerLabWire
		if json.Unmarshal(limited, &payload) != nil {
			peerLabRefuse(w)
			return
		}
		answer, err := pqwire.ParseExperimentalPeerAnswer(payload.Wire)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		n.mu.Lock()
		// Expected peer comes exclusively from our issued local request
		// and saved network/roster pins, never from untrusted answer JSON.
		returnedRequest, marshalErr := answer.Request.MarshalBinary()
		valid := marshalErr == nil && bytes.Equal(returnedRequest, n.pendingWire) &&
			n.pending && n.dialing &&
			bytes.Equal(n.pendingExpected, input.ExpectedResponder) &&
			n.cache.VerifyAndConsumeExperimentalPeerAnswer(
				answer, n.pins.Network, n.pins.Epoch, n.pins.Root,
				n.pins.Roster, n.pendingExpected,
			) == nil
		n.mu.Unlock()
		if !valid {
			peerLabRefuse(w)
			return
		}
		peerLabReply(w, peerLabAccepted{Accepted: true, Production: false})
	})
	mux.HandleFunc("/answer", func(w http.ResponseWriter, r *http.Request) {
		var input peerLabWire
		if peerLabParse(w, r, &input) != nil {
			peerLabRefuse(w)
			return
		}
		request, err := pqwire.ParseExperimentalPeerRequest(input.Wire)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if !n.configured {
			peerLabRefuse(w)
			return
		}
		// The signer NEVER takes network/epoch/root from client-supplied JSON.
		// Reservation is atomic and must succeed BEFORE the ML-DSA signature.
		answer, err := pqwire.SignExperimentalPeerAnswerReserved(
			n.responder, n.key, request, n.pins.Network, n.pins.Epoch,
			n.pins.Root, n.pins.Roster,
		)
		if err != nil {
			peerLabRefuse(w)
			return
		}
		wire, err := answer.MarshalBinary()
		if err != nil {
			peerLabRefuse(w)
			return
		}
		peerLabReply(w, peerLabWire{Wire: wire})
	})
	mux.HandleFunc("/consume", func(w http.ResponseWriter, r *http.Request) {
		var input peerLabWire
		if peerLabParse(w, r, &input) != nil {
			peerLabRefuse(w)
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if !n.configured || !n.pending || n.dialing {
			peerLabRefuse(w)
			return
		}
		expected := append([]byte(nil), n.pendingExpected...)
		activeWire := append([]byte(nil), n.pendingWire...)
		n.pending = false // Burn even if response decoding or verifying fails.
		n.pendingExpected = nil
		n.pendingWire = nil
		answer, err := pqwire.ParseExperimentalPeerAnswer(input.Wire)
		var signedRequest []byte
		if err == nil {
			signedRequest, err = answer.Request.MarshalBinary()
		}
		// The cache can still contain older locally issued signed requests:
		// accept ONLY the exact currently active one, never an old nonce
		// with the same otherwise-authorized responder key.
		if err != nil || !bytes.Equal(signedRequest, activeWire) ||
			n.cache.VerifyAndConsumeExperimentalPeerAnswer(
				answer, n.pins.Network, n.pins.Epoch, n.pins.Root,
				n.pins.Roster, expected,
			) != nil {
			peerLabRefuse(w)
			return
		}
		peerLabReply(w, peerLabAccepted{Accepted: true, Production: false})
	})
	return mux
}

// servePeerLab refuses non-loopback, Unix socket or public network endpoints.
// The HTTP channel is deliberately PLAINTEXT inside one CI VM: never WAN.
func servePeerLab(l net.Listener, ready io.Writer) error {
	tcp, ok := l.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return errUnsafePeerLab
	}
	n, err := newPeerLabNode()
	if err != nil {
		return err
	}
	n.ownAddr = l.Addr().String()
	s := &http.Server{
		Handler: n.routes(), ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 7 * time.Second, WriteTimeout: 7 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	if err := json.NewEncoder(ready).Encode(peerLabIdentity{
		Addr: l.Addr().String(), PID: os.Getpid(),
		PublicKey:   n.key.PublicKey().Bytes(),
		ConfigToken: append([]byte(nil), n.configToken[:]...), Production: false,
	}); err != nil {
		return err
	}
	return s.Serve(l)
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "-ephemeral-loopback-only" {
		fmt.Fprintln(os.Stderr, "V3-only experimental loopback peer lab; mainnet NO-GO")
		os.Exit(2)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot create loopback-only V3 lab transport")
		os.Exit(2)
	}
	defer l.Close()
	if err := servePeerLab(l, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "V3 peer lab refused or closed")
		os.Exit(2)
	}
}
