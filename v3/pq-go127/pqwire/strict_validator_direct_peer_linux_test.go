//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
)

const testStrictPeerMaxFrame = 1 << 20

// Test-only adapter. Operator bootstrap installs all peer destinations,
// transport identities and consensus identities. No public listener.
type testStrictPeer struct {
	ready    testStrictProcessReady
	key      *mldsa.PrivateKey
	listener net.Listener
	pin      ExperimentalGenesisPin
	peers    []testStrictProcessReady
	journal  *ExperimentalPeerResponderMemoryJournal
	finalDir string
}

func newTestStrictPeer(t *testing.T, voter []byte) (*testStrictPeer, error) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	cert, _ := v3HybridTLSLabCert(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", v3HybridTLSServerConfig(cert, tls.X25519MLKEM768))
	if err != nil {
		return nil, err
	}
	finalDir := t.TempDir()
	if err := os.Chmod(finalDir, 0o700); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &testStrictPeer{
		ready: testStrictProcessReady{Key: bytes.Clone(voter), PID: os.Getpid(), Transport: key.PublicKey().Bytes(),
			Addr: listener.Addr().String(), Cert: cert.Certificate[0]},
		key: key, listener: listener, journal: newExperimentalPeerResponderMemoryJournal(4096),
		finalDir: finalDir,
	}, nil
}

func (p *testStrictPeer) configure(init testStrictProcessInit) error {
	if len(init.Peers) != 4 || len(init.History.Validators) != 4 {
		return ErrExperimentalFencing
	}
	keys, addresses := make(map[string]bool), make(map[string]bool)
	for _, v := range init.History.Validators {
		if len(v.PublicKey) != PublicKeySize || keys[string(v.PublicKey)] {
			return ErrExperimentalFencing
		}
		keys[string(v.PublicKey)] = true
	}
	own := false
	for _, peer := range init.Peers {
		if !keys[string(peer.Key)] || len(peer.Transport) != PublicKeySize || keys[string(peer.Transport)] ||
			addresses[peer.Addr] {
			return ErrExperimentalFencing
		}
		host, _, err := net.SplitHostPort(peer.Addr)
		if err != nil || host != "127.0.0.1" {
			return ErrExperimentalFencing
		}
		if _, err := x509.ParseCertificate(peer.Cert); err != nil {
			return ErrExperimentalFencing
		}
		delete(keys, string(peer.Key))
		addresses[peer.Addr] = true
		if bytes.Equal(peer.Key, p.ready.Key) {
			own = peer.Addr == p.ready.Addr && bytes.Equal(peer.Transport, p.ready.Transport) && bytes.Equal(peer.Cert, p.ready.Cert)
		}
	}
	if !own {
		return ErrExperimentalFencing
	}
	// Check transport keys against EVERY voting key, and each other.
	all := make(map[string]bool)
	for _, peer := range init.Peers {
		all[string(peer.Key)] = true
	}
	for _, peer := range init.Peers {
		if all[string(peer.Transport)] {
			return ErrExperimentalFencing
		}
		all[string(peer.Transport)] = true
	}
	p.pin, p.peers = init.Pin, init.Peers
	return nil
}

// Reuse the existing mutually authenticated channel proof implementation,
// but bind a DIFFERENT application domain and both voting identities.
// Floor CAS admission is not valid for this channel.
func testStrictPeerChannel(pin ExperimentalGenesisPin, from, to testStrictProcessReady) (experimentalFloorChannel, error) {
	c, err := newExperimentalFloorChannel(pin, to.Key, from.Transport, to.Transport)
	if err != nil || bytes.Equal(from.Key, to.Key) {
		return experimentalFloorChannel{}, ErrExperimentalFencing
	}
	h := sha256.New()
	h.Write([]byte("zephyr/v3/research/direct-validator-vote/1"))
	h.Write(c.network[:])
	h.Write(from.Key)
	h.Write(to.Key)
	copy(c.network[:], h.Sum(nil))
	c.root, err = RosterCommitment(c.network, 0, c.roster)
	return c, err
}

func testStrictPeerDecode(c *tls.Conn, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(c, testStrictPeerMaxFrame+1))
	if err != nil || len(raw) > testStrictPeerMaxFrame {
		return ErrExperimentalFencing
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return ErrExperimentalFencing
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrExperimentalFencing
	}
	return nil
}

func testStrictPeerWrite(c *tls.Conn, src any) error {
	raw, err := json.Marshal(src)
	if err != nil || len(raw) > testStrictPeerMaxFrame || floorTLSWrite(c, raw) != nil {
		return ErrExperimentalFencing
	}
	return c.CloseWrite()
}

func (p *testStrictPeer) serve(ctx context.Context, execute func(testStrictProcessRequest) testStrictProcessResponse, timers *testStrictTimeoutTimers) {
	// Sequential, bounded single-connection test service. No general
	// concurrent or hostile-network resource management is asserted.
	missedFinal := false
	for {
		raw, err := p.listener.Accept()
		if err != nil {
			return
		}
		func() {
			c := raw.(*tls.Conn)
			defer c.Close()
			done, err := boundFloorTLS(ctx, c)
			if err != nil {
				return
			}
			defer done()
			// Selector is untrusted until the complete proof succeeds.
			// It selects only an installed identity, never an address.
			var selector [1]byte
			if _, err := io.ReadFull(c, selector[:]); err != nil || int(selector[0]) >= len(p.peers) {
				return
			}
			from := p.peers[selector[0]]
			ch, err := testStrictPeerChannel(p.pin, from, p.ready)
			if err != nil || ch.admitServer(c, p.key, p.journal) != nil {
				return
			}
			var req testStrictProcessRequest
			if testStrictPeerDecode(c, &req) != nil {
				return
			}
			if req.ReadFinal {
				_ = testStrictPeerWrite(c, p.readFinal(req))
				return
			}
			if req.RecoverFinal {
				_ = testStrictPeerWrite(c, testStrictProcessResponse{Status: "rejected"})
				return
			}
			// Read-only exact advancement observation is authenticated,
			// and cannot trigger the signing or delivery operation.
			if req.ReadAdvance {
				_ = testStrictPeerWrite(c, execute(req))
				return
			}
			// Authenticated peers may fetch already emitted timeout
			// evidence by target, never arm a timer or request signing.
			if req.ReadTimeout || req.ReadReady {
				if (req.ReadTimeout && req.ReadReady) || req.Timeout || req.CollectTimeout || req.Progress || req.Propose || req.Advance || req.Deliver || req.Collect || req.Certify ||
					req.Phase != 0 || req.QC != nil || len(req.Relay) != 0 || len(req.Timeouts) != 0 {
					_ = testStrictPeerWrite(c, testStrictProcessResponse{Status: "rejected"})
				} else if req.ReadReady {
					_ = testStrictPeerWrite(c, timers.readReady(req.TimeoutTarget))
				} else {
					_ = testStrictPeerWrite(c, timers.read(ctx, req.TimeoutTarget))
				}
				return
			}
			// A delivery must come from the authenticated originator of
			// the certified proposal. The receiver validates the full
			// proof and exact local lock before any durable mutation.
			if req.Deliver {
				if !validTestStrictDeliveryShape(req) ||
					!bytes.Equal(from.Key, req.History.Blocks[len(req.History.Blocks)-1].Proposal.PublicKey) {
					_ = testStrictPeerWrite(c, testStrictProcessResponse{Status: "rejected"})
				} else {
					// Lab fault: discard H2 delivery before mutation
					// at the first installed peer other than the proposer.
					// Its existing precommit lock remains intact.
					if req.Tip.Height == 2 && !missedFinal && p.missFinalDelivery(from.Key) {
						missedFinal = true
						return
					}
					reply := execute(req)
					// Lab fault only: drop H1 network delivery ACK
					// after exact local and external durable readback.
					if reply.Status == "advanced" && req.Tip.Height == 1 {
						return
					}
					_ = testStrictPeerWrite(c, reply)
				}
				return
			}
			// Only the authenticated originator of the proposal may
			// request a phase vote. Runtime independently verifies the
			// actual scheduled proposer, history, execution and QC.
			if req.Propose || req.Advance || req.Collect || req.Timeout || req.CollectTimeout || req.Progress || req.Certify || len(req.Relay) != 0 ||
				(req.Phase != PurposePrevote && req.Phase != PurposePrecommit) ||
				!bytes.Equal(from.Key, req.Proposal.Proposal.PublicKey) {
				_ = testStrictPeerWrite(c, testStrictProcessResponse{Status: "rejected"})
				return
			}
			_ = testStrictPeerWrite(c, execute(req))
		}()
	}
}

func (p *testStrictPeer) send(ctx context.Context, target []byte, req testStrictProcessRequest) testStrictProcessResponse {
	fail := testStrictProcessResponse{Status: "transport-failed"}
	var to testStrictProcessReady
	index := -1
	for i, peer := range p.peers {
		if bytes.Equal(peer.Key, p.ready.Key) {
			index = i
		}
		if bytes.Equal(peer.Key, target) {
			to = peer
		}
	}
	if index < 0 || to.Addr == "" || bytes.Equal(to.Key, p.ready.Key) {
		return fail
	}
	ch, err := testStrictPeerChannel(p.pin, p.ready, to)
	if err != nil {
		return fail
	}
	cert, err := x509.ParseCertificate(to.Cert)
	if err != nil {
		return fail
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		return fail
	}
	d := net.Dialer{Timeout: anchoredFloorHybridTimeout}
	raw, err := d.DialContext(ctx, "tcp", to.Addr)
	if err != nil {
		return fail
	}
	defer raw.Close()
	c := tls.Client(raw, cfg)
	done, err := boundFloorTLS(ctx, c)
	if err != nil {
		return fail
	}
	defer done()
	if floorTLSWrite(c, []byte{byte(index)}) != nil || ch.admitClient(c, p.key) != nil ||
		testStrictPeerWrite(c, req) != nil {
		return fail
	}
	var reply testStrictProcessResponse
	if testStrictPeerDecode(c, &reply) != nil || ctx.Err() != nil {
		return fail
	}
	return reply
}
