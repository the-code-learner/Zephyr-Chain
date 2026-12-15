//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"time"
)

const anchoredFloorHybridTimeout = 12 * time.Second

// One independently installed namespace and two purpose-separated
// transport identities. Neither transport identity may be the validator
// signing key. The server must trust the client to authorize CAS; this
// transport does not itself verify consensus transitions.
type experimentalFloorChannel struct {
	pin     ExperimentalGenesisPin
	key     []byte
	client  []byte
	server  []byte
	network [32]byte
	root    [32]byte
	roster  []Validator
}

func newExperimentalFloorChannel(pin ExperimentalGenesisPin, key, client, server []byte) (experimentalFloorChannel, error) {
	fail := func() (experimentalFloorChannel, error) { return experimentalFloorChannel{}, ErrExperimentalFencing }
	if len(key) != PublicKeySize || len(client) != PublicKeySize || len(server) != PublicKeySize ||
		bytes.Equal(key, client) || bytes.Equal(key, server) || bytes.Equal(client, server) {
		return fail()
	}
	c := experimentalFloorChannel{pin: pin, key: bytes.Clone(key), client: bytes.Clone(client), server: bytes.Clone(server)}
	h := sha256.New()
	h.Write([]byte("zephyr/v3/research/floor-channel/1"))
	for _, p := range [][32]byte{pin.ChainID, pin.Network, pin.ManifestCommitment, pin.AuthorityCouncilRoot, pin.ReleaseDigest, pin.ProtocolPolicyDigest} {
		if p == ([32]byte{}) {
			return fail()
		}
		h.Write(p[:])
	}
	h.Write(c.key)
	h.Write(c.client)
	h.Write(c.server)
	copy(c.network[:], h.Sum(nil))
	c.roster = []Validator{{PublicKey: c.client, Power: 1}, {PublicKey: c.server, Power: 1}}
	var err error
	c.root, err = RosterCommitment(c.network, 0, c.roster)
	if err != nil {
		return fail()
	}
	return c, nil
}

func boundFloorTLS(ctx context.Context, c *tls.Conn) (func(), error) {
	if ctx == nil || ctx.Err() != nil || c == nil {
		return nil, ErrExperimentalFencing
	}
	deadline := time.Now().Add(anchoredFloorHybridTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if c.SetDeadline(deadline) != nil {
		return nil, ErrExperimentalFencing
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	if c.HandshakeContext(ctx) != nil {
		stop()
		return nil, ErrExperimentalFencing
	}
	return func() { stop() }, nil
}

func floorTLSWrite(c *tls.Conn, raw []byte) error {
	n, err := c.Write(raw)
	if err != nil || n != len(raw) {
		return ErrExperimentalFencing
	}
	return nil
}

// Authenticate before reading any application request. Reuse the
// existing one-use ZPH3/ZPA3 and exporter-bound role proofs. The
// independently pinned namespace is included in their network domain.
func (p experimentalFloorChannel) admitServer(c *tls.Conn, key *mldsa.PrivateKey, journal *ExperimentalPeerResponderMemoryJournal) error {
	if key == nil || journal == nil || !bytes.Equal(key.PublicKey().Bytes(), p.server) {
		return ErrExperimentalFencing
	}
	if _, err := ExperimentalV3HybridTLSExporter(c.ConnectionState()); err != nil {
		return ErrExperimentalFencing
	}
	raw := make([]byte, ExperimentalPeerRequestSize)
	if _, err := io.ReadFull(c, raw); err != nil {
		return ErrExperimentalFencing
	}
	req, err := ParseExperimentalPeerRequest(raw)
	if err != nil || !bytes.Equal(req.RequesterKey, p.client) {
		return ErrExperimentalFencing
	}
	answer, err := SignExperimentalPeerAnswerReserved(journal, key, req, p.network, 0, p.root, p.roster)
	if err != nil {
		return ErrExperimentalFencing
	}
	proofB, err := SignExperimentalPeerChannelOnHybridTLSServer(c, key, req, answer, p.network, 0, p.root, p.roster, p.server)
	if err != nil {
		return ErrExperimentalFencing
	}
	wire, err := answer.MarshalBinary()
	if err != nil || floorTLSWrite(c, append(wire, proofB.Signature...)) != nil {
		return ErrExperimentalFencing
	}
	sig := make([]byte, SignatureSize)
	if _, err := io.ReadFull(c, sig); err != nil {
		return ErrExperimentalFencing
	}
	proofA := ExperimentalPeerChannelAttestation{Role: ExperimentalPeerChannelRequester, Signature: sig}
	if VerifyPinnedExperimentalPeerChannelOnHybridTLSServer(c, req, answer, p.network, 0, p.root, p.roster, p.server, proofA, proofB) != nil {
		return ErrExperimentalFencing
	}
	return floorTLSWrite(c, []byte{0xf1})
}

func (p experimentalFloorChannel) admitClient(c *tls.Conn, key *mldsa.PrivateKey) error {
	if key == nil || !bytes.Equal(key.PublicKey().Bytes(), p.client) ||
		ValidateExperimentalV3HybridTLSClientSession(c.ConnectionState()) != nil {
		return ErrExperimentalFencing
	}
	cache := NewExperimentalPeerSessionCache()
	req, err := cache.IssueExperimentalPeerChallenge(key, p.network, 0, p.root, p.roster, p.server, time.Minute)
	if err != nil {
		return ErrExperimentalFencing
	}
	wire, err := req.MarshalBinary()
	if err != nil || floorTLSWrite(c, wire) != nil {
		return ErrExperimentalFencing
	}
	raw := make([]byte, ExperimentalPeerAnswerSize+SignatureSize)
	if _, err := io.ReadFull(c, raw); err != nil {
		return ErrExperimentalFencing
	}
	answer, err := ParseExperimentalPeerAnswer(raw[:ExperimentalPeerAnswerSize])
	if err != nil || cache.VerifyAndConsumeExperimentalPeerAnswer(answer, p.network, 0, p.root, p.roster, p.server) != nil {
		return ErrExperimentalFencing
	}
	proofB := ExperimentalPeerChannelAttestation{Role: ExperimentalPeerChannelResponder, Signature: raw[ExperimentalPeerAnswerSize:]}
	proofA, err := SignExperimentalPeerChannelOnVerifiedTLSClient(c, key, req, answer, p.network, 0, p.root, p.roster, p.server)
	if err != nil || VerifyPinnedExperimentalPeerChannelOnVerifiedTLSClient(c, req, answer, p.network, 0, p.root, p.roster, p.server, proofA, proofB) != nil ||
		floorTLSWrite(c, proofA.Signature) != nil {
		return ErrExperimentalFencing
	}
	var ack [1]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil || ack[0] != 0xf1 {
		return ErrExperimentalFencing
	}
	return nil
}

// ServeExperimentalAnchoredFloorTLSConn handles one authorized request
// on an operator-supplied TLS connection. No listener or enrollment is
// opened here. The responder journal must be shared by all connections.
func ServeExperimentalAnchoredFloorTLSConn(ctx context.Context, c *tls.Conn, store *ExperimentalLocalAnchoredFloorStore, pin ExperimentalGenesisPin, validatorKey, clientKey []byte, serverKey *mldsa.PrivateKey, journal *ExperimentalPeerResponderMemoryJournal) error {
	if c == nil {
		return ErrExperimentalFencing
	}
	defer c.Close()
	if serverKey == nil || store == nil {
		return ErrExperimentalFencing
	}
	p, err := newExperimentalFloorChannel(pin, validatorKey, clientKey, serverKey.PublicKey().Bytes())
	if err != nil {
		return ErrExperimentalFencing
	}
	done, err := boundFloorTLS(ctx, c)
	if err != nil {
		return err
	}
	defer done()
	if p.admitServer(c, serverKey, journal) != nil {
		return ErrExperimentalFencing
	}
	raw, err := io.ReadAll(io.LimitReader(c, 5+2*anchoredValidatorWireSize+1))
	if err != nil || ctx.Err() != nil {
		return ErrExperimentalFencing
	}
	reply, err := applyAnchoredFloorRequest(ctx, store, pin, p.key, raw)
	if err != nil || ctx.Err() != nil || floorTLSWrite(c, reply) != nil {
		return ErrExperimentalFencing
	}
	return c.CloseWrite()
}

// ExperimentalHybridAnchoredFloorStore is a research-only remote
// floor client. The exact address, DNS name, trust pool and ML-DSA
// roles are installed out of band. No peer can select a destination.
// Each operation uses a new mutually authenticated TLS1.3 hybrid
// session; no retry or fallback. A transport error may be ambiguous.
type ExperimentalHybridAnchoredFloorStore struct {
	addr string
	cfg  *tls.Config
	p    experimentalFloorChannel
	key  *mldsa.PrivateKey
}

func NewExperimentalHybridAnchoredFloorStore(addr, hostname string, roots *x509.CertPool, pin ExperimentalGenesisPin, validatorKey []byte, clientKey *mldsa.PrivateKey, serverKey []byte) (*ExperimentalHybridAnchoredFloorStore, error) {
	if clientKey == nil || addr == "" {
		return nil, ErrExperimentalFencing
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, ErrExperimentalFencing
	}
	p, err := newExperimentalFloorChannel(pin, validatorKey, clientKey.PublicKey().Bytes(), serverKey)
	if err != nil {
		return nil, err
	}
	cfg, err := NewExperimentalV3HybridTLSClientConfig(hostname, roots)
	if err != nil {
		return nil, ErrExperimentalFencing
	}
	return &ExperimentalHybridAnchoredFloorStore{addr: addr, cfg: cfg, p: p, key: clientKey}, nil
}

func (s *ExperimentalHybridAnchoredFloorStore) exchange(ctx context.Context, pin ExperimentalGenesisPin, key, request []byte, op byte, replySize int) ([]byte, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || pin != s.p.pin || !bytes.Equal(key, s.p.key) {
		return nil, ErrExperimentalFencing
	}
	d := net.Dialer{Timeout: anchoredFloorHybridTimeout}
	conn, err := d.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, ErrExperimentalFencing
	}
	defer conn.Close()
	c := tls.Client(conn, s.cfg.Clone())
	done, err := boundFloorTLS(ctx, c)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.p.admitClient(c, s.key) != nil || floorTLSWrite(c, request) != nil || c.CloseWrite() != nil {
		return nil, ErrExperimentalFencing
	}
	reply, err := io.ReadAll(io.LimitReader(c, int64(replySize+1)))
	if err != nil || ctx.Err() != nil || len(reply) != replySize ||
		!bytes.Equal(reply[:4], []byte("ZSR3")) || reply[4] != op {
		return nil, ErrExperimentalFencing
	}
	return reply[5:], nil
}

func (s *ExperimentalHybridAnchoredFloorStore) Load(ctx context.Context, pin ExperimentalGenesisPin, key []byte) ([]byte, error) {
	raw, err := s.exchange(ctx, pin, key, []byte("ZSF3\x01"), 1, 5+anchoredValidatorWireSize)
	if err != nil {
		return nil, err
	}
	r, err := ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil || r.GenesisPin != pin || !bytes.Equal(r.Journal.ValidatorPublicKey, key) {
		return nil, ErrExperimentalFencing
	}
	return raw, nil
}

func (s *ExperimentalHybridAnchoredFloorStore) CompareAndSwap(ctx context.Context, pin ExperimentalGenesisPin, key, expected, next []byte) error {
	if len(expected) != anchoredValidatorWireSize || len(next) != anchoredValidatorWireSize {
		return ErrExperimentalFencing
	}
	raw := append([]byte("ZSF3\x02"), expected...)
	raw = append(raw, next...)
	_, err := s.exchange(ctx, pin, key, raw, 2, 5)
	return err
}
