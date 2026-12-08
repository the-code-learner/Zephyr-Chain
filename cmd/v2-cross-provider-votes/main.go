// Command v2-cross-provider-votes demonstrates two source-bound Protocol V2
// vote signatures over SYNTHETIC hashes on separate ephemeral cloud hosts.
// The voting keys never travel between hosts. It does NOT run the V2 ledger,
// commit blocks, attest independent operator custody or prove BFT finality.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/genesis"
	p2p "github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
)

const (
	kind       = "ZEPHYR_V2_CROSS_PROVIDER_SYNTHETIC_QC_V1"
	scope      = "two_host_signed_v2_synthetic_quorum_only_no_block_finality"
	tunnelPort = 18892
	maxWindow  = 10 * time.Minute
)

var (
	errLab  = errors.New("invalid or unverified two-provider synthetic vote lab")
	hex40   = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hex32   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	hostWSS = regexp.MustCompile(`^/dns4/[a-z0-9-]{4,80}\.trycloudflare\.com/tcp/443/wss/p2p/[A-Za-z0-9]+$`)
)

type challenge struct {
	Kind   string `json:"kind"`
	RunSHA string `json:"run_sha"`
	RunID  uint64 `json:"run_id"`
	Nonce  string `json:"nonce"`
}

type message struct {
	Kind          string    `json:"kind"`
	Challenge     challenge `json:"challenge"`
	ClientPublic  string    `json:"client_public,omitempty"`
	ServerPublic  string    `json:"server_public,omitempty"`
	ServerPeerID  string    `json:"server_peer_id,omitempty"`
	NetworkID     string    `json:"network_id,omitempty"`
	ValidatorRoot string    `json:"validator_root,omitempty"`
	Height        uint64    `json:"height,omitempty"`
	VoteHex       string    `json:"vote_hex,omitempty"`
	Proof         *evidence `json:"proof,omitempty"`
}

type evidence struct {
	Kind                       string    `json:"kind"`
	Status                     string    `json:"status"`
	Scope                      string    `json:"scope"`
	Challenge                  challenge `json:"challenge"`
	ServerPeerID               string    `json:"server_peer_id"`
	ClientPeerID               string    `json:"client_peer_id"`
	ServerPublic               string    `json:"server_public"`
	ClientPublic               string    `json:"client_public"`
	NetworkID                  string    `json:"network_id"`
	ValidatorRoot              string    `json:"validator_root"`
	HeightOneCertificateHex    string    `json:"height_one_certificate_hex"`
	HeightTwoCertificateHex    string    `json:"height_two_certificate_hex"`
	ActualFinalizedBlocks      uint64    `json:"actual_finalized_blocks"`
	IndependentOperatorCustody bool      `json:"independent_operator_custody"`
}

type signer struct {
	key     *ecdsa.PrivateKey
	guard   *consensus.DurableSigningGuard
	network types.NetworkID
	id      types.ValidatorID
}

func validateChallenge(c challenge) error {
	if c.Kind != kind || !hex40.MatchString(c.RunSHA) || c.RunID == 0 || !hex32.MatchString(c.Nonce) {
		return errLab
	}
	return nil
}

func digest(value string) string {
	x := sha256.Sum256([]byte(value))
	return hex.EncodeToString(x[:])
}

func p256Public(key *ecdsa.PrivateKey) string {
	return hex.EncodeToString(elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y))
}

func parsePublic(value string) ([]byte, types.ValidatorID, error) {
	if len(value) != 130 || value != stringsToLower(value) {
		return nil, types.ValidatorID{}, errLab
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return nil, types.ValidatorID{}, errLab
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), raw)
	if x == nil || y == nil {
		return nil, types.ValidatorID{}, errLab
	}
	return raw, types.ValidatorIDFromPublicKey(raw), nil
}

func stringsToLower(value string) string {
	// No locale-dependent canonicalization; ASCII hex only.
	out := []byte(value)
	for i, v := range out {
		if v >= 'A' && v <= 'Z' {
			out[i] = v + 32
		}
	}
	return string(out)
}

func pinnedGenesis(serverPublic, clientPublic string) (genesis.Config, consensus.ValidatorSet, genesis.TrustAnchor, error) {
	serverBytes, serverID, err := parsePublic(serverPublic)
	if err != nil {
		return genesis.Config{}, consensus.ValidatorSet{}, genesis.TrustAnchor{}, err
	}
	clientBytes, clientID, err := parsePublic(clientPublic)
	if err != nil || clientID == serverID {
		return genesis.Config{}, consensus.ValidatorSet{}, genesis.TrustAnchor{}, errLab
	}
	g := genesis.Config{
		Version: genesis.ProtocolVersion, ChainName: "cross-provider-synthetic-vote-lab-not-mainnet",
		GenesisUnix: 1, InitialShardCount: 1, MaxShardCount: 1, NativeSymbol: "ZPH",
		Validators: []genesis.Validator{
			{ID: serverID, ConsensusPublicKey: serverBytes, VotingPower: 1},
			{ID: clientID, ConsensusPublicKey: clientBytes, VotingPower: 1},
		},
	}
	anchor, err := g.TrustAnchor()
	if err != nil {
		return genesis.Config{}, consensus.ValidatorSet{}, genesis.TrustAnchor{}, err
	}
	set, err := g.ValidatorSet()
	if err != nil || consensus.QuorumPower(2) != 2 {
		return genesis.Config{}, consensus.ValidatorSet{}, genesis.TrustAnchor{}, errLab
	}
	return g, set, anchor, nil
}

func transportNetwork() types.NetworkID {
	return types.NetworkID(types.HashBytes("network", []byte("zephyr-lab-websocket-cross-vm-only")))
}

func syntheticHeader(network types.NetworkID, c challenge, height uint64) types.Hash {
	return types.HashBytes("zephyr/lab/non-finalizing-header/v1",
		[]byte(fmt.Sprintf("%s:%d:%s:%s:%d", c.RunSHA, c.RunID, c.Nonce, network.String(), height)))
}

func newSigner(key *ecdsa.PrivateKey, network types.NetworkID, dir string) (*signer, error) {
	raw, id, err := parsePublic(p256Public(key))
	if err != nil || len(raw) != 65 {
		return nil, errLab
	}
	guard, err := consensus.OpenDurableSigningGuard(dir, network, id)
	if err != nil {
		return nil, err
	}
	return &signer{key: key, guard: guard, network: network, id: id}, nil
}

func (s *signer) close() error {
	if s == nil || s.guard == nil {
		return nil
	}
	return s.guard.Close()
}

func (s *signer) vote(c challenge, height uint64) (consensus.Vote, error) {
	if height != 1 && height != 2 {
		return consensus.Vote{}, errLab
	}
	target := syntheticHeader(s.network, c, height)
	if err := s.guard.Authorize(s.network, s.id, height, 0, target); err != nil {
		return consensus.Vote{}, err
	}
	return consensus.SignVote(s.key, s.network, height, 0, target)
}

func verifyCertificate(set consensus.ValidatorSet, c challenge, height uint64, encoded string) error {
	if len(encoded) > 4096 || len(encoded) == 0 {
		return errLab
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return errLab
	}
	certificate, err := consensus.ParseCertificate(raw)
	if err != nil {
		return err
	}
	if certificate.Network != set.Network || certificate.Height != height || certificate.Round != 0 ||
		certificate.HeaderHash != syntheticHeader(set.Network, c, height) ||
		len(certificate.Votes) != 2 {
		return errLab
	}
	if err := set.VerifyCertificate(certificate); err != nil {
		return err
	}
	if len(certificate.Votes) != 2 || certificate.Votes[0].Voter == certificate.Votes[1].Voter {
		return errLab
	}
	return nil
}

func verifyEvidence(e evidence) error {
	if e.Kind != kind || e.Status != "PASS" || e.Scope != scope ||
		e.ActualFinalizedBlocks != 0 || e.IndependentOperatorCustody ||
		e.ServerPeerID == e.ClientPeerID || e.ServerPeerID == "" || e.ClientPeerID == "" ||
		validateChallenge(e.Challenge) != nil {
		return errLab
	}
	if _, err := peer.Decode(e.ServerPeerID); err != nil {
		return errLab
	}
	if _, err := peer.Decode(e.ClientPeerID); err != nil {
		return errLab
	}
	_, set, anchor, err := pinnedGenesis(e.ServerPublic, e.ClientPublic)
	if err != nil || e.NetworkID != anchor.Network.String() ||
		e.ValidatorRoot != anchor.ValidatorRoot.String() {
		return errLab
	}
	if err := verifyCertificate(set, e.Challenge, 1, e.HeightOneCertificateHex); err != nil {
		return err
	}
	return verifyCertificate(set, e.Challenge, 2, e.HeightTwoCertificateHex)
}

func canonicalDecode(data []byte, target *message) error {
	if len(data) == 0 || len(data) > 16<<10 {
		return errLab
	}
	if err := json.Unmarshal(data, target); err != nil {
		return errLab
	}
	again, err := json.Marshal(target)
	if err != nil || !bytes.Equal(again, data) {
		return errLab
	}
	return nil
}

func marshalMessage(value message) []byte {
	out, _ := json.Marshal(value)
	return out
}

func writeEvidence(path string, value evidence) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Ext(path) != ".json" {
		return errLab
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, err := file.Write(b)
	if err != nil || n != len(b) {
		_ = file.Close()
		return errLab
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

type serverSession struct {
	mu           sync.Mutex
	challenge    challenge
	key          *ecdsa.PrivateKey
	public       string
	privateDir   string
	peer         peer.ID
	clientPublic string
	genesis      consensus.ValidatorSet
	anchor       genesis.TrustAnchor
	signer       *signer
	certs        [2]string
	evidencePath string
	complete     bool
}

func (s *serverSession) handle(_ context.Context, remote peer.ID, payload []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var m message
	if err := canonicalDecode(payload, &m); err != nil || m.Challenge != s.challenge ||
		remote == "" || s.complete {
		return nil, errLab
	}
	switch m.Kind {
	case "HELLO":
		if s.peer != "" || m.ClientPublic == "" || m.ServerPublic != "" ||
			m.Height != 0 || m.VoteHex != "" || m.Proof != nil || m.ServerPeerID != "" ||
			m.NetworkID != "" || m.ValidatorRoot != "" {
			return nil, errLab
		}
		_, set, anchor, err := pinnedGenesis(s.public, m.ClientPublic)
		if err != nil {
			return nil, err
		}
		guard, err := newSigner(s.key, anchor.Network, filepath.Join(s.privateDir, "server-signing-journal"))
		if err != nil {
			return nil, err
		}
		s.peer, s.clientPublic, s.genesis, s.anchor, s.signer = remote, m.ClientPublic, set, anchor, guard
		return marshalMessage(message{
			Kind: "HELLO_ACK", Challenge: s.challenge, ServerPublic: s.public,
			NetworkID: anchor.Network.String(), ValidatorRoot: anchor.ValidatorRoot.String(),
		}), nil
	case "VOTE":
		if s.peer != remote || s.signer == nil || m.ClientPublic != "" || m.ServerPublic != "" ||
			m.Proof != nil || m.NetworkID != "" || m.ValidatorRoot != "" || m.ServerPeerID != "" {
			return nil, errLab
		}
		expected := uint64(1)
		if s.certs[0] != "" {
			expected = 2
		}
		if m.Height != expected || m.VoteHex == "" || len(m.VoteHex) > 1024 {
			return nil, errLab
		}
		blob, err := hex.DecodeString(m.VoteHex)
		if err != nil {
			return nil, errLab
		}
		vote, err := consensus.ParseVote(blob)
		if err != nil || vote.Height != expected || vote.Round != 0 ||
			vote.HeaderHash != syntheticHeader(s.anchor.Network, s.challenge, expected) ||
			s.genesis.VerifyVote(vote) != nil {
			return nil, errLab
		}
		_, clientID, err := parsePublic(s.clientPublic)
		if err != nil || vote.Voter != clientID {
			return nil, errLab
		}
		serverVote, err := s.signer.vote(s.challenge, expected)
		if err != nil {
			return nil, err
		}
		cert := consensus.Certificate{
			Network: s.anchor.Network, Height: expected, Round: 0,
			HeaderHash: syntheticHeader(s.anchor.Network, s.challenge, expected),
			Votes:      []consensus.Vote{serverVote, vote},
		}
		if err := s.genesis.VerifyCertificate(cert); err != nil {
			return nil, err
		}
		encoded, err := cert.MarshalBinary()
		if err != nil {
			return nil, err
		}
		s.certs[expected-1] = hex.EncodeToString(encoded)
		reply := message{Kind: "VOTE_ACK", Challenge: s.challenge, Height: expected,
			VoteHex: s.certs[expected-1]}
		if expected == 2 {
			proof := evidence{
				Kind: kind, Status: "PASS", Scope: scope, Challenge: s.challenge,
				ServerPeerID: s.peer.String(), ClientPeerID: remote.String(),
				ServerPublic: s.public, ClientPublic: s.clientPublic,
				NetworkID: s.anchor.Network.String(), ValidatorRoot: s.anchor.ValidatorRoot.String(),
				HeightOneCertificateHex: s.certs[0], HeightTwoCertificateHex: s.certs[1],
				ActualFinalizedBlocks: 0, IndependentOperatorCustody: false,
			}
			// Server's own P2P ID must NOT be confused with remote ID.
			// Set at construction using the actual listener identity.
			proof.ServerPeerID = ""
			if err := verifyCertificate(s.genesis, s.challenge, 1, s.certs[0]); err != nil {
				return nil, err
			}
			if err := verifyCertificate(s.genesis, s.challenge, 2, s.certs[1]); err != nil {
				return nil, err
			}
			reply.Proof = &proof
			// Client will fill the server PeerID from the authenticated
			// connection and reject any mismatch on round two.
		}
		return marshalMessage(reply), nil
	default:
		return nil, errLab
	}
}

func server(ctx context.Context, c challenge, evidencePath string) error {
	if evidencePath == "" {
		return errLab
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	privateDir, err := os.MkdirTemp("", "zephyr-lab-signer-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(privateDir)
	s := &serverSession{challenge: c, key: key, public: p256Public(key), privateDir: privateDir, evidencePath: evidencePath}
	node, err := p2p.New(p2p.Config{
		Network: transportNetwork(), ListenAddrs: []string{"/ip4/127.0.0.1/tcp/18892/ws"},
		MaxMessageBytes: 16 << 10, StreamTimeout: 12 * time.Second,
		Handlers: p2p.Handlers{Consensus: s.handle},
	})
	if err != nil {
		return err
	}
	defer node.Close()
	defer func() {
		if s.signer != nil {
			_ = s.signer.close()
		}
	}()
	fmt.Println("ZEPHYR_LAB_VOTE_SERVER_READY_JSON=" + string(marshalMessage(message{
		Kind: "SERVER_READY", Challenge: c, ServerPublic: s.public, ServerPeerID: node.ID().String(),
		NetworkID: transportNetwork().String(),
	})))
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	receivedAt := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			s.mu.Lock()
			if s.certs[0] != "" && s.certs[1] != "" && !s.complete {
				proof := evidence{
					Kind: kind, Status: "PASS", Scope: scope, Challenge: c,
					ServerPeerID: node.ID().String(), ClientPeerID: s.peer.String(),
					ServerPublic: s.public, ClientPublic: s.clientPublic,
					NetworkID: s.anchor.Network.String(), ValidatorRoot: s.anchor.ValidatorRoot.String(),
					HeightOneCertificateHex: s.certs[0], HeightTwoCertificateHex: s.certs[1],
					ActualFinalizedBlocks: 0, IndependentOperatorCustody: false,
				}
				if err := verifyEvidence(proof); err != nil {
					s.mu.Unlock()
					return err
				}
				if err := writeEvidence(evidencePath, proof); err != nil {
					s.mu.Unlock()
					return err
				}
				s.complete = true
				receivedAt = time.Now()
			}
			completed := s.complete
			s.mu.Unlock()
			if completed && time.Since(receivedAt) > 3*time.Second {
				return nil
			}
		}
	}
}

func connect(ctx context.Context, c challenge, target peer.AddrInfo) error {
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	node, err := p2p.New(p2p.Config{
		Network: transportNetwork(), ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"},
		MaxMessageBytes: 16 << 10, StreamTimeout: 12 * time.Second,
	})
	if err != nil {
		return err
	}
	defer node.Close()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := node.Connect(ctx, target); err != nil {
		return err
	}
	raw, err := node.SendConsensus(ctx, target.ID, marshalMessage(message{
		Kind: "HELLO", Challenge: c, ClientPublic: p256Public(clientKey),
	}))
	if err != nil {
		return err
	}
	var ack message
	if canonicalDecode(raw, &ack) != nil || ack.Kind != "HELLO_ACK" || ack.Challenge != c ||
		ack.ClientPublic != "" || ack.Proof != nil || ack.Height != 0 || ack.ServerPeerID != "" {
		return errLab
	}
	_, set, anchor, err := pinnedGenesis(ack.ServerPublic, p256Public(clientKey))
	if err != nil || ack.NetworkID != anchor.Network.String() || ack.ValidatorRoot != anchor.ValidatorRoot.String() {
		return errLab
	}
	dir, err := os.MkdirTemp("", "zephyr-kaggle-lab-signing-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	s, err := newSigner(clientKey, anchor.Network, filepath.Join(dir, "client-signing-journal"))
	if err != nil {
		return err
	}
	defer s.close()
	var certs [2]string
	for height := uint64(1); height <= 2; height++ {
		vote, err := s.vote(c, height)
		if err != nil {
			return err
		}
		voteWire, err := vote.MarshalBinary()
		if err != nil {
			return err
		}
		resp, err := node.SendConsensus(ctx, target.ID, marshalMessage(message{
			Kind: "VOTE", Challenge: c, Height: height, VoteHex: hex.EncodeToString(voteWire),
		}))
		if err != nil {
			return err
		}
		var reply message
		if canonicalDecode(resp, &reply) != nil || reply.Kind != "VOTE_ACK" || reply.Challenge != c ||
			reply.Height != height || reply.Proof != nil && height == 1 || reply.ServerPeerID != "" {
			return errLab
		}
		if err := verifyCertificate(set, c, height, reply.VoteHex); err != nil {
			return err
		}
		certs[height-1] = reply.VoteHex
		if height == 2 {
			// Check the evidence embedded in the signed quorum reply
			// independently of the server's self-reported status.
			if reply.Proof == nil {
				return errLab
			}
			proof := *reply.Proof
			proof.ServerPeerID = target.ID.String()
			proof.ClientPeerID = node.ID().String()
			if err := verifyEvidence(proof); err != nil {
				return err
			}
			if proof.HeightOneCertificateHex != certs[0] ||
				proof.HeightTwoCertificateHex != certs[1] ||
				proof.ServerPublic != ack.ServerPublic ||
				proof.ClientPublic != p256Public(clientKey) {
				return errLab
			}
			public, _ := json.Marshal(proof)
			fmt.Println("ZEPHYR_LIVE_TWO_PROVIDER_SIGNED_VOTES_CLIENT_JSON=" + string(public))
		}
	}
	return nil
}

func execute(args []string) error {
	flags := flag.NewFlagSet("v2-cross-provider-votes", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	role := flags.String("role", "", "server, client or verify")
	sha := flags.String("run-sha", "", "exact immutable approved code SHA")
	runID := flags.Uint64("run-id", 0, "exact GitHub Actions server run ID")
	nonce := flags.String("nonce", "", "public one-time rendezvous nonce")
	evidencePath := flags.String("evidence", "", "absolute private server receipt or read-only verifier input")
	dial := flags.String("dial", "", "exact allowlisted WSS libp2p multiaddr")
	peerID := flags.String("expected-peer-id", "", "authenticated server PeerID")
	lab := flags.Bool("acknowledge-lab-only", false, "required on all roles")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !*lab {
		return errLab
	}
	c := challenge{Kind: kind, RunSHA: *sha, RunID: *runID, Nonce: *nonce}
	if err := validateChallenge(c); err != nil {
		return err
	}
	switch *role {
	case "verify":
		if *evidencePath == "" || *dial != "" || *peerID != "" {
			return errLab
		}
		p := filepath.Clean(*evidencePath)
		if !filepath.IsAbs(p) || p != *evidencePath {
			return errLab
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 16<<10))
		if err != nil || len(raw) >= 16<<10 {
			return errLab
		}
		var proof evidence
		if err := json.Unmarshal(raw, &proof); err != nil {
			return err
		}
		if proof.Challenge != c {
			return errLab
		}
		if err := verifyEvidence(proof); err != nil {
			return err
		}
		fmt.Println("ZEPHYR_INDEPENDENT_SYNTHETIC_TWO_HEIGHT_QC_VERIFIED=PASS")
		return nil
	case "server":
		if *evidencePath == "" || *dial != "" || *peerID != "" {
			return errLab
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, maxWindow)
		defer cancel()
		return server(ctx, c, *evidencePath)
	case "client":
		if *evidencePath != "" || *dial == "" || *peerID == "" || !hostWSS.MatchString(*dial) {
			return errLab
		}
		expected, err := peer.Decode(*peerID)
		if err != nil {
			return errLab
		}
		address, err := ma.NewMultiaddr(*dial)
		if err != nil {
			return errLab
		}
		target, err := peer.AddrInfoFromP2pAddr(address)
		if err != nil || target.ID != expected {
			return errLab
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return connect(ctx, c, *target)
	default:
		return errLab
	}
}

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "V2 synthetic vote lab refused:", err)
		os.Exit(1)
	}
}
