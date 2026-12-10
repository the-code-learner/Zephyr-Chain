// Command v2-cross-provider-finality is an isolated source-pinned, two-cloud
// V2 LAB driver. Unlike the synthetic vote lab, it executes REAL empty-shard
// Protocol V2 GlobalHeaders through Runtime.Commit at heights one and two.
// Both signing keys remain ephemeral and on their own providers. The lab has
// NO disk snapshot recovery, independent operators, certified BFT unlocking,
// PQ validator keys, production networking assurance or mainnet authority.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

	v2consensus "github.com/zephyr-chain/zephyr-chain/internal/v2/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/genesis"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/lightapi"
	p2p "github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	v2node "github.com/zephyr-chain/zephyr-chain/internal/v2/node"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/worldstate"
)

const (
	labKind        = "ZEPHYR_V2_CROSS_PROVIDER_REAL_EMPTY_BLOCK_FINALITY_LAB_V1"
	labScope       = "two_host_real_v2_two_empty_block_commits_only_no_independent_operator_or_bft_audit"
	consensusPort  = 18896
	transportBytes = 1 << 20
	probeWindow    = 10 * time.Minute
)

var (
	errLab  = errors.New("unapproved or inconsistent two-provider real-block V2 lab")
	sha40   = regexp.MustCompile(`^[a-f0-9]{40}$`)
	nonce32 = regexp.MustCompile(`^[a-f0-9]{32}$`)
	wssAddr = regexp.MustCompile(`^/dns4/[a-z0-9-]{4,80}\.trycloudflare\.com/tcp/443/wss/p2p/[A-Za-z0-9]+$`)
)

type challenge struct {
	Kind   string `json:"kind"`
	RunSHA string `json:"run_sha"`
	RunID  uint64 `json:"run_id"`
	Nonce  string `json:"nonce"`
}

type publicCommand struct {
	Kind             string    `json:"kind"`
	Challenge        challenge `json:"challenge"`
	ClientPublic     string    `json:"client_public,omitempty"`
	ServerPeerID     string    `json:"server_peer_id,omitempty"`
	ServerPublic     string    `json:"server_public,omitempty"`
	NetworkID        string    `json:"network_id,omitempty"`
	ValidatorRoot    string    `json:"validator_root,omitempty"`
	Height           uint64    `json:"height,omitempty"`
	HeaderHash       string    `json:"header_hash,omitempty"`
	NoQuorumVerified bool      `json:"no_quorum_verified,omitempty"`
}

type evidence struct {
	Kind                       string            `json:"kind"`
	Status                     string            `json:"status"`
	Scope                      string            `json:"scope"`
	Challenge                  challenge         `json:"challenge"`
	ServerPeerID               string            `json:"server_peer_id"`
	ClientPeerID               string            `json:"client_peer_id"`
	ServerPublic               string            `json:"server_public"`
	ClientPublic               string            `json:"client_public"`
	NetworkID                  string            `json:"network_id"`
	ValidatorRoot              string            `json:"validator_root"`
	HeightOne                  lightapi.Snapshot `json:"height_one"`
	HeightTwo                  lightapi.Snapshot `json:"height_two"`
	ActualFinalizedBlocks      uint64            `json:"actual_finalized_blocks"`
	NoQuorumVerified           bool              `json:"no_quorum_verified"`
	NoQuorumProposer           string            `json:"no_quorum_proposer"`
	IndependentOperatorCustody bool              `json:"independent_operator_custody"`
	DurableBlockRecoveryProven bool              `json:"durable_block_recovery_proven"`
}

type validatorSpec struct {
	ConsensusPublicKey string `json:"consensusPublicKey"`
	VotingPower        string `json:"votingPower"`
}

type publicGenesis struct {
	Version           uint16          `json:"version"`
	ChainName         string          `json:"chainName"`
	GenesisUnix       uint64          `json:"genesisUnix"`
	InitialShardCount uint32          `json:"initialShardCount"`
	MaxShardCount     uint32          `json:"maxShardCount"`
	NativeSymbol      string          `json:"nativeSymbol"`
	Validators        []validatorSpec `json:"validators"`
	Allocations       []any           `json:"allocations"`
}

func validatedChallenge(c challenge) error {
	if c.Kind != labKind || !sha40.MatchString(c.RunSHA) || c.RunID == 0 || !nonce32.MatchString(c.Nonce) {
		return errLab
	}
	return nil
}

func staticTransportNetwork() types.NetworkID {
	return types.NetworkID(types.HashBytes("network", []byte("zephyr-v2-cross-provider-real-block-lab-bootstrap-v1")))
}

func signPublic(k *ecdsa.PrivateKey) string {
	return hex.EncodeToString(elliptic.Marshal(elliptic.P256(), k.PublicKey.X, k.PublicKey.Y))
}

func parsePublic(value string) ([]byte, types.ValidatorID, error) {
	if len(value) != 130 || !regexp.MustCompile(`^04[a-f0-9]{128}$`).MatchString(value) {
		return nil, types.ValidatorID{}, errLab
	}
	pub, err := hex.DecodeString(value)
	if err != nil {
		return nil, types.ValidatorID{}, errLab
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), pub)
	if x == nil || y == nil {
		return nil, types.ValidatorID{}, errLab
	}
	return pub, types.ValidatorIDFromPublicKey(pub), nil
}

func genesisFor(serverPub, clientPub string) (genesis.Config, v2consensus.ValidatorSet, genesis.TrustAnchor, error) {
	p1, id1, err := parsePublic(serverPub)
	if err != nil {
		return genesis.Config{}, v2consensus.ValidatorSet{}, genesis.TrustAnchor{}, err
	}
	p2, id2, err := parsePublic(clientPub)
	if err != nil || id1 == id2 {
		return genesis.Config{}, v2consensus.ValidatorSet{}, genesis.TrustAnchor{}, errLab
	}
	g := genesis.Config{
		Version: genesis.ProtocolVersion, ChainName: "github-fly-real-v2-empty-block-lab-not-mainnet",
		GenesisUnix: 1, InitialShardCount: 1, MaxShardCount: 1, NativeSymbol: "ZPH",
		Validators: []genesis.Validator{
			{ID: id1, ConsensusPublicKey: p1, VotingPower: 1},
			{ID: id2, ConsensusPublicKey: p2, VotingPower: 1},
		},
	}
	set, err := g.ValidatorSet()
	if err != nil {
		return genesis.Config{}, v2consensus.ValidatorSet{}, genesis.TrustAnchor{}, err
	}
	anchor, err := g.TrustAnchor()
	if err != nil || v2consensus.QuorumPower(2) != 2 {
		return genesis.Config{}, v2consensus.ValidatorSet{}, genesis.TrustAnchor{}, errLab
	}
	return g, set, anchor, nil
}

func publicGenesisJSON(g genesis.Config) ([]byte, error) {
	out := publicGenesis{
		Version: g.Version, ChainName: g.ChainName, GenesisUnix: g.GenesisUnix,
		InitialShardCount: g.InitialShardCount, MaxShardCount: g.MaxShardCount,
		NativeSymbol: g.NativeSymbol, Allocations: []any{},
	}
	for _, v := range g.Validators {
		out.Validators = append(out.Validators, validatorSpec{
			ConsensusPublicKey: hex.EncodeToString(v.ConsensusPublicKey), VotingPower: fmt.Sprint(v.VotingPower),
		})
	}
	return json.Marshal(out)
}

func verifyEvidence(e evidence) error {
	if e.Kind != labKind || e.Status != "PASS" || e.Scope != labScope || e.ActualFinalizedBlocks != 2 ||
		e.IndependentOperatorCustody || e.DurableBlockRecoveryProven || !e.NoQuorumVerified ||
		e.ServerPeerID == e.ClientPeerID || e.ServerPeerID == "" || e.ClientPeerID == "" ||
		validatedChallenge(e.Challenge) != nil {
		return errLab
	}
	if _, err := peer.Decode(e.ServerPeerID); err != nil {
		return errLab
	}
	if _, err := peer.Decode(e.ClientPeerID); err != nil {
		return errLab
	}
	_, set, anchor, err := genesisFor(e.ServerPublic, e.ClientPublic)
	if err != nil || e.NetworkID != anchor.Network.String() || e.ValidatorRoot != anchor.ValidatorRoot.String() {
		return errLab
	}
	nextProposer, err := set.Proposer(3, 0)
	if err != nil {
		return err
	}
	_, serverID, _ := parsePublic(e.ServerPublic)
	expectedWho := "fly"
	if nextProposer.ID == serverID {
		expectedWho = "github"
	}
	if e.NoQuorumProposer != expectedWho {
		return errLab
	}
	for i, s := range []lightapi.Snapshot{e.HeightOne, e.HeightTwo} {
		if s.Validate() != nil || s.Header.Version != 2 || s.Header.Network != anchor.Network ||
			s.Header.ValidatorRoot != anchor.ValidatorRoot || s.Header.Height != uint64(i+1) ||
			s.Certificate.Round != 0 || len(s.Certificate.Votes) != 2 ||
			set.VerifyCertificate(s.Certificate) != nil {
			return errLab
		}
		if len(s.Commitments) != 1 {
			return errLab
		}
	}
	if e.HeightOne.Header.ParentHash != (types.Hash{}) ||
		e.HeightTwo.Header.ParentHash != v2consensus.HeaderConsensusHash(e.HeightOne.Header) {
		return errLab
	}
	if v2consensus.HeaderConsensusHash(e.HeightOne.Header) == v2consensus.HeaderConsensusHash(e.HeightTwo.Header) {
		return errLab
	}
	return nil
}

func encodeJSON(value any) []byte { raw, _ := json.Marshal(value); return raw }

func decodeCanonical(raw []byte, target *publicCommand) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return errLab
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return errLab
	}
	reencoded := encodeJSON(target)
	if !bytes.Equal(raw, reencoded) {
		return errLab
	}
	return nil
}

// decodeEvidenceCanonical forbids duplicate JSON keys, unknown fields, swapped
// members, noncanonical escaping and trailing bytes in a PUBLIC V2 certificate.
// json.Unmarshal by itself silently accepts some of these ambiguities, which
// can make two external auditors parse different proof identities. The exact
// immutable signed-QC archive is canonical because writePublicEvidence uses
// the same struct serializer. This is format hardening, not signer custody.
func decodeEvidenceCanonical(raw []byte, target *evidence) error {
	if target == nil || len(raw) == 0 || len(raw) > 1<<20 {
		return errLab
	}
	var candidate evidence
	if err := json.Unmarshal(raw, &candidate); err != nil {
		return errLab
	}
	if !bytes.Equal(raw, encodeJSON(candidate)) {
		return errLab
	}
	*target = candidate
	return nil
}

func configureService(g genesis.Config, set v2consensus.ValidatorSet, anchor genesis.TrustAnchor, key *ecdsa.PrivateKey, transport *p2p.Node, dir string) (*v2node.Service, *v2consensus.DurableSigningGuard, error) {
	if transport == nil || key == nil || dir == "" {
		return nil, nil, errLab
	}
	native, err := g.NativeTokenID()
	if err != nil {
		return nil, nil, err
	}
	states := map[uint32]worldstate.Backend{0: worldstate.NewMemory()}
	if err := genesis.SeedStates(g, states); err != nil {
		return nil, nil, err
	}
	runtime, err := v2node.NewRuntime(anchor.Network, native, anchor.ValidatorRoot, states, 2)
	if err != nil {
		return nil, nil, err
	}
	pub, id, err := parsePublic(signPublic(key))
	if err != nil || len(pub) != 65 {
		return nil, nil, errLab
	}
	guard, err := v2consensus.OpenDurableSigningGuard(dir, anchor.Network, id)
	if err != nil {
		return nil, nil, err
	}
	service, err := v2node.NewProtectedService(runtime, set, key, transport, guard)
	if err != nil {
		_ = guard.Close()
		return nil, nil, err
	}
	return service, guard, nil
}

func status(service *v2node.Service) (lightapi.Snapshot, uint64, error) {
	if service == nil {
		return lightapi.Snapshot{}, 0, nil
	}
	s, err := service.LatestSnapshot()
	if errors.Is(err, v2node.ErrNoSnapshot) {
		return lightapi.Snapshot{}, 0, nil
	}
	if err != nil || s.Validate() != nil {
		return lightapi.Snapshot{}, 0, errLab
	}
	return s, s.Header.Height, nil
}

func noQuorumOnMissingPeer(ctx context.Context, service *v2node.Service, key *ecdsa.PrivateKey, set v2consensus.ValidatorSet) (bool, error) {
	p, err := set.Proposer(3, 0)
	if err != nil {
		return false, err
	}
	_, id, err := parsePublic(signPublic(key))
	if err != nil {
		return false, err
	}
	if p.ID != id {
		return false, nil
	}
	service.SetPeers(nil)
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = service.Propose(short)
	if !errors.Is(err, v2node.ErrNoQuorum) {
		return false, errLab
	}
	_, height, err := status(service)
	return err == nil && height == 2, err
}

func writePublicEvidence(path string, e evidence) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Ext(path) != ".json" {
		return errLab
	}
	if err := verifyEvidence(e); err != nil {
		return err
	}
	raw := encodeJSON(e)
	if len(raw) > 1<<20 {
		return errLab
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, e1 := f.Write(raw)
	if e1 != nil || n != len(raw) {
		_ = f.Close()
		return errLab
	}
	e1 = f.Sync()
	e2 := f.Close()
	return errors.Join(e1, e2)
}

type labServer struct {
	mu             sync.Mutex
	c              challenge
	signKey        *ecdsa.PrivateKey
	public         string
	privateRoot    string
	transport      *p2p.Node
	service        *v2node.Service
	guard          *v2consensus.DurableSigningGuard
	set            v2consensus.ValidatorSet
	anchor         genesis.TrustAnchor
	clientPublic   string
	clientPeer     peer.ID
	ready          bool
	heightOneAck   bool
	finalAck       bool
	negativeClient bool
	latest         [2]lightapi.Snapshot
}

func (s *labServer) handleHello(_ context.Context, remote peer.ID, payload []byte) ([]byte, error) {
	var c publicCommand
	if decodeCanonical(payload, &c) != nil || c.Kind != "HELLO" || c.Challenge != s.c ||
		c.ClientPublic == "" || c.ServerPublic != "" || c.NetworkID != "" || c.ValidatorRoot != "" ||
		c.Height != 0 || c.HeaderHash != "" || c.ServerPeerID != "" || c.NoQuorumVerified {
		return nil, errLab
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.service != nil || s.clientPeer != "" {
		return nil, errLab
	}
	g, set, anchor, err := genesisFor(s.public, c.ClientPublic)
	if err != nil {
		return nil, err
	}
	service, guard, err := configureService(g, set, anchor, s.signKey, s.transport,
		filepath.Join(s.privateRoot, "server-signing-journal"))
	if err != nil {
		return nil, err
	}
	s.clientPublic, s.clientPeer, s.set, s.anchor, s.service, s.guard = c.ClientPublic, remote, set, anchor, service, guard
	return encodeJSON(publicCommand{
		Kind: "HELLO_ACK", Challenge: s.c, ServerPublic: s.public,
		NetworkID: anchor.Network.String(), ValidatorRoot: anchor.ValidatorRoot.String(),
	}), nil
}

func (s *labServer) handleControl(_ context.Context, remote peer.ID, payload []byte) ([]byte, error) {
	var cmd publicCommand
	if decodeCanonical(payload, &cmd) != nil || cmd.Challenge != s.c || cmd.ClientPublic != "" ||
		cmd.ServerPublic != "" || cmd.ServerPeerID != "" || cmd.Height > 2 || cmd.NetworkID == "" || cmd.ValidatorRoot == "" {
		return nil, errLab
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.service == nil || s.clientPeer == "" || remote != s.clientPeer ||
		cmd.NetworkID != s.anchor.Network.String() || cmd.ValidatorRoot != s.anchor.ValidatorRoot.String() {
		return nil, errLab
	}
	reply := publicCommand{Kind: cmd.Kind + "_ACK", Challenge: s.c,
		NetworkID: s.anchor.Network.String(), ValidatorRoot: s.anchor.ValidatorRoot.String()}
	switch cmd.Kind {
	case "READY":
		if s.ready || cmd.Height != 0 || cmd.HeaderHash != "" || cmd.NoQuorumVerified {
			return nil, errLab
		}
		s.service.SetPeers([]peer.ID{remote})
		s.ready = true
	case "HEIGHT1":
		if !s.ready || s.heightOneAck || cmd.Height != 1 || cmd.NoQuorumVerified {
			return nil, errLab
		}
		snapshot, h, err := status(s.service)
		if err != nil || h != 1 || cmd.HeaderHash != v2consensus.HeaderConsensusHash(snapshot.Header).String() {
			return nil, errLab
		}
		s.latest[0] = snapshot
		s.heightOneAck = true
	case "FINAL":
		if !s.ready || !s.heightOneAck || s.finalAck || cmd.Height != 2 {
			return nil, errLab
		}
		snapshot, h, err := status(s.service)
		if err != nil || h != 2 || cmd.HeaderHash != v2consensus.HeaderConsensusHash(snapshot.Header).String() {
			return nil, errLab
		}
		s.latest[1] = snapshot
		proposer, err := s.set.Proposer(3, 0)
		if err != nil {
			return nil, err
		}
		_, serverID, _ := parsePublic(s.public)
		if (proposer.ID != serverID) != cmd.NoQuorumVerified {
			return nil, errLab
		}
		s.negativeClient = cmd.NoQuorumVerified
		s.finalAck = true
	default:
		return nil, errLab
	}
	return encodeJSON(reply), nil
}

func (s *labServer) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guard != nil {
		_ = s.guard.Close()
	}
	if s.transport != nil {
		_ = s.transport.Close()
	}
}

func drive(ctx context.Context, c challenge, service *v2node.Service, set v2consensus.ValidatorSet, key *ecdsa.PrivateKey,
	afterHeightOne func(lightapi.Snapshot) error, afterHeightTwo func(lightapi.Snapshot) error) ([2]lightapi.Snapshot, error) {
	var saved [2]lightapi.Snapshot
	_, ownID, err := parsePublic(signPublic(key))
	if err != nil {
		return saved, err
	}
	for expectedHeight := uint64(1); expectedHeight <= 2; expectedHeight++ {
		proposer, err := set.Proposer(expectedHeight, 0)
		if err != nil {
			return saved, err
		}
		if proposer.ID == ownID {
			snap, err := service.Propose(ctx)
			if err != nil {
				return saved, fmt.Errorf("real V2 proposal rejected at %d: %w", expectedHeight, err)
			}
			if snap.Header.Height != expectedHeight {
				return saved, errLab
			}
		}
		ticker := time.NewTicker(120 * time.Millisecond)
		deadline := time.NewTimer(45 * time.Second)
		var snap lightapi.Snapshot
		var reached bool
		for !reached {
			observed, h, err := status(service)
			if err != nil {
				ticker.Stop()
				deadline.Stop()
				return saved, err
			}
			if h > expectedHeight {
				ticker.Stop()
				deadline.Stop()
				return saved, errLab
			}
			if h == expectedHeight {
				snap = observed
				reached = true
				break
			}
			select {
			case <-ctx.Done():
				ticker.Stop()
				deadline.Stop()
				return saved, ctx.Err()
			case <-deadline.C:
				ticker.Stop()
				return saved, errLab
			case <-ticker.C:
			}
		}
		ticker.Stop()
		deadline.Stop()
		saved[expectedHeight-1] = snap
		if expectedHeight == 1 && afterHeightOne != nil {
			if err := afterHeightOne(snap); err != nil {
				return saved, err
			}
		}
		if expectedHeight == 2 && afterHeightTwo != nil {
			if err := afterHeightTwo(snap); err != nil {
				return saved, err
			}
		}
	}
	return saved, nil
}

func server(ctx context.Context, c challenge, evidencePath string) error {
	return serverWithReady(ctx, c, evidencePath, nil)
}

func serverWithReady(ctx context.Context, c challenge, evidencePath string, notify func(peer.AddrInfo)) error {
	if evidencePath == "" {
		return errLab
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	privateRoot, err := os.MkdirTemp("", "zephyr-v2-real-empty-block-lab-gh-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(privateRoot)
	s := &labServer{c: c, signKey: key, public: signPublic(key), privateRoot: privateRoot}
	n, err := p2p.New(p2p.Config{
		Network: staticTransportNetwork(), ListenAddrs: []string{"/ip4/127.0.0.1/tcp/18896/ws"},
		MaxMessageBytes: transportBytes, StreamTimeout: 12 * time.Second,
		Handlers: p2p.Handlers{Consensus: s.handleHello, LightProof: s.handleControl},
	})
	if err != nil {
		return err
	}
	s.transport = n
	defer s.close()
	fmt.Println("ZEPHYR_REAL_V2_SERVER_READY_JSON=" + string(encodeJSON(publicCommand{
		Kind: "SERVER_READY", Challenge: c, ServerPublic: s.public, ServerPeerID: n.ID().String(), NetworkID: staticTransportNetwork().String(),
	})))
	if notify != nil {
		notify(n.AddrInfo())
	}
	for {
		s.mu.Lock()
		ready := s.ready
		svc := s.service
		set := s.set
		s.mu.Unlock()
		if ready {
			// Handler set the exact authenticated client PeerID, and the
			// client signer's public key is part of the only accepted genesis.
			snaps, err := drive(ctx, c, svc, set, key, func(snap lightapi.Snapshot) error {
				deadline := time.Now().Add(25 * time.Second)
				for time.Now().Before(deadline) {
					s.mu.Lock()
					ok := s.heightOneAck
					s.mu.Unlock()
					if ok {
						return nil
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(100 * time.Millisecond):
					}
				}
				return errLab
			}, func(snap lightapi.Snapshot) error {
				deadline := time.Now().Add(25 * time.Second)
				for time.Now().Before(deadline) {
					s.mu.Lock()
					ok := s.finalAck
					s.mu.Unlock()
					if ok {
						return nil
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(100 * time.Millisecond):
					}
				}
				return errLab
			})
			if err != nil {
				return err
			}
			s.mu.Lock()
			if !s.finalAck || s.latest[0].Header.Height != 1 || s.latest[1].Header.Height != 2 {
				s.mu.Unlock()
				return errLab
			}
			clientNeg := s.negativeClient
			clientPeer := s.clientPeer.String()
			clientPublic := s.clientPublic
			anchor := s.anchor
			s.mu.Unlock()
			g, set, anchorCheck, err := genesisFor(s.public, clientPublic)
			if err != nil || anchor != anchorCheck {
				return errLab
			}
			negativeGH, err := noQuorumOnMissingPeer(ctx, svc, key, set)
			if err != nil {
				return err
			}
			if !negativeGH && !clientNeg {
				return errLab
			}
			proposer, _ := set.Proposer(3, 0)
			_, serverID, _ := parsePublic(s.public)
			who := "fly"
			if proposer.ID == serverID {
				who = "github"
			}
			ev := evidence{
				Kind: labKind, Status: "PASS", Scope: labScope, Challenge: c,
				ServerPeerID: n.ID().String(), ClientPeerID: clientPeer,
				ServerPublic: s.public, ClientPublic: clientPublic,
				NetworkID: anchor.Network.String(), ValidatorRoot: anchor.ValidatorRoot.String(),
				HeightOne: snaps[0], HeightTwo: snaps[1], ActualFinalizedBlocks: 2,
				NoQuorumVerified: true, NoQuorumProposer: who,
				IndependentOperatorCustody: false, DurableBlockRecoveryProven: false,
			}
			if err := writePublicEvidence(evidencePath, ev); err != nil {
				return err
			}
			_, _ = publicGenesisJSON(g)
			fmt.Println("ZEPHYR_REAL_V2_LAB_SERVER_TWO_BLOCKS_VERIFIED=PASS")
			// Allow the remote peer to read the final control ACK before
			// the ephemeral listener is closed.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func client(ctx context.Context, c challenge, remote peer.AddrInfo) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	privateRoot, err := os.MkdirTemp("", "zephyr-v2-real-empty-block-lab-fly-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(privateRoot)
	n, err := p2p.New(p2p.Config{Network: staticTransportNetwork(),
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"}, MaxMessageBytes: transportBytes, StreamTimeout: 12 * time.Second})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.Connect(ctx, remote); err != nil {
		return err
	}
	raw, err := n.SendConsensus(ctx, remote.ID, encodeJSON(publicCommand{
		Kind: "HELLO", Challenge: c, ClientPublic: signPublic(key),
	}))
	if err != nil {
		return err
	}
	var hello publicCommand
	if decodeCanonical(raw, &hello) != nil || hello.Kind != "HELLO_ACK" || hello.Challenge != c ||
		hello.ClientPublic != "" || hello.ServerPeerID != "" || hello.Height != 0 || hello.HeaderHash != "" || hello.NoQuorumVerified {
		return errLab
	}
	g, set, anchor, err := genesisFor(hello.ServerPublic, signPublic(key))
	if err != nil || hello.NetworkID != anchor.Network.String() ||
		hello.ValidatorRoot != anchor.ValidatorRoot.String() {
		return errLab
	}
	svc, guard, err := configureService(g, set, anchor, key, n,
		filepath.Join(privateRoot, "client-signing-journal"))
	if err != nil {
		return err
	}
	defer guard.Close()
	svc.SetPeers([]peer.ID{remote.ID})
	ready := publicCommand{Kind: "READY", Challenge: c, NetworkID: anchor.Network.String(),
		ValidatorRoot: anchor.ValidatorRoot.String()}
	response, err := n.FetchLightProof(ctx, remote.ID, encodeJSON(ready))
	if err != nil {
		return err
	}
	var ack publicCommand
	if decodeCanonical(response, &ack) != nil || ack.Kind != "READY_ACK" || ack.Challenge != c {
		return errLab
	}
	_, ownID, _ := parsePublic(signPublic(key))
	proposer3, err := set.Proposer(3, 0)
	if err != nil {
		return err
	}
	clientMustTestNoQuorum := proposer3.ID == ownID
	afterHeightOne := func(snap lightapi.Snapshot) error {
		h := v2consensus.HeaderConsensusHash(snap.Header).String()
		request := publicCommand{Kind: "HEIGHT1", Challenge: c, NetworkID: anchor.Network.String(),
			ValidatorRoot: anchor.ValidatorRoot.String(), Height: 1, HeaderHash: h}
		reply, err := n.FetchLightProof(ctx, remote.ID, encodeJSON(request))
		if err != nil {
			return err
		}
		var received publicCommand
		if decodeCanonical(reply, &received) != nil || received.Kind != "HEIGHT1_ACK" ||
			received.Challenge != c {
			return errLab
		}
		return nil
	}
	afterHeightTwo := func(snap lightapi.Snapshot) error {
		negative := false
		if clientMustTestNoQuorum {
			var err error
			negative, err = noQuorumOnMissingPeer(ctx, svc, key, set)
			if err != nil || !negative {
				return errLab
			}
			// The no-quorum test is complete; restore only the explicitly
			// pinned remote so the authenticated final ACK can be sent.
			svc.SetPeers([]peer.ID{remote.ID})
		}
		request := publicCommand{Kind: "FINAL", Challenge: c, NetworkID: anchor.Network.String(),
			ValidatorRoot: anchor.ValidatorRoot.String(), Height: 2,
			HeaderHash:       v2consensus.HeaderConsensusHash(snap.Header).String(),
			NoQuorumVerified: negative}
		reply, err := n.FetchLightProof(ctx, remote.ID, encodeJSON(request))
		if err != nil {
			return err
		}
		var received publicCommand
		if decodeCanonical(reply, &received) != nil || received.Kind != "FINAL_ACK" ||
			received.Challenge != c {
			return errLab
		}
		return nil
	}
	snaps, err := drive(ctx, c, svc, set, key, afterHeightOne, afterHeightTwo)
	if err != nil {
		return err
	}
	gPublic, _ := publicGenesisJSON(g)
	ev := evidence{
		Kind: labKind, Status: "PASS", Scope: labScope, Challenge: c,
		ServerPeerID: remote.ID.String(), ClientPeerID: n.ID().String(),
		ServerPublic: hello.ServerPublic, ClientPublic: signPublic(key),
		NetworkID: anchor.Network.String(), ValidatorRoot: anchor.ValidatorRoot.String(),
		HeightOne: snaps[0], HeightTwo: snaps[1], ActualFinalizedBlocks: 2,
		NoQuorumVerified: true, IndependentOperatorCustody: false, DurableBlockRecoveryProven: false,
	}
	if clientMustTestNoQuorum {
		ev.NoQuorumProposer = "fly"
	} else {
		ev.NoQuorumProposer = "github"
	}
	if err := verifyEvidence(ev); err != nil {
		return err
	}
	public := struct {
		Proof         evidence        `json:"proof"`
		PublicGenesis json.RawMessage `json:"public_genesis"`
	}{ev, gPublic}
	fmt.Println("ZEPHYR_FLY_V2_REAL_TWO_BLOCKS_RECEIPT_JSON=" + string(encodeJSON(public)))
	return nil
}

func execute(args []string) error {
	flags := flag.NewFlagSet("v2-cross-provider-finality", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	role := flags.String("role", "", "server, client or verify")
	sha := flags.String("run-sha", "", "exact immutable approved Git source SHA")
	runID := flags.Uint64("run-id", 0, "exact GitHub Actions run ID")
	nonce := flags.String("nonce", "", "public source/run challenge nonce")
	evidencePath := flags.String("evidence", "", "absolute private server receipt or read-only verifier input")
	dial := flags.String("dial", "", "exact allowlisted WSS libp2p multiaddr")
	peerID := flags.String("expected-peer-id", "", "authenticated server libp2p PeerID")
	lab := flags.Bool("acknowledge-lab-only", false, "required on all roles")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !*lab {
		return errLab
	}
	c := challenge{Kind: labKind, RunSHA: *sha, RunID: *runID, Nonce: *nonce}
	if err := validatedChallenge(c); err != nil {
		return err
	}
	switch *role {
	case "verify":
		if *evidencePath == "" || *dial != "" || *peerID != "" {
			return errLab
		}
		path := filepath.Clean(*evidencePath)
		if !filepath.IsAbs(path) || path != *evidencePath {
			return errLab
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
		if err != nil || len(raw) > 1<<20 {
			return errLab
		}
		var e evidence
		if decodeEvidenceCanonical(raw, &e) != nil ||
			e.Challenge != c || verifyEvidence(e) != nil {
			return errLab
		}
		fmt.Println("ZEPHYR_INDEPENDENT_TWO_REAL_V2_BLOCKS_VERIFIED=PASS")
		return nil
	case "server":
		if *evidencePath == "" || *dial != "" || *peerID != "" {
			return errLab
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, probeWindow)
		defer cancel()
		return server(ctx, c, *evidencePath)
	case "client":
		if *evidencePath != "" || *dial == "" || *peerID == "" || !wssAddr.MatchString(*dial) {
			return errLab
		}
		expected, err := peer.Decode(*peerID)
		if err != nil {
			return errLab
		}
		maddr, err := ma.NewMultiaddr(*dial)
		if err != nil {
			return errLab
		}
		remote, err := peer.AddrInfoFromP2pAddr(maddr)
		if err != nil || remote.ID != expected {
			return errLab
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		return client(ctx, c, *remote)
	default:
		return errLab
	}
}
func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "V2 REAL empty-block finality LAB refused:", err)
		os.Exit(1)
	}
}
