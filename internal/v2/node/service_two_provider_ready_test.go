package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	v2consensus "github.com/zephyr-chain/zephyr-chain/internal/v2/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/genesis"
	p2p "github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/types"
	"github.com/zephyr-chain/zephyr-chain/internal/v2/worldstate"
)

type twoProviderLabNode struct {
	transport *p2p.Node
	service   *Service
	guard     *v2consensus.DurableSigningGuard
	key       *ecdsa.PrivateKey
}

func (n *twoProviderLabNode) close() {
	if n.guard != nil {
		_ = n.guard.Close()
	}
	if n.transport != nil {
		_ = n.transport.Close()
	}
}

func createTwoProviderLabNodes(t *testing.T) (genesis.Config, [2]twoProviderLabNode) {
	t.Helper()
	var keys [2]*ecdsa.PrivateKey
	g := genesis.Config{
		Version:     genesis.ProtocolVersion,
		ChainName:   "two-independent-v2-lab-signer-fixture-not-mainnet",
		GenesisUnix: 1, InitialShardCount: 1, MaxShardCount: 1, NativeSymbol: "ZPH",
	}
	for i := range keys {
		var err error
		keys[i], err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := elliptic.Marshal(elliptic.P256(), keys[i].PublicKey.X, keys[i].PublicKey.Y)
		g.Validators = append(g.Validators, genesis.Validator{
			ID:                 types.ValidatorIDFromPublicKey(pub),
			ConsensusPublicKey: pub, VotingPower: 1,
		})
	}
	set, err := g.ValidatorSet()
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := g.TrustAnchor()
	if err != nil {
		t.Fatal(err)
	}
	native, err := g.NativeTokenID()
	if err != nil {
		t.Fatal(err)
	}
	var nodes [2]twoProviderLabNode
	for i, key := range keys {
		transport, err := p2p.New(p2p.Config{
			Network:         anchor.Network,
			ListenAddrs:     []string{"/ip4/127.0.0.1/tcp/0/ws"},
			MaxMessageBytes: MaxNetworkMessageBytes,
			StreamTimeout:   10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		states := map[uint32]worldstate.Backend{0: worldstate.NewMemory()}
		if err := genesis.SeedStates(g, states); err != nil {
			_ = transport.Close()
			t.Fatal(err)
		}
		runtime, err := NewRuntime(anchor.Network, native, anchor.ValidatorRoot, states, 2)
		if err != nil {
			_ = transport.Close()
			t.Fatal(err)
		}
		id := g.Validators[i].ID
		guard, err := v2consensus.OpenDurableSigningGuard(
			filepath.Join(t.TempDir(), fmt.Sprintf("signer-%d", i)), anchor.Network, id,
		)
		if err != nil {
			_ = transport.Close()
			t.Fatal(err)
		}
		service, err := NewProtectedService(runtime, set, key, transport, guard)
		if err != nil {
			_ = guard.Close()
			_ = transport.Close()
			t.Fatal(err)
		}
		nodes[i] = twoProviderLabNode{
			transport: transport, service: service, guard: guard, key: key,
		}
	}
	return g, nodes
}

// This is a true V2 Runtime.Commit test over real /ws streams with signed
// GlobalHeaders, two different voting keys and fsynced signing journals.
// Both peers are on the SAME GitHub CI VM; no cross-provider proof is claimed.
func TestTwoRealV2LabValidatorsFinalizeHeightsOneAndTwoOverWS(t *testing.T) {
	g, nodes := createTwoProviderLabNodes(t)
	for i := range nodes {
		defer nodes[i].close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for i := range nodes {
		other := 1 - i
		if err := nodes[i].transport.Connect(ctx, nodes[other].transport.AddrInfo()); err != nil {
			t.Fatal(err)
		}
		nodes[i].service.SetPeers([]peer.ID{nodes[other].transport.ID()})
	}
	set, err := g.ValidatorSet()
	if err != nil {
		t.Fatal(err)
	}
	if v2consensus.QuorumPower(2) != 2 {
		t.Fatal("two 1-power validators did not require BOTH signatures")
	}
	var lastHash types.Hash
	for height := uint64(1); height <= 2; height++ {
		expectedProposer, err := set.Proposer(height, 0)
		if err != nil {
			t.Fatal(err)
		}
		proposer := -1
		for i, key := range nodes {
			id, idErr := validatorID(key.key)
			if idErr != nil {
				t.Fatal(idErr)
			}
			if id == expectedProposer.ID {
				proposer = i
			}
		}
		if proposer < 0 {
			t.Fatalf("no scheduled proposer at height %d", height)
		}
		snapshot, err := nodes[proposer].service.Propose(ctx)
		if err != nil {
			t.Fatalf("V2 signed two-validator real commit at height %d: %v", height, err)
		}
		if snapshot.Header.Height != height || len(snapshot.Certificate.Votes) != 2 ||
			snapshot.Validate() != nil || set.VerifyCertificate(snapshot.Certificate) != nil {
			t.Fatalf("invalid finalized V2 header/certificate at height %d", height)
		}
		headerHash := v2consensus.HeaderConsensusHash(snapshot.Header)
		if height == 2 && headerHash == lastHash {
			t.Fatal("two committed heights had the same consensus header hash")
		}
		lastHash = headerHash
		for i, node := range nodes {
			if node.service.Runtime.Height != height {
				t.Fatalf("node %d failed to commit real V2 height %d, got %d",
					i, height, node.service.Runtime.Height)
			}
			latest, err := node.service.LatestSnapshot()
			if err != nil || latest.Validate() != nil ||
				latest.Header.Height != height ||
				v2consensus.HeaderConsensusHash(latest.Header) != headerHash {
				t.Fatalf("node %d lacks independently verified V2 real QC for %d: %v", i, height, err)
			}
		}
	}
}

// A real proposal with only ONE available signer must not finalize an actual
// block or increment committed height. Losing a provider is never success.
func TestTwoRealV2LabValidatorsRefuseSingleSignerQuorum(t *testing.T) {
	g, nodes := createTwoProviderLabNodes(t)
	for i := range nodes {
		defer nodes[i].close()
	}
	set, err := g.ValidatorSet()
	if err != nil {
		t.Fatal(err)
	}
	expectedProposer, err := set.Proposer(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	proposer := -1
	for i, node := range nodes {
		id, e := validatorID(node.key)
		if e != nil {
			t.Fatal(e)
		}
		if id == expectedProposer.ID {
			proposer = i
		}
	}
	if proposer < 0 {
		t.Fatal("no scheduled height-one proposer")
	}
	// Zero peers: the proposer signs with its own local key, but it MUST
	// fail before V2 Runtime.Commit because quorum requires both public keys.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = nodes[proposer].service.Propose(ctx)
	if !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("one remaining provider incorrectly finalized: %v", err)
	}
	for i, node := range nodes {
		if node.service.Runtime.Height != 0 {
			t.Fatalf("node %d finalized without a 2-of-2 quorum", i)
		}
		if _, err := node.service.LatestSnapshot(); !errors.Is(err, ErrNoSnapshot) {
			t.Fatalf("node %d exposed a finalized checkpoint after failed quorum: %v", i, err)
		}
	}
}
