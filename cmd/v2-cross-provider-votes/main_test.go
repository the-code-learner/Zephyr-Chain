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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/consensus"
	p2p "github.com/zephyr-chain/zephyr-chain/internal/v2/network/p2p"
)

const sampleSHA = "abcdef0123456789abcdef0123456789abcdef01"
const sampleNonce = "0123456789abcdef0123456789abcdef"

func sampleChallenge() challenge {
	return challenge{Kind: kind, RunSHA: sampleSHA, RunID: 1337, Nonce: sampleNonce}
}

func createTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func makeTestCertificate(t *testing.T, server, client *ecdsa.PrivateKey, c challenge, height uint64) string {
	t.Helper()
	_, set, anchor, err := pinnedGenesis(p256Public(server), p256Public(client))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := consensus.SignVote(server, anchor.Network, height, 0, syntheticHeader(anchor.Network, c, height))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := consensus.SignVote(client, anchor.Network, height, 0, syntheticHeader(anchor.Network, c, height))
	if err != nil {
		t.Fatal(err)
	}
	cert := consensus.Certificate{Network: anchor.Network, Height: height, Round: 0,
		HeaderHash: syntheticHeader(anchor.Network, c, height), Votes: []consensus.Vote{v1, v2}}
	if err := set.VerifyCertificate(cert); err != nil {
		t.Fatal(err)
	}
	raw, err := cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func TestSyntheticHeaderRequiresBothIndependentProviderKeys(t *testing.T) {
	one, two := createTestKey(t), createTestKey(t)
	_, set, anchor, err := pinnedGenesis(p256Public(one), p256Public(two))
	if err != nil {
		t.Fatal(err)
	}
	if anchor.Network == transportNetwork() {
		t.Fatal("transport network and signed genesis network MUST be separate")
	}
	c := sampleChallenge()
	for _, height := range []uint64{1, 2} {
		packed := makeTestCertificate(t, one, two, c, height)
		if err := verifyCertificate(set, c, height, packed); err != nil {
			t.Fatal(err)
		}
		raw, _ := hex.DecodeString(packed)
		cert, _ := consensus.ParseCertificate(raw)
		cert.Votes = cert.Votes[:1]
		if !errors.Is(set.VerifyCertificate(cert), consensus.ErrInsufficientPower) {
			t.Fatal("ONE cloud provider alone reached the 2-of-2 threshold")
		}
		if err := verifyCertificate(set, c, height+1, packed); err == nil {
			t.Fatal("certificate replayed into another height")
		}
		bad := c
		bad.Nonce = "ffffffffffffffffffffffffffffffff"
		if err := verifyCertificate(set, bad, height, packed); err == nil {
			t.Fatal("synthetic signed vote accepted under wrong challenge")
		}
	}
}

func TestSigningJournalRejectsConflictingSyntheticHeader(t *testing.T) {
	key := createTestKey(t)
	net := transportNetwork()
	s, err := newSigner(key, net, filepath.Join(t.TempDir(), "signer"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	c := sampleChallenge()
	if _, err := s.vote(c, 1); err != nil {
		t.Fatal(err)
	}
	// Identical vote intent is safe; a second signature may differ because
	// ECDSA is randomized but remains on the same journalled header.
	if _, err := s.vote(c, 1); err != nil {
		t.Fatal(err)
	}
	other := c
	other.Nonce = "ffffffffffffffffffffffffffffffff"
	if _, err := s.vote(other, 1); !errors.Is(err, consensus.ErrSigningConflict) {
		t.Fatalf("cross-round or nonce equivocation was not refused: %v", err)
	}
	if _, err := s.vote(c, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.vote(c, 1); !errors.Is(err, consensus.ErrSigningConflict) {
		t.Fatal("stale signed vote accepted after second height")
	}
}

func TestEvidenceRejectsForgedSignerAndWrongScope(t *testing.T) {
	one, two := createTestKey(t), createTestKey(t)
	c := sampleChallenge()
	_, _, anchor, err := pinnedGenesis(p256Public(one), p256Public(two))
	if err != nil {
		t.Fatal(err)
	}
	id1 := "12D3KooWCbsZDTEeJ3T13tWEZSknocK4D9DfN6J5kUMXECTEPyMq"
	id2 := "12D3KooWPL4eFoWoiSzLZ5rtoBxiMjKnp6jT1s74dLMD61GgWudV"
	e := evidence{
		Kind: kind, Status: "PASS", Scope: scope, Challenge: c,
		ServerPeerID: id1, ClientPeerID: id2,
		ServerPublic: p256Public(one), ClientPublic: p256Public(two),
		NetworkID: anchor.Network.String(), ValidatorRoot: anchor.ValidatorRoot.String(),
		HeightOneCertificateHex: makeTestCertificate(t, one, two, c, 1),
		HeightTwoCertificateHex: makeTestCertificate(t, one, two, c, 2),
	}
	if err := verifyEvidence(e); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*evidence){
		func(x *evidence) { x.Scope = "real-production-bft-finality" },
		func(x *evidence) { x.ActualFinalizedBlocks = 2 },
		func(x *evidence) { x.IndependentOperatorCustody = true },
		func(x *evidence) { x.ServerPeerID = x.ClientPeerID },
		func(x *evidence) {
			if x.ValidatorRoot[0] == 'f' {
				x.ValidatorRoot = "0" + x.ValidatorRoot[1:]
			} else {
				x.ValidatorRoot = "f" + x.ValidatorRoot[1:]
			}
		},
		func(x *evidence) { x.HeightOneCertificateHex = x.HeightTwoCertificateHex },
		func(x *evidence) { x.ClientPublic = x.ServerPublic },
		func(x *evidence) { x.Challenge.Nonce = "ffffffffffffffffffffffffffffffff" },
		func(x *evidence) {
			x.HeightTwoCertificateHex = x.HeightTwoCertificateHex[:len(x.HeightTwoCertificateHex)-2]
		},
	} {
		copy := e
		mutate(&copy)
		if verifyEvidence(copy) == nil {
			t.Fatal("tampered public evidence accepted")
		}
	}
}

func TestWSSCanonicalJSONAndNoDuplicateKeys(t *testing.T) {
	c := sampleChallenge()
	payload := marshalMessage(message{Kind: "HELLO", Challenge: c, ClientPublic: p256Public(createTestKey(t))})
	var got message
	if err := canonicalDecode(payload, &got); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		append([]byte(" "), payload...),
		append(payload, 10),
		bytes.Replace(payload, []byte(`"kind":"HELLO"`), []byte(`"kind":"HELLO","kind":"HELLO"`), 1),
		[]byte(`{"kind":"HELLO","challenge":{}}`),
		bytes.Repeat([]byte{1}, 16<<10+1),
	} {
		if canonicalDecode(bad, &got) == nil {
			t.Fatal("noncanonical or duplicate JSON accepted")
		}
	}
}

func TestTwoRealLocalLibp2pPeersExchangeSignedSyntheticCertificates(t *testing.T) {
	key := createTestKey(t)
	c := sampleChallenge()
	private := t.TempDir()
	s := &serverSession{challenge: c, key: key, public: p256Public(key), privateDir: private,
		evidencePath: filepath.Join(private, "server-proof.json")}
	node, err := p2p.New(p2p.Config{
		Network: transportNetwork(), ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"},
		MaxMessageBytes: 16 << 10, StreamTimeout: 12 * time.Second,
		Handlers: p2p.Handlers{Consensus: s.handle},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	defer func() {
		if s.signer != nil {
			_ = s.signer.close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := connect(ctx, c, node.AddrInfo()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	var proof evidence
	if s.certs[0] == "" || s.certs[1] == "" {
		s.mu.Unlock()
		t.Fatal("both votes not signed")
	}
	proof = evidence{
		Kind: kind, Status: "PASS", Scope: scope, Challenge: c,
		ServerPeerID: node.ID().String(),
		// In the local client test we cannot retrieve its ID from the
		// stdout client marker. This tests certificate signatures separately.
		ClientPeerID: "12D3KooWPL4eFoWoiSzLZ5rtoBxiMjKnp6jT1s74dLMD61GgWudV",
		ServerPublic: s.public, ClientPublic: s.clientPublic,
		NetworkID: s.anchor.Network.String(), ValidatorRoot: s.anchor.ValidatorRoot.String(),
		HeightOneCertificateHex: s.certs[0], HeightTwoCertificateHex: s.certs[1],
	}
	s.mu.Unlock()
	if err := verifyEvidence(proof); err != nil {
		t.Fatal(err)
	}
	if err := writeEvidence(s.evidencePath, proof); err != nil {
		t.Fatal(err)
	}
	if err := writeEvidence(s.evidencePath, proof); err == nil {
		t.Fatal("proof overwritten")
	}
	raw, err := os.ReadFile(s.evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	var recorded evidence
	if err := json.Unmarshal(raw, &recorded); err != nil || recorded != proof {
		t.Fatal("evidence changed")
	}
}
