package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

const sourceSHA = "abcdef0123456789abcdef0123456789abcdef01"
const sourceNonce = "0123456789abcdef0123456789abcdef"

func validChallenge() challenge {
	return challenge{Kind: labKind, RunSHA: sourceSHA, RunID: 1337, Nonce: sourceNonce}
}

// TWO lab peers on ONE GitHub runner must first prove the exact REAL V2
// GlobalHeader/Runtime.Commit path over authenticated libp2p WS, including
// the lost-provider 2-of-2 negative case, before cross-provider submission.
// This test is intentionally local and proves no independent operator.
func TestRealV2TwoHeightCrossHostDriverRoundTripLocalWSS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	c := validChallenge()
	target := filepath.Join(t.TempDir(), "server-real-v2.json")
	ready := make(chan peer.AddrInfo, 1)
	completed := make(chan error, 1)
	go func() {
		completed <- serverWithReady(ctx, c, target, func(info peer.AddrInfo) {
			ready <- info
		})
	}()
	var remote peer.AddrInfo
	select {
	case remote = <-ready:
	case err := <-completed:
		t.Fatalf("server could not start: %v", err)
	case <-ctx.Done():
		t.Fatal("no real V2 WebSocket server startup")
	}
	if remote.ID == "" || len(remote.Addrs) == 0 {
		t.Fatal("server did not pin its real libp2p PeerID")
	}
	if err := client(ctx, c, remote); err != nil {
		t.Fatalf("real V2 client failed to commit two actual headers: %v", err)
	}
	select {
	case err := <-completed:
		if err != nil {
			t.Fatalf("server refused real 2-of-2 V2 finality: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("server did not finalize two real V2 blocks")
	}
	raw, err := os.ReadFile(target)
	if err != nil || len(raw) == 0 {
		t.Fatalf("public signed V2 artifact missing: %v", err)
	}
	var proof evidence
	if err := json.Unmarshal(raw, &proof); err != nil {
		t.Fatal(err)
	}
	if err := verifyEvidence(proof); err != nil {
		t.Fatalf("independent real V2 Snapshot/Certificate validation: %v", err)
	}
	// Independent verification must refuse a single-signature certificate,
	// a second-height parent rewrite and a reused first-height certificate.
	// These mutations do not alter the evidence originally captured by the
	// two locally authenticated libp2p peers.
	changed := proof
	changed.HeightTwo.Certificate.Votes = changed.HeightTwo.Certificate.Votes[:1]
	if verifyEvidence(changed) == nil {
		t.Fatal("single-signer certificate accepted as two-provider finality")
	}
	changed = proof
	changed.HeightTwo.Header.ParentHash = proof.HeightOne.Header.ParentHash
	if verifyEvidence(changed) == nil {
		t.Fatal("wrong parent linkage accepted as second committed height")
	}
	changed = proof
	changed.HeightTwo.Certificate = proof.HeightOne.Certificate
	if verifyEvidence(changed) == nil {
		t.Fatal("height-one certificate replay accepted at height two")
	}
	if proof.ActualFinalizedBlocks != 2 || !proof.NoQuorumVerified ||
		proof.IndependentOperatorCustody || proof.DurableBlockRecoveryProven {
		t.Fatal("invalid 2-height real V2/signer-custody proof scope")
	}
	if proof.HeightOne.Header.Height != 1 || proof.HeightTwo.Header.Height != 2 {
		t.Fatal("incorrect actual V2 block heights")
	}
	if err := writePublicEvidence(target, proof); err == nil {
		t.Fatal("server proof overwritten without exclusive creation")
	}
}

func TestIndependentRealV2ProofRefusesSyntheticAndTamperedAttributes(t *testing.T) {
	test := evidence{
		Kind: labKind, Status: "PASS", Scope: labScope,
		Challenge: validChallenge(), ActualFinalizedBlocks: 2,
		NoQuorumVerified: true,
	}
	if err := verifyEvidence(test); err == nil {
		t.Fatal("unverified plain fields accepted without real certificates")
	}
	for name, mutate := range map[string]func(*evidence){
		"not-finalized":          func(x *evidence) { x.ActualFinalizedBlocks = 0 },
		"operator-custody":       func(x *evidence) { x.IndependentOperatorCustody = true },
		"durable-block-recovery": func(x *evidence) { x.DurableBlockRecoveryProven = true },
		"missing-negative":       func(x *evidence) { x.NoQuorumVerified = false },
		"replayed-nonce":         func(x *evidence) { x.Challenge.Nonce = "ffffffffffffffffffffffffffffffff" },
		"wrong-scope":            func(x *evidence) { x.Scope = "mainnet-go" },
		"untrusted-proposer":     func(x *evidence) { x.NoQuorumProposer = "mainnet" },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := test
			mutate(&mutated)
			if verifyEvidence(mutated) == nil {
				t.Fatal("inconsistent real V2 proof accepted")
			}
		})
	}
}

func TestStrictRealV2PublicControlCanonicality(t *testing.T) {
	c := validChallenge()
	normal := encodeJSON(publicCommand{Kind: "HELLO", Challenge: c, ClientPublic: "test"})
	var out publicCommand
	if err := decodeCanonical(normal, &out); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{
		append([]byte(" "), normal...),
		append(normal, byte(10)),
		[]byte(`{"kind":"HELLO","kind":"HELLO"}`),
		[]byte(`{"challenge":{},"kind":"HELLO"}`),
	} {
		if decodeCanonical(data, &out) == nil {
			t.Fatal("ambiguous public control encoding accepted")
		}
	}
}
