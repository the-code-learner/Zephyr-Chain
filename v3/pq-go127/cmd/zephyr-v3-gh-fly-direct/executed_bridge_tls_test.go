package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Genuine FIPS204 full-body H1 fixture from four independently generated
// software keys. Real separate GH Linux VMs, actual source-commit fidelity
// and per-VM signing order were proven by workflow #49165428117; this
// fixture tests *only* the original Fly Go inner-TLS executed packet reader.
func testExecutedFlyOriginalH1(t *testing.T, s scope) (pqwire.GHRunnerExecutedPhaseBundle, pqwire.ExperimentalCheckpoint, [32]byte, [32]byte) {
	t.Helper()
	b, parent, start, tip, _ := testExecutedFlyOriginalH1WithKeys(t, s)
	return b, parent, start, tip
}

func testExecutedFlyOriginalH1WithKeys(t *testing.T, s scope) (pqwire.GHRunnerExecutedPhaseBundle, pqwire.ExperimentalCheckpoint, [32]byte, [32]byte, []*mldsa.PrivateKey) {
	t.Helper()
	network := testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-network/1", s, "")
	keys := make([]*mldsa.PrivateKey, 4)
	roster := make([]pqwire.Validator, 4)
	b := pqwire.GHRunnerExecutedPhaseBundle{
		SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
		Boots:    make([]pqwire.GHRunnerSignedBoot, 4),
		Prevotes: make([][]byte, 4), Precommits: make([][]byte, 4),
		PolkaWitnesses: make([][]byte, 4),
	}
	for i := 0; i < 4; i++ {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = priv
		pk := priv.PublicKey().Bytes()
		roster[i] = pqwire.Validator{PublicKey: pk, Power: 1}
		boot := fmt.Sprintf("abcdef%02x-1111-2222-3333-%012x", i, i+1)
		bootTarget := testOriginalRunnerDigest(
			"zephyr/v3/ci/gh-runner-boot-receipt/1", s, fmt.Sprintf("%d:%s", i, boot),
		)
		receipt, err := pqwire.SignExperimental(priv, pqwire.PurposeWitness, network, 0, 1, 0, bootTarget)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := receipt.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		b.Boots[i] = pqwire.GHRunnerSignedBoot{
			Slot: i, BootID: boot, PublicKey: pk, HostZPQ: wire,
		}
	}
	root, err := pqwire.RosterCommitment(network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	accounts := []pqwire.ExperimentalAccount{
		{PublicKey: sender.PublicKey().Bytes(), Balance: 23},
		{PublicKey: recipient.PublicKey().Bytes(), Balance: 0},
	}
	initial, err := pqwire.ExperimentalAccountsRoot(network, accounts)
	if err != nil {
		t.Fatal(err)
	}
	parent := pqwire.ExperimentalCheckpoint{
		Network: network, Height: 0, ActiveEpoch: 0, ActiveRosterRoot: root,
		BlockHash: testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-executed-parent/1", s, ""),
	}
	tx, err := pqwire.SignExperimentalTransfer(sender, network, 0, 1, 1, 7, recipient.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	_, state, err := pqwire.ExecuteExperimentalTransfers(network, 0, 1, accounts, []pqwire.ExperimentalTransfer{tx})
	if err != nil {
		t.Fatal(err)
	}
	body, err := pqwire.ExperimentalTransfersRoot(network, 0, 1, []pqwire.ExperimentalTransfer{tx})
	if err != nil {
		t.Fatal(err)
	}
	header := pqwire.ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 1, ParentHash: parent.BlockHash,
		StateRoot: state, TransfersRoot: body, RosterRoot: root,
	}
	targetBlock, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	proposerKey, err := pqwire.ExperimentalScheduledProposer(network, 0, 1, 0, root, roster)
	if err != nil {
		t.Fatal(err)
	}
	var proposer *mldsa.PrivateKey
	for _, key := range keys {
		if bytes.Equal(proposerKey, key.PublicKey().Bytes()) {
			proposer = key
		}
	}
	if proposer == nil {
		t.Fatal("no scheduled ORIGINAL proposer")
	}
	proposal, err := pqwire.SignExperimental(proposer, pqwire.PurposeProposal, network, 0, 1, 0, targetBlock)
	if err != nil {
		t.Fatal(err)
	}
	b.Candidate = pqwire.ExperimentalProposedCandidate{
		Parent: parent, ParentStateRoot: initial, ParentAccounts: accounts,
		ActiveRoster: roster, Header: header, Transfers: []pqwire.ExperimentalTransfer{tx}, Proposal: proposal,
	}
	makeVotes := func(p pqwire.Purpose) ([][]byte, []byte) {
		t.Helper()
		wires := make([][]byte, 4)
		original := make([]pqwire.Evidence, 4)
		for i, key := range keys {
			vote, err := pqwire.SignExperimental(key, p, network, 0, 1, 0, targetBlock)
			if err != nil {
				t.Fatal(err)
			}
			original[i] = vote
			wires[i], err = vote.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		}
		qc, err := pqwire.BuildExperimentalPhaseCertificate(
			p, network, 0, 1, 0, targetBlock, root, roster, original[:3],
		)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := qc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return wires, raw
	}
	b.Prevotes, b.PrevoteQC = makeVotes(pqwire.PurposePrevote)
	b.Precommits, b.PrecommitQC = makeVotes(pqwire.PurposePrecommit)
	digest := sha256.Sum256(b.PrevoteQC)
	for i, key := range keys {
		ack, err := pqwire.SignExperimental(key, pqwire.PurposeWitness, network, 0, 1, 0, digest)
		if err != nil {
			t.Fatal(err)
		}
		b.PolkaWitnesses[i], err = ack.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pqwire.VerifyOriginalGHRunnerExecutedPhases(
		b, parent, initial, state, s.SHA, s.Run, s.Attempt,
	); err != nil {
		t.Fatalf("valid real executed packet not verified: %v", err)
	}
	return b, parent, initial, state, keys
}

func TestV3GHFlyExecutedH1RequiresRemoteOperatorPinsBeforeInnerTLS(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1", RequireGHRunnerPolka: true}
	b, parent, start, tip := testExecutedFlyOriginalH1(t, s)
	if _, err := verifyOriginalExecutedBridgeProof(s, &b); err == nil {
		t.Fatal("Fly accepted peer-provided genesis pins without independent admission")
	}
	s.RequireExecutedProof = true
	if _, err := verifyOriginalExecutedBridgeProof(s, &b); err == nil {
		t.Fatal("Fly accepted missing authenticated parent/roster/account roots")
	}
	s.ExecutedParentPin = parent
	s.ExecutedParentStateRoot = start
	if _, err := verifyOriginalExecutedBridgeProof(s, &b); err == nil {
		t.Fatal("Fly accepted missing independently expected post-state root")
	}
	s.ExecutedTipStateRoot = tip
	s.ExecutedTipBlockHash = b.Candidate.Proposal.Target
	proof, err := verifyOriginalExecutedBridgeProof(s, &b)
	if err != nil || !proof.executed || !proof.conditional ||
		proof.executedRoot != tip || proof.executedHash != b.Candidate.Proposal.Target ||
		proof.prevoteSHA != sha256.Sum256(b.PrevoteQC) ||
		proof.precommitSHA != sha256.Sum256(b.PrecommitQC) {
		t.Fatalf("genuine executed H1 externally pinned packet refused: %v %+v", err, proof)
	}
	s.ExecutedTipStateRoot[0] ^= 1
	if _, err := verifyOriginalExecutedBridgeProof(s, &b); err == nil {
		t.Fatal("Fly accepted false independently pinned executed final root")
	}
	s.ExecutedTipStateRoot = tip
	s.ExecutedTipBlockHash[0] ^= 1
	if _, err := verifyOriginalExecutedBridgeProof(s, &b); err == nil {
		t.Fatal("Fly accepted a different H1 block despite matching account state root")
	}
}

func TestV3GHFlyOriginalExecutedH1RealInnerHybridTLSExporterAndFlyMLDSAWitness(t *testing.T) {
	for _, tc := range []struct {
		name, mutation string
		ok             bool
	}{
		{name: "pinned executed H1 with genuine original keys, four polka witnesses and inner hybrid TLS", ok: true},
		{name: "false executed state root", mutation: "false-state"},
		{name: "wallet signature forged", mutation: "forged-wallet"},
		{name: "unscheduled proposer", mutation: "wrong-proposer"},
		{name: "two-of-four canonical PRECOMMIT", mutation: "underquorum"},
		{name: "legacy challenge proof cannot replace required executed block", mutation: "legacy"},
		{name: "mixed incompatible old and executed source-run packets", mutation: "mixed"},
		{name: "unprovisioned independent parent pin", mutation: "missing-pins"},
		{name: "wrong inner hybrid TLS exporter", mutation: "wrong-exporter"},
		{name: "unprovisioned GH transport key", mutation: "wrong-sender"},
		{name: "changed signed original boot identity", mutation: "forged-boot"},
		{name: "changed source run attempt", mutation: "replay-run"},
		{name: "Fly receiver not explicitly authorized for executed packet", mutation: "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1", RequireGHRunnerPolka: true, RequireExecutedProof: true}
			b, parent, start, tip := testExecutedFlyOriginalH1(t, s)
			s.ExecutedParentPin, s.ExecutedParentStateRoot, s.ExecutedTipStateRoot = parent, start, tip
			s.ExecutedTipBlockHash = b.Candidate.Proposal.Target
			certB64, keyB64, certPEM := fixturePEM(t)
			cfg, err := serverConfig(certB64, keyB64)
			if err != nil {
				t.Fatal(err)
			}
			gh, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			s.PinnedGHKeyHash = sha256.Sum256(gh.PublicKey().Bytes())
			var legacy *pqwire.GHRunnerConditionalPhaseBundle
			switch tc.mutation {
			case "false-state":
				b.Candidate.Header.StateRoot[0] ^= 1
			case "forged-wallet":
				b.Candidate.Transfers[0].Signature[0] ^= 1
			case "wrong-proposer":
				b.Candidate.Proposal.Signature[0] ^= 1
			case "underquorum":
				qc, err := pqwire.ParseExperimentalPhaseCertificate(b.PrecommitQC)
				if err != nil {
					t.Fatal(err)
				}
				qc.Signers = qc.Signers[:2]
				b.PrecommitQC, err = qc.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			case "forged-boot":
				b.Boots[0].HostZPQ[22] ^= 1
			case "replay-run":
				b.Attempt = "2"
			case "legacy":
				legacyBundle := testOriginalGHConditional(t, s)
				legacy = &legacyBundle
			case "mixed":
				legacyBundle := testOriginalGHConditional(t, s)
				legacy = &legacyBundle
			case "missing-pins":
				s.ExecutedParentStateRoot = [32]byte{}
			case "disabled":
				s.RequireExecutedProof = false
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			result := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					result <- err
					return
				}
				result <- serveOne(raw.(*tls.Conn), s)
			}()
			cliCFG, err := clientConfig(certPEM)
			if err != nil {
				t.Fatal(err)
			}
			client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cliCFG)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(10 * time.Second))
			exporter, err := hybrid(client, true)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mutation == "wrong-exporter" {
				exporter = sha256.Sum256([]byte("forged prior hybrid TLS connection"))
			}
			if tc.mutation == "wrong-sender" {
				gh, err = mldsa.GenerateKey(mldsa.MLDSA65())
				if err != nil {
					t.Fatal(err)
				}
			}
			var executed *pqwire.GHRunnerExecutedPhaseBundle = &b
			if tc.mutation == "legacy" {
				executed = nil
			}
			// A malicious sender can sign a packet without validating it:
			// the REMOTE Go receiver must re-execute before any response.
			var digest []byte
			if executed != nil {
				data, err := json.Marshal(executed)
				if err != nil {
					t.Fatal(err)
				}
				if len(data) > maxExecutedTransportProofBytes {
					t.Fatal("actual signed H1 packet exceeds bound")
				}
				h := sha256.New()
				h.Write([]byte(executedPacketBindingDomain))
				h.Write([]byte{0})
				h.Write(data)
				digest = h.Sum(nil)
			} else if legacy != nil {
				data, err := json.Marshal(legacy)
				if err != nil {
					t.Fatal(err)
				}
				h := sha256.Sum256(data)
				digest = h[:]
			}
			var nonce [32]byte
			if _, err = rand.Read(nonce[:]); err != nil {
				t.Fatal(err)
			}
			vote, err := pqwire.SignExperimental(
				gh, pqwire.PurposePrevote, s.network(), 0, 1, 0,
				target("prevote", s, nonce, exporter, digest),
			)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := vote.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if err := json.NewEncoder(client).Encode(message{
				SHA: s.SHA, Run: s.Run, Attempt: s.Attempt, Nonce: nonce,
				Prevote: wire, OriginalConditionalPolka: legacy, OriginalExecutedBlock: executed,
			}); err != nil {
				t.Fatal(err)
			}
			var response answer
			clientErr := read(client, &response)
			serverErr := <-result
			if !tc.ok {
				if serverErr == nil {
					t.Fatal("Fly accepted forged, downgraded or unpinned executed H1")
				}
				return
			}
			if clientErr != nil || serverErr != nil ||
				!response.OriginalFourRunnerPolkaVerified ||
				!response.OriginalConditionalPrecommitVerified ||
				!response.OriginalExecutedBlockVerified ||
				!response.OriginalFourPolkaWitnessesVerified ||
				response.OriginalRunnerPrevoteQCSHA256 != sha256.Sum256(b.PrevoteQC) ||
				response.OriginalRunnerPrecommitQCSHA256 != sha256.Sum256(b.PrecommitQC) ||
				response.OriginalExecutedBlockHash != b.Candidate.Proposal.Target ||
				response.OriginalExecutedStateRoot != tip {
				t.Fatalf("pinned original Fly Go inner hybrid TLS H1 verification failed: read=%v serve=%v response=%+v", clientErr, serverErr, response)
			}
			witness, err := pqwire.ParseBinary(response.Witness)
			if err != nil || verify(witness, s, pqwire.PurposeWitness,
				target("witness", s, nonce, exporter,
					append(append([]byte(nil), wire...), digest...))) != nil {
				t.Fatal("Fly did not sign independent original ML-DSA witness bound to executed H1 packet and inner TLS exporter")
			}
		})
	}
}

func TestV3GHFlyExecutedPublicArtifactPreflightDoesNotSelfPinOrAcceptAmbiguousJSON(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1", RequireGHRunnerPolka: true, RequireExecutedProof: true}
	b, parent, start, tip := testExecutedFlyOriginalH1(t, s)
	s.ExecutedParentPin, s.ExecutedParentStateRoot, s.ExecutedTipStateRoot = parent, start, tip
	s.ExecutedTipBlockHash = b.Candidate.Proposal.Target
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "executed-h1-original-public.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOriginalExecutedFile(s, p); err != nil {
		t.Fatalf("genuine source H1 preflight refused: %v", err)
	}
	if _, err := readOriginalExecutedFile(scope{SHA: s.SHA, Run: s.Run, Attempt: s.Attempt}, p); err == nil {
		t.Fatal("peer-supplied state pins bypassed independent preflight")
	}
	for name, invalid := range map[string][]byte{
		"duplicate top-level SourceSHA": bytes.Replace(raw, []byte(`"SourceSHA":`), []byte(`"SourceSHA":"wrong","SourceSHA":`), 1),
		"duplicate nested Amount":       bytes.Replace(raw, []byte(`"Amount":7`), []byte(`"Amount":9,"Amount":7`), 1),
		"invalid UTF8":                  append(append([]byte(nil), raw...), 0xff),
		"multiple documents":            append(append([]byte(nil), raw...), raw...),
		"overlarge public body":         bytes.Repeat([]byte("X"), maxExecutedTransportProofBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(invalid, raw) {
				t.Fatal("mutation fixture did not change")
			}
			if err := os.WriteFile(p, invalid, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readOriginalExecutedFile(s, p); err == nil {
				t.Fatal("Fly executed proof preflight accepted malformed/ambiguous signed public JSON")
			}
		})
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(filepath.Dir(p), "symlink")
	if err := os.Symlink(p, sym); err == nil {
		if _, err := readOriginalExecutedFile(s, sym); err == nil {
			t.Fatal("symlinked proof file trusted")
		}
	}
}
