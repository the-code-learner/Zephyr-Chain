package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Every H1/H2 vote and polka witness here is a GENUINE ML-DSA-65 signature
// from one of the SAME four original fixture keys. Source proof chronology,
// distinct physical signers, external genesis and remote HSM are NOT asserted.
func testOriginalExecutedH1H2TLSFixture(t *testing.T, s scope) (pqwire.GHRunnerExecutedTwoHeightBundle, scope, *mldsa.PrivateKey) {
	t.Helper()
	gh, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	s.PinnedGHKeyHash = sha256.Sum256(gh.PublicKey().Bytes())
	h1, parent, start, tip, keys := testExecutedFlyOriginalH1WithKeys(t, s)
	network := h1.Candidate.Header.Network
	roster := h1.Candidate.ActiveRoster
	root := h1.Candidate.Header.RosterRoot
	post, postRoot, err := pqwire.ExecuteExperimentalTransfers(
		network, 0, 1, h1.Candidate.ParentAccounts, h1.Candidate.Transfers,
	)
	if err != nil || postRoot != tip {
		t.Fatal("invalid original signed H1 wallet execution fixture")
	}
	body, err := pqwire.ExperimentalTransfersRoot(network, 0, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	h2 := pqwire.ExperimentalProposedCandidate{
		Parent: pqwire.ExperimentalCheckpoint{
			Network: network, Height: 1, ActiveEpoch: 0,
			ActiveRosterRoot: root, BlockHash: h1.Candidate.Proposal.Target,
		},
		ParentStateRoot: tip, ParentAccounts: post, ActiveRoster: roster,
		Header: pqwire.ExperimentalBlockHeader{
			Network: network, Epoch: 0, Height: 2,
			ParentHash: h1.Candidate.Proposal.Target, RosterRoot: root,
			StateRoot: tip, TransfersRoot: body,
		},
	}
	targetBlock, err := h2.Header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	scheduled, err := pqwire.ExperimentalScheduledProposer(network, 0, 2, 0, root, roster)
	if err != nil {
		t.Fatal(err)
	}
	var proposer *mldsa.PrivateKey
	for _, key := range keys {
		if bytes.Equal(scheduled, key.PublicKey().Bytes()) {
			proposer = key
		}
	}
	if proposer == nil {
		t.Fatal("no original H2 proposer")
	}
	h2.Proposal, err = pqwire.SignExperimental(
		proposer, pqwire.PurposeProposal, network, 0, 2, 0, targetBlock,
	)
	if err != nil {
		t.Fatal(err)
	}
	b := pqwire.GHRunnerExecutedTwoHeightBundle{
		H1: h1, H2: h2,
		H2Prevotes: make([][]byte, 4), H2Precommits: make([][]byte, 4),
		H2PolkaWitnesses: make([][]byte, 4),
	}
	makeVotes := func(p pqwire.Purpose) ([][]byte, []byte) {
		t.Helper()
		wires := make([][]byte, 4)
		original := make([]pqwire.Evidence, 4)
		for i, key := range keys {
			original[i], err = pqwire.SignExperimental(key, p, network, 0, 2, 0, targetBlock)
			if err != nil {
				t.Fatal(err)
			}
			wires[i], err = original[i].MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		}
		qc, err := pqwire.BuildExperimentalPhaseCertificate(
			p, network, 0, 2, 0, targetBlock, root, roster, original[:3],
		)
		if err != nil {
			t.Fatal(err)
		}
		qcWire, err := qc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return wires, qcWire
	}
	b.H2Prevotes, b.H2PrevoteQC = makeVotes(pqwire.PurposePrevote)
	b.H2Precommits, b.H2PrecommitQC = makeVotes(pqwire.PurposePrecommit)
	digest := sha256.Sum256(b.H2PrevoteQC)
	for i, key := range keys {
		w, err := pqwire.SignExperimental(key, pqwire.PurposeWitness, network, 0, 2, 0, digest)
		if err != nil {
			t.Fatal(err)
		}
		b.H2PolkaWitnesses[i], err = w.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
	}
	s.RequireGHRunnerPolka = true
	pins := operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
		GHRequesterSHA256: s.PinnedGHKeyHash, H0: parent,
		H0StateRoot: start, H1BlockHash: h1.Candidate.Proposal.Target,
		H1StateRoot: tip, H2BlockHash: targetBlock, H2StateRoot: tip,
	}
	signed, externalOperatorKeyPin := testSignOperatorTwoHeightPins(t, s, pins)
	adminJSON, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	s, err = parseProviderOperatorEnrollment(
		s, hex.EncodeToString(externalOperatorKeyPin[:]),
		base64.StdEncoding.EncodeToString(adminJSON),
	)
	if err != nil {
		t.Fatalf("independent test operator failed pre-server source-bound H0-H1-H2 key enrollment: %v", err)
	}
	if _, err := verifyOriginalExecutedTwoHeightBridgeProof(s, &b); err != nil {
		t.Fatalf("genuine two-height original-key evidence failed preflight: %v", err)
	}
	return b, s, gh
}

func TestV3GHFlyExecutedH1H2RealInnerHybridTLSOriginalKeysAndRemotePins(t *testing.T) {
	for _, tc := range []struct {
		name, mutation string
		accept         bool
	}{
		{name: "both signed heights authenticated by INNER X25519MLKEM768 TLS and original keys", accept: true},
		{name: "remote H2 block not independently pinned", mutation: "missing-h2-block"},
		{name: "remote H1 parent state not independently pinned", mutation: "missing-parent"},
		{name: "H2 tip state independently conflicts", mutation: "foreign-h2-state"},
		{name: "H1 wallet altered", mutation: "wallet"},
		{name: "H2 original proposer forged", mutation: "proposer"},
		{name: "H2 original PREVOTE substituted", mutation: "foreign-voter"},
		{name: "H2 two-of-four PREVOTE QC", mutation: "2-of-4"},
		{name: "H2 PRECOMMIT QC reflected from PREVOTE", mutation: "cross-phase"},
		{name: "H2 original witness forged", mutation: "witness"},
		{name: "H2 inconsistent ancestry", mutation: "ancestry"},
		{name: "H2 original committee power substituted", mutation: "roster"},
		{name: "H2 unexpected wallet transfer", mutation: "extra-transfer"},
		{name: "H2 mode not explicitly enabled", mutation: "disabled"},
		{name: "H2 source lacks verified off-path operator enrollment", mutation: "no-operator-enrollment"},
		{name: "H2 source lacks independently trusted operator fingerprint", mutation: "no-operator-key"},
		{name: "H2 falsely treats GH request key as independent operator", mutation: "self-signed-operator"},
		{name: "H2 operator key wrongly aliases an original validator", mutation: "validator-as-operator"},
		{name: "H1-only downgrade despite mandatory H2", mutation: "h1-downgrade"},
		{name: "mixed H1 and H2 proof injection", mutation: "mixed"},
		{name: "wrong INNER TLS exporter in signed GH transport", mutation: "exporter"},
		{name: "wrong GH transport signer key", mutation: "sender"},
		{name: "attempt to advertise production", mutation: "production"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
			b, s, gh := testOriginalExecutedH1H2TLSFixture(t, s)
			switch tc.mutation {
			case "missing-h2-block":
				s.ExecutedH2BlockHash = [32]byte{}
			case "missing-parent":
				s.ExecutedParentStateRoot = [32]byte{}
			case "foreign-h2-state":
				s.ExecutedH2StateRoot[0] ^= 0x80
			case "wallet":
				b.H1.Candidate.Transfers[0].Amount++
			case "proposer":
				b.H2.Proposal.Signature[10] ^= 1
			case "foreign-voter":
				b.H2Prevotes[0] = b.H2Prevotes[1]
			case "2-of-4":
				qc, err := pqwire.ParseExperimentalPhaseCertificate(b.H2PrevoteQC)
				if err != nil {
					t.Fatal(err)
				}
				qc.Signers = qc.Signers[:2]
				b.H2PrevoteQC, err = qc.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			case "cross-phase":
				b.H2PrecommitQC = append([]byte(nil), b.H2PrevoteQC...)
			case "witness":
				b.H2PolkaWitnesses[3][150] ^= 1
			case "ancestry":
				b.H2.Parent.BlockHash[0] ^= 1
			case "roster":
				b.H2.ActiveRoster[0].Power = 99
			case "extra-transfer":
				b.H2.Transfers = append(b.H2.Transfers, b.H1.Candidate.Transfers[0])
			case "disabled":
				s.RequireExecutedH2 = false
			case "no-operator-enrollment":
				s.OperatorPinEnrollmentVerified = false
			case "no-operator-key":
				s.OperatorPinAuthoritySHA256 = [32]byte{}
			case "self-signed-operator":
				s.OperatorPinAuthoritySHA256 = s.PinnedGHKeyHash
			case "validator-as-operator":
				s.OperatorPinAuthoritySHA256 = sha256.Sum256(b.H1.Boots[0].PublicKey)
			}
			certB64, keyB64, certPEM := fixturePEM(t)
			cfg, err := serverConfig(certB64, keyB64)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			served := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					served <- err
					return
				}
				served <- serveOne(raw.(*tls.Conn), s)
			}()
			clientCFG, err := clientConfig(certPEM)
			if err != nil {
				t.Fatal(err)
			}
			client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), clientCFG)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(10 * time.Second))
			exporter, err := hybrid(client, true)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mutation == "exporter" {
				exporter = sha256.Sum256([]byte("forged unrelated hybrid connection"))
			}
			if tc.mutation == "sender" {
				gh, err = mldsa.GenerateKey(mldsa.MLDSA65())
				if err != nil {
					t.Fatal(err)
				}
			}
			msg := message{
				SHA: s.SHA, Run: s.Run, Attempt: s.Attempt, OriginalExecutedTwoHeight: &b,
			}
			pinDomain := executedTwoHeightBindingDomain
			// A malicious sender may use a valid signed H1 packet while
			// trying to downgrade the receiver from compulsory H2 proof.
			if tc.mutation == "h1-downgrade" {
				msg.OriginalExecutedTwoHeight = nil
				msg.OriginalExecutedBlock = &b.H1
				pinDomain = executedPacketBindingDomain
			} else if tc.mutation == "mixed" {
				msg.OriginalExecutedBlock = &b.H1
			}
			var public any = msg.OriginalExecutedTwoHeight
			if msg.OriginalExecutedTwoHeight == nil {
				public = msg.OriginalExecutedBlock
			}
			raw, err := json.Marshal(public)
			if err != nil || len(raw) > maxOriginalExecutedTwoHeightTransportBytes {
				t.Fatal("test signed original public packet exceeds TLS cap", err)
			}
			h := sha256.New()
			h.Write([]byte(pinDomain))
			h.Write([]byte{0})
			h.Write(raw)
			digest := h.Sum(nil)
			if _, err = rand.Read(msg.Nonce[:]); err != nil {
				t.Fatal(err)
			}
			signature, err := pqwire.SignExperimental(
				gh, pqwire.PurposePrevote, s.network(), 0, 1, 0,
				target("prevote", s, msg.Nonce, exporter, digest),
			)
			if err != nil {
				t.Fatal(err)
			}
			msg.Prevote, err = signature.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			msg.Production = tc.mutation == "production"
			if err := json.NewEncoder(client).Encode(msg); err != nil {
				t.Fatal(err)
			}
			var received answer
			clientErr := read(client, &received)
			serverErr := <-served
			if !tc.accept {
				if serverErr == nil {
					t.Fatal("remote Go Fly server accepted unpinned, downgraded or forged original H1->H2")
				}
				return
			}
			if clientErr != nil || serverErr != nil ||
				!received.OriginalExecutedH2Verified ||
				!received.OriginalExecutedBlockVerified ||
				!received.OriginalConditionalPrecommitVerified ||
				!received.OriginalFourRunnerPolkaVerified ||
				received.OriginalH2BlockHash != s.ExecutedH2BlockHash ||
				received.OriginalH2StateRoot != s.ExecutedH2StateRoot ||
				received.OriginalH2PrevoteQCSHA256 != sha256.Sum256(b.H2PrevoteQC) ||
				received.OriginalH2PrecommitQCSHA256 != sha256.Sum256(b.H2PrecommitQC) ||
				received.OriginalExecutedBlockHash != s.ExecutedTipBlockHash ||
				received.OriginalExecutedStateRoot != s.ExecutedTipStateRoot {
				t.Fatalf("H1-H2 verified remote TLS signed response mismatch: client=%v server=%v response=%+v", clientErr, serverErr, received)
			}
			witness, err := pqwire.ParseBinary(received.Witness)
			if err != nil || verify(witness, s, pqwire.PurposeWitness,
				target("witness", s, msg.Nonce, exporter,
					append(append([]byte(nil), msg.Prevote...), digest...))) != nil {
				t.Fatal("remote Fly ML-DSA witness not bound to BOTH executed heights and inner TLS exporter")
			}
		})
	}
}

func TestV3GHFlyExecutedH1H2PublicPreflightStrictNoSelfPin(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	b, s, _ := testOriginalExecutedH1H2TLSFixture(t, s)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "original-signed-h1-h2.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOriginalExecutedTwoHeightFile(s, path); err != nil {
		t.Fatalf("valid original signed H1/H2 remote public preflight failed: %v", err)
	}
	fail := func(name string, data []byte, trust scope) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readOriginalExecutedTwoHeightFile(trust, path); err == nil {
				t.Fatal("untrusted public packet or authority pin was accepted")
			}
		})
	}
	absent := s
	absent.ExecutedH2BlockHash = [32]byte{}
	fail("missing externally trusted H2 pin", raw, absent)
	fail("unknown JSON field", append([]byte(`{"Unknown":true,"H1":null}`), '\n'), s)
	fail("duplicate source field", bytes.Replace(raw, []byte(`"H2Prevotes":`), []byte(`"H2Prevotes":[],"H2Prevotes":`), 1), s)
	fail("trailing multiple JSON documents", append(append([]byte(nil), raw...), raw...), s)
	fail("invalid UTF8", append(append([]byte(nil), raw...), 0xff), s)
	fail("over budget", bytes.Repeat([]byte("X"), maxOriginalExecutedTwoHeightTransportBytes+1), s)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(path), "aliased-original-two-heights")
	if os.Symlink(path, alias) == nil {
		if _, err := readOriginalExecutedTwoHeightFile(s, alias); err == nil {
			t.Fatal("symlinked H1-H2 peer evidence bypassed strict preflight")
		}
	}
}
