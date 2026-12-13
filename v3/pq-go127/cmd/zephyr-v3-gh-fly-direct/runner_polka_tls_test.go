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
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func testOriginalRunnerDigest(domain string, s scope, suffix string) [32]byte {
	var raw bytes.Buffer
	raw.WriteString(domain)
	raw.WriteByte(0)
	for _, field := range []string{s.SHA, s.Run, s.Attempt, suffix} {
		fmt.Fprintf(&raw, "%d:%s;", len(field), field)
	}
	return sha256.Sum256(raw.Bytes())
}

// This fixture signs real FIPS204 evidence from four DIFFERENT lab keys.
// The production-shaped workflow instead creates each seed on a separate
// original Linux GH VM, never on this test's single local machine.
func testOriginalFourRunnerBundle(t *testing.T, s scope) pqwire.GHRunnerPolkaBundle {
	t.Helper()
	network := testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-network/1", s, "")
	target := testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-prevote/1", s, "")
	b := pqwire.GHRunnerPolkaBundle{
		SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
		Hosts: make([]pqwire.GHRunnerSignedBoot, 4),
	}
	roster := make([]pqwire.Validator, 4)
	votes := make([]pqwire.Evidence, 0, 3)
	for i := 0; i < 4; i++ {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		boot := fmt.Sprintf("abcdef%02x-1111-2222-3333-%012x", i, i+1)
		hostTarget := testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-boot-receipt/1",
			s, fmt.Sprintf("%d:%s", i, boot))
		host, err := pqwire.SignExperimental(priv, pqwire.PurposeWitness, network, 0, 1, 0, hostTarget)
		if err != nil {
			t.Fatal(err)
		}
		hostWire, err := host.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		b.Hosts[i] = pqwire.GHRunnerSignedBoot{Slot: i, BootID: boot,
			PublicKey: priv.PublicKey().Bytes(), HostZPQ: hostWire}
		roster[i] = pqwire.Validator{PublicKey: priv.PublicKey().Bytes(), Power: 1}
		if i < 3 {
			vote, err := pqwire.SignExperimental(priv, pqwire.PurposePrevote, network, 0, 1, 0, target)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, vote)
		}
	}
	root, err := pqwire.RosterCommitment(network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	qc, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, network, 0, 1, 0, target, root, roster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	b.PrevoteQC, err = qc.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestV3FourOriginalRunnerPolkaRealInnerHybridTLSFlyAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, mutation string
		allow          bool
	}{
		{name: "four source-bound boot proofs and genuine three-of-four signed polka", allow: true},
		{name: "even a valid unrelated original GH transport signer cannot impersonate", mutation: "wrong-sender"},
		{name: "complete signed polka absent", mutation: "no-bundle"},
		{name: "original GitHub sender signs forged two-of-four polka", mutation: "two-votes"},
		{name: "signed original GH sender reuses another inner TLS exporter", mutation: "wrong-exporter"},
		{name: "fourth original boot witness tampered before endorsement", mutation: "tamper-boot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1",
				RequireGHRunnerPolka: true}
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
			var bundle *pqwire.GHRunnerPolkaBundle
			original := testOriginalFourRunnerBundle(t, s)
			switch tc.mutation {
			case "no-bundle":
			case "two-votes":
				qc, err := pqwire.ParseExperimentalPhaseCertificate(original.PrevoteQC)
				if err != nil {
					t.Fatal(err)
				}
				qc.Signers = qc.Signers[:2]
				original.PrevoteQC, err = qc.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				bundle = &original
			case "tamper-boot":
				original.Hosts[3].HostZPQ[len(original.Hosts[3].HostZPQ)-1] ^= 0x80
				bundle = &original
			default:
				bundle = &original
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			serverResult := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					serverResult <- err
					return
				}
				serverResult <- serveOne(raw.(*tls.Conn), s)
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
			if tc.mutation == "wrong-exporter" {
				exporter = sha256.Sum256([]byte("previous TLS session exporter"))
			}
			var digest []byte
			if bundle != nil {
				data, err := json.Marshal(bundle)
				if err != nil {
					t.Fatal(err)
				}
				h := sha256.Sum256(data)
				digest = h[:]
			}
			if tc.mutation == "wrong-sender" {
				gh, err = mldsa.GenerateKey(mldsa.MLDSA65())
				if err != nil {
					t.Fatal(err)
				}
			}
			var nonce [32]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				t.Fatal(err)
			}
			vote, err := pqwire.SignExperimental(gh, pqwire.PurposePrevote,
				s.network(), 0, 1, 0, target("prevote", s, nonce, exporter, digest))
			if err != nil {
				t.Fatal(err)
			}
			wire, err := vote.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if err := json.NewEncoder(client).Encode(message{
				SHA: s.SHA, Run: s.Run, Attempt: s.Attempt,
				Nonce: nonce, Prevote: wire, OriginalRunnerPolka: bundle,
			}); err != nil {
				t.Fatal(err)
			}
			var ans answer
			clientErr := read(client, &ans)
			serverErr := <-serverResult
			if !tc.allow {
				if serverErr == nil {
					t.Fatal("original Fly responder wrongly accepted untrusted 3/4 source-run proof")
				}
				return
			}
			if clientErr != nil || serverErr != nil ||
				!ans.OriginalFourRunnerPolkaVerified ||
				!ans.FourDistinctSignedBootsVerified {
				t.Fatalf("real original inner TLS four-GH-key quorum refused: client=%v server=%v", clientErr, serverErr)
			}
			hash, root, err := pqwire.VerifyOriginalGHRunnerPolka(original, s.SHA, s.Run, s.Attempt)
			if err != nil || ans.OriginalRunnerPrevoteQCSHA256 != hash ||
				ans.OriginalRunnerRosterRoot != root {
				t.Fatal("Fly original host reported wrong actual 3/4 certificate or roster root")
			}
			flyWitness, err := pqwire.ParseBinary(ans.Witness)
			if err != nil {
				t.Fatal(err)
			}
			if verify(flyWitness, s, pqwire.PurposeWitness,
				target("witness", s, nonce, exporter,
					append(append([]byte(nil), wire...), digest...))) != nil {
				t.Fatal("Fly original 3/4 QC result lacked actual signed inner-TLS witness")
			}
		})
	}
}
