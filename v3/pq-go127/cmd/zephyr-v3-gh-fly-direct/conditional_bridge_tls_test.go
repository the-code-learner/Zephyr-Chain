package main

import (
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

// Genuine ML-DSA-65 signatures from four lab-held keys. Actual GH runner
// signers must separately retain their private keys until receiving the
// coordinator's authenticated PREVOTE polka; this fixture proves only the
// parser, signer identity and hybrid TLS transport verification.
func testOriginalGHConditional(t *testing.T, s scope) pqwire.GHRunnerConditionalPhaseBundle {
	t.Helper()
	network := testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-network/1", s, "")
	targetVote := testOriginalRunnerDigest("zephyr/v3/ci/gh-runner-prevote/1", s, "")
	b := pqwire.GHRunnerConditionalPhaseBundle{
		Polka: pqwire.GHRunnerPolkaBundle{
			SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
			Hosts: make([]pqwire.GHRunnerSignedBoot, 4),
		},
		PolkaWitnesses: make([][]byte, 4),
	}
	keys := make([]*mldsa.PrivateKey, 4)
	roster := make([]pqwire.Validator, 4)
	prevotes := make([]pqwire.Evidence, 3)
	precommits := make([]pqwire.Evidence, 3)
	for i := 0; i < 4; i++ {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = priv
		boot := fmt.Sprintf("abcdef%02x-1111-2222-3333-%012x", i, i+1)
		bootTarget := testOriginalRunnerDigest(
			"zephyr/v3/ci/gh-runner-boot-receipt/1", s, fmt.Sprintf("%d:%s", i, boot),
		)
		receipt, err := pqwire.SignExperimental(
			priv, pqwire.PurposeWitness, network, 0, 1, 0, bootTarget,
		)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := receipt.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		b.Polka.Hosts[i] = pqwire.GHRunnerSignedBoot{
			Slot: i, BootID: boot, PublicKey: priv.PublicKey().Bytes(), HostZPQ: wire,
		}
		roster[i] = pqwire.Validator{PublicKey: priv.PublicKey().Bytes(), Power: 1}
		if i < 3 {
			prevotes[i], err = pqwire.SignExperimental(
				priv, pqwire.PurposePrevote, network, 0, 1, 0, targetVote,
			)
			if err != nil {
				t.Fatal(err)
			}
			precommits[i], err = pqwire.SignExperimental(
				priv, pqwire.PurposePrecommit, network, 0, 1, 0, targetVote,
			)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	root, err := pqwire.RosterCommitment(network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	prevoteQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, network, 0, 1, 0, targetVote, root, roster, prevotes,
	)
	if err != nil {
		t.Fatal(err)
	}
	b.Polka.PrevoteQC, err = prevoteQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(b.Polka.PrevoteQC)
	for i, priv := range keys {
		w, err := pqwire.SignExperimental(
			priv, pqwire.PurposeWitness, network, 0, 1, 0, digest,
		)
		if err != nil {
			t.Fatal(err)
		}
		b.PolkaWitnesses[i], err = w.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
	}
	precommitQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, network, 0, 1, 0, targetVote, root, roster, precommits,
	)
	if err != nil {
		t.Fatal(err)
	}
	b.PrecommitQC, err = precommitQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestV3GHFlyConditionalOriginalFourRunnerInnerHybridTLS(t *testing.T) {
	cases := []struct {
		name, mutation string
		allow          bool
	}{
		{name: "four original keys with authentic prevote and precommit polkas", allow: true},
		{name: "two-of-four PRECOMMIT", mutation: "underquorum"},
		{name: "PREVOTE reflected as PRECOMMIT", mutation: "phase-reflection"},
		{name: "wrong original polka witness signer", mutation: "wrong-witness"},
		{name: "tampered original precommit signature", mutation: "tamper-precommit"},
		{name: "foreign source-scoped original boot provenance", mutation: "foreign-run"},
		{name: "multiple conflicting proof packet shapes", mutation: "both"},
		{name: "different inner hybrid TLS exporter", mutation: "wrong-exporter"},
		{name: "unprovisioned independent GH requester key", mutation: "wrong-sender"},
		{name: "missing full source-run packet", mutation: "no-bundle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := scope{
				SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1",
				RequireGHRunnerPolka: true,
			}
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
			bundle := testOriginalGHConditional(t, s)
			var original *pqwire.GHRunnerPolkaBundle
			var conditional *pqwire.GHRunnerConditionalPhaseBundle = &bundle
			switch tc.mutation {
			case "underquorum":
				qc, err := pqwire.ParseExperimentalPhaseCertificate(bundle.PrecommitQC)
				if err != nil {
					t.Fatal(err)
				}
				qc.Signers = qc.Signers[:2]
				bundle.PrecommitQC, err = qc.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			case "phase-reflection":
				bundle.PrecommitQC = append([]byte(nil), bundle.Polka.PrevoteQC...)
			case "wrong-witness":
				bundle.PolkaWitnesses[0] = append([]byte(nil), bundle.PolkaWitnesses[1]...)
			case "tamper-precommit":
				bundle.PrecommitQC = append([]byte(nil), bundle.PrecommitQC...)
				bundle.PrecommitQC[len(bundle.PrecommitQC)-1] ^= 0x40
			case "foreign-run":
				bundle.Polka.RunID = "54321"
			case "both":
				original = &bundle.Polka
			case "no-bundle":
				conditional = nil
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
			client, err := tls.DialWithDialer(
				&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), clientCFG,
			)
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
				exporter = sha256.Sum256([]byte("forged prior inner TLS exporter"))
			}
			if tc.mutation == "wrong-sender" {
				gh, err = mldsa.GenerateKey(mldsa.MLDSA65())
				if err != nil {
					t.Fatal(err)
				}
			}
			var digest []byte
			if original != nil || conditional != nil {
				var raw []byte
				if conditional != nil {
					raw, err = json.Marshal(conditional)
				} else {
					raw, err = json.Marshal(original)
				}
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(raw)
				digest = sum[:]
				if len(raw) > maxOriginalTransportProofBytes {
					t.Fatal("legitimate conditional packet exceeded transport bound")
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
				Nonce: nonce, Prevote: wire, OriginalRunnerPolka: original,
				OriginalConditionalPolka: conditional,
			}); err != nil {
				t.Fatal(err)
			}
			var ans answer
			clientErr := read(client, &ans)
			serverErr := <-serverResult
			if !tc.allow {
				if serverErr == nil {
					t.Fatal("Fly accepted original-host forged/underquorum conditional PRECOMMIT")
				}
				return
			}
			proof, err := verifyOriginalBridgeProof(s, nil, conditional)
			if err != nil || clientErr != nil || serverErr != nil ||
				!ans.OriginalFourRunnerPolkaVerified ||
				!ans.FourDistinctSignedBootsVerified ||
				!ans.OriginalConditionalPrecommitVerified ||
				!ans.OriginalFourPolkaWitnessesVerified ||
				ans.OriginalRunnerPrevoteQCSHA256 != proof.prevoteSHA ||
				ans.OriginalRunnerPrecommitQCSHA256 != proof.precommitSHA ||
				ans.OriginalRunnerRosterRoot != proof.rosterRoot {
				t.Fatalf("genuine two-phase remote Fly verifier rejected or lied: client=%v server=%v proof=%v", clientErr, serverErr, err)
			}
			flyWitness, err := pqwire.ParseBinary(ans.Witness)
			if err != nil || verify(flyWitness, s, pqwire.PurposeWitness,
				target("witness", s, nonce, exporter,
					append(append([]byte(nil), wire...), digest...))) != nil {
				t.Fatal("Fly's two-phase PRECOMMIT acknowledgement not signed on exact inner hybrid TLS")
			}
		})
	}
}

func TestV3GHFlyConditionalSourceRunFileFailsClosedBeforeFlyAllocation(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	b := testOriginalGHConditional(t, s)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "conditional-gh-fly-polka.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOriginalConditionalFile(s, path); err != nil {
		t.Fatal("valid original host public two-phase packet refused", err)
	}
	if _, err := readOriginalConditionalFile(scope{
		SHA: s.SHA, Run: s.Run, Attempt: "2",
	}, path); err == nil {
		t.Fatal("foreign original GH run attempt accepted before Fly allocation")
	}
	if err := os.Symlink(path, filepath.Join(dir, "alias")); err == nil {
		if _, err := readOriginalConditionalFile(s, filepath.Join(dir, "alias")); err == nil {
			t.Fatal("symlinked artifact accepted")
		}
	}
	unknown := append([]byte(nil), raw...)
	if len(unknown) < 10 {
		t.Fatal("unexpected empty fixture")
	}
	unknown = append(unknown, []byte(`{"extra":"conflicting packet"}`)...)
	if err := os.WriteFile(path, unknown, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOriginalConditionalFile(s, path); err == nil {
		t.Fatal("multiple or noncanonical JSON packet accepted before Fly")
	}
}
