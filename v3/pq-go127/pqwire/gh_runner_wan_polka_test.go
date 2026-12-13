package pqwire

import (
	"crypto/mldsa"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func fixtureOriginalGHFourVMPolka(t *testing.T) GHRunnerPolkaBundle {
	t.Helper()
	c := GHRunnerPolkaBundle{
		SourceSHA: strings.Repeat("a", 40), RunID: "12345", Attempt: "1",
		Hosts: make([]GHRunnerSignedBoot, 4),
	}
	network := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-network/1", c.SourceSHA, c.RunID, c.Attempt, "")
	target := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-prevote/1", c.SourceSHA, c.RunID, c.Attempt, "")
	roster := make([]Validator, 4)
	votes := make([]Evidence, 0, 3)
	for i := 0; i < 4; i++ {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		boot := fmt.Sprintf("aabbcc%02x-1111-2222-3333-%012x", i, i+1)
		hostTarget := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-boot-receipt/1",
			c.SourceSHA, c.RunID, c.Attempt, fmt.Sprintf("%d:%s", i, boot))
		hostWitness, err := SignExperimental(priv, PurposeWitness, network, 0, 1, 0, hostTarget)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := hostWitness.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		c.Hosts[i] = GHRunnerSignedBoot{Slot: i, BootID: boot,
			PublicKey: priv.PublicKey().Bytes(), HostZPQ: wire}
		roster[i] = Validator{PublicKey: priv.PublicKey().Bytes(), Power: 1}
		if i < 3 {
			vote, err := SignExperimental(priv, PurposePrevote, network, 0, 1, 0, target)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, vote)
		}
	}
	root, err := RosterCommitment(network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	qc, err := BuildExperimentalPhaseCertificate(PurposePrevote, network,
		0, 1, 0, target, root, roster, votes)
	if err != nil {
		t.Fatal(err)
	}
	c.PrevoteQC, err = qc.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOriginalGHRunnerPolkaFourSignersAndThreeVoteQC(t *testing.T) {
	b := fixtureOriginalGHFourVMPolka(t)
	got, root, err := VerifyOriginalGHRunnerPolka(b, b.SourceSHA, b.RunID, b.Attempt)
	if err != nil || got != sha256.Sum256(b.PrevoteQC) || root == ([32]byte{}) {
		t.Fatalf("genuine four-GH-runner signed boot and original 3/4 phase QC rejected: %v", err)
	}
}

func TestOriginalGHRunnerPolkaRejectsWrongRunBootReplayAndForgedRoster(t *testing.T) {
	tests := map[string]func(*GHRunnerPolkaBundle){
		"wrong source SHA":           func(b *GHRunnerPolkaBundle) { b.SourceSHA = strings.Repeat("b", 40) },
		"changed original run":       func(b *GHRunnerPolkaBundle) { b.RunID = "12346" },
		"replayed run attempt":       func(b *GHRunnerPolkaBundle) { b.Attempt = "2" },
		"duplicate boot identity":    func(b *GHRunnerPolkaBundle) { b.Hosts[2].BootID = b.Hosts[0].BootID },
		"no fourth original signer":  func(b *GHRunnerPolkaBundle) { b.Hosts = b.Hosts[:3] },
		"wrong original signer slot": func(b *GHRunnerPolkaBundle) { b.Hosts[0].Slot = 2 },
		"reordered roster":           func(b *GHRunnerPolkaBundle) { b.Hosts[0], b.Hosts[1] = b.Hosts[1], b.Hosts[0] },
		"tampered fourth signed host": func(b *GHRunnerPolkaBundle) {
			b.Hosts[3].HostZPQ = append([]byte(nil), b.Hosts[3].HostZPQ...)
			b.Hosts[3].HostZPQ[len(b.Hosts[3].HostZPQ)-1] ^= 0x80
		},
		"unadmitted signer public key": func(b *GHRunnerPolkaBundle) {
			priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			b.Hosts[2].PublicKey = priv.PublicKey().Bytes()
		},
		"two-of-four original PREVOTEs": func(b *GHRunnerPolkaBundle) {
			qc, err := ParseExperimentalPhaseCertificate(b.PrevoteQC)
			if err != nil {
				t.Fatal(err)
			}
			qc.Signers = qc.Signers[:2]
			b.PrevoteQC, err = qc.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		},
		"PRECOMMIT purpose substitution": func(b *GHRunnerPolkaBundle) {
			b.PrevoteQC = append([]byte(nil), b.PrevoteQC...)
			b.PrevoteQC[4] = byte(PurposePrecommit)
		},
		"altered original signature": func(b *GHRunnerPolkaBundle) {
			b.PrevoteQC = append([]byte(nil), b.PrevoteQC...)
			b.PrevoteQC[len(b.PrevoteQC)-1] ^= 0x20
		},
		"trailing certificate bytes": func(b *GHRunnerPolkaBundle) {
			b.PrevoteQC = append(append([]byte(nil), b.PrevoteQC...), 0xff)
		},
	}
	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			b := fixtureOriginalGHFourVMPolka(t)
			modify(&b)
			if _, _, err := VerifyOriginalGHRunnerPolka(
				b, strings.Repeat("a", 40), "12345", "1",
			); err == nil {
				t.Fatal("foreign/replayed original VM signer or invalid polka entered Fly verifier")
			}
		})
	}
}
