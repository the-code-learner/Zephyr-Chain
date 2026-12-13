package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func fixtureOriginalGHConditionalPhases(t *testing.T) GHRunnerConditionalPhaseBundle {
	t.Helper()
	polka := GHRunnerPolkaBundle{
		SourceSHA: strings.Repeat("a", 40), RunID: "12345", Attempt: "1",
		Hosts: make([]GHRunnerSignedBoot, 4),
	}
	network := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-network/1",
		polka.SourceSHA, polka.RunID, polka.Attempt, "")
	target := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-prevote/1",
		polka.SourceSHA, polka.RunID, polka.Attempt, "")
	keys := make([]*mldsa.PrivateKey, 4)
	roster := make([]Validator, 4)
	prevotes := make([]Evidence, 3)
	commits := make([]Evidence, 3)
	for i := 0; i < 4; i++ {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = priv
		boot := fmt.Sprintf("aabbcc%02x-1111-2222-3333-%012x", i, i+1)
		bootTarget := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-boot-receipt/1",
			polka.SourceSHA, polka.RunID, polka.Attempt, fmt.Sprintf("%d:%s", i, boot))
		hostProof, err := SignExperimental(priv, PurposeWitness, network, 0, 1, 0, bootTarget)
		if err != nil {
			t.Fatal(err)
		}
		hostWire, err := hostProof.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		polka.Hosts[i] = GHRunnerSignedBoot{
			Slot: i, BootID: boot, PublicKey: priv.PublicKey().Bytes(), HostZPQ: hostWire,
		}
		roster[i] = Validator{PublicKey: priv.PublicKey().Bytes(), Power: 1}
		if i < 3 {
			prevotes[i], err = SignExperimental(priv, PurposePrevote, network, 0, 1, 0, target)
			if err != nil {
				t.Fatal(err)
			}
			commits[i], err = SignExperimental(priv, PurposePrecommit, network, 0, 1, 0, target)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	root, err := RosterCommitment(network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	prevoteQC, err := BuildExperimentalPhaseCertificate(
		PurposePrevote, network, 0, 1, 0, target, root, roster, prevotes,
	)
	if err != nil {
		t.Fatal(err)
	}
	polka.PrevoteQC, err = prevoteQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(polka.PrevoteQC)
	witnesses := make([][]byte, 4)
	for i, key := range keys {
		w, err := SignExperimental(key, PurposeWitness, network, 0, 1, 0, digest)
		if err != nil {
			t.Fatal(err)
		}
		witnesses[i], err = w.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
	}
	precommitQC, err := BuildExperimentalPhaseCertificate(
		PurposePrecommit, network, 0, 1, 0, target, root, roster, commits,
	)
	if err != nil {
		t.Fatal(err)
	}
	commitWire, err := precommitQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return GHRunnerConditionalPhaseBundle{
		Polka: polka, PrecommitQC: commitWire, PolkaWitnesses: witnesses,
	}
}

func TestOriginalGHConditionalPhasesFourOriginalKeysAndBothThreeOfFourQuorums(t *testing.T) {
	b := fixtureOriginalGHConditionalPhases(t)
	prevote, precommit, root, err := VerifyOriginalGHRunnerConditionalPhases(
		b, b.Polka.SourceSHA, b.Polka.RunID, b.Polka.Attempt,
	)
	if err != nil || prevote != sha256.Sum256(b.Polka.PrevoteQC) ||
		precommit != sha256.Sum256(b.PrecommitQC) || root == ([32]byte{}) {
		t.Fatalf("genuine two-phase original-key research proof refused: %v", err)
	}
}

func TestOriginalGHConditionalPhasesRejectsReplaysSubstitutionAndUnderquorum(t *testing.T) {
	cases := map[string]func(*GHRunnerConditionalPhaseBundle){
		"missing original polka witness": func(b *GHRunnerConditionalPhaseBundle) {
			b.PolkaWitnesses[3] = nil
		},
		"duplicate witness from another original key": func(b *GHRunnerConditionalPhaseBundle) {
			b.PolkaWitnesses[3] = append([]byte(nil), b.PolkaWitnesses[2]...)
		},
		"modified witness signature": func(b *GHRunnerConditionalPhaseBundle) {
			b.PolkaWitnesses[1] = append([]byte(nil), b.PolkaWitnesses[1]...)
			b.PolkaWitnesses[1][len(b.PolkaWitnesses[1])-1] ^= 0x80
		},
		"wrong QC digest despite valid signed witness": func(b *GHRunnerConditionalPhaseBundle) {
			b.PolkaWitnesses[0] = append([]byte(nil), b.Polka.Hosts[0].HostZPQ...)
		},
		"absent precommit QC": func(b *GHRunnerConditionalPhaseBundle) {
			b.PrecommitQC = nil
		},
		"underquorum two PRECOMMIT votes": func(b *GHRunnerConditionalPhaseBundle) {
			qc, err := ParseExperimentalPhaseCertificate(b.PrecommitQC)
			if err != nil {
				t.Fatal(err)
			}
			qc.Signers = qc.Signers[:2]
			b.PrecommitQC, err = qc.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		},
		"PREVOTE-as-PRECOMMIT reflection": func(b *GHRunnerConditionalPhaseBundle) {
			b.PrecommitQC = append([]byte(nil), b.Polka.PrevoteQC...)
		},
		"tampered PRECOMMIT signature": func(b *GHRunnerConditionalPhaseBundle) {
			b.PrecommitQC = append([]byte(nil), b.PrecommitQC...)
			b.PrecommitQC[len(b.PrecommitQC)-1] ^= 0x40
		},
		"trailing PRECOMMIT data": func(b *GHRunnerConditionalPhaseBundle) {
			b.PrecommitQC = append(append([]byte(nil), b.PrecommitQC...), 0xff)
		},
		"replay foreign original GH run": func(b *GHRunnerConditionalPhaseBundle) {
			b.Polka.RunID = "54321"
		},
		"forge original host boot evidence": func(b *GHRunnerConditionalPhaseBundle) {
			b.Polka.Hosts[1].HostZPQ = append([]byte(nil), b.Polka.Hosts[1].HostZPQ...)
			b.Polka.Hosts[1].HostZPQ[0] ^= 0x10
		},
		"two-of-four PREVOTE cannot justify PRECOMMIT": func(b *GHRunnerConditionalPhaseBundle) {
			qc, err := ParseExperimentalPhaseCertificate(b.Polka.PrevoteQC)
			if err != nil {
				t.Fatal(err)
			}
			qc.Signers = qc.Signers[:2]
			b.Polka.PrevoteQC, err = qc.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		},
		"no independent four-host roster": func(b *GHRunnerConditionalPhaseBundle) {
			b.Polka.Hosts = b.Polka.Hosts[:3]
		},
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			b := fixtureOriginalGHConditionalPhases(t)
			modify(&b)
			_, _, _, err := VerifyOriginalGHRunnerConditionalPhases(
				b, strings.Repeat("a", 40), "12345", "1",
			)
			if err == nil {
				t.Fatal("foreign, replayed or underquorum original two-phase proof passed")
			}
		})
	}
}

func TestOriginalGHConditionalPhasesRequiresExactTrustedRun(t *testing.T) {
	b := fixtureOriginalGHConditionalPhases(t)
	_, _, _, err := VerifyOriginalGHRunnerConditionalPhases(
		b, strings.Repeat("a", 40), "12345", "2",
	)
	if err == nil || !bytes.Equal(b.Polka.Hosts[0].PublicKey, b.Polka.Hosts[0].PublicKey) {
		t.Fatal("replayed run attempt passed")
	}
}
