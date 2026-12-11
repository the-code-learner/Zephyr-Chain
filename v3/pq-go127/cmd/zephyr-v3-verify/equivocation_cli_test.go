package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func testGenesisPinnedZEV3(t *testing.T, f testCLIInput, key *mldsa.PrivateKey,
	purpose pqwire.Purpose, epoch, height, round uint64) []byte {
	t.Helper()
	a, err := pqwire.SignExperimental(
		key, purpose, f.network, epoch, height, round, [32]byte{0x12},
	)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pqwire.SignExperimental(
		key, purpose, f.network, epoch, height, round, [32]byte{0xe3},
	)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := pqwire.NewExperimentalEquivocationProof(a, b)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proof.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testRunGenesisPinnedZEV3CLI(t *testing.T, f testCLIInput, raw []byte,
	purpose, round string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	pin := filepath.Join(dir, "operator-trusted-pin.json")
	inventory := filepath.Join(dir, "untrusted-roster.json")
	cert := filepath.Join(dir, "untrusted-genesis.zgc3")
	proof := filepath.Join(dir, "untrusted-evidence.zev3")
	for path, content := range map[string][]byte{
		pin: f.pin, inventory: f.inventory, cert: f.proof, proof: raw,
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, stderr bytes.Buffer
	args := []string{
		"-trusted-pin", pin, "-inventory", inventory,
		"-certificate", cert, "-equivocation-proof", proof,
		"-equivocation-purpose", purpose, "-equivocation-round", round,
	}
	code := run(args, &out, &stderr)
	return code, out.String(), stderr.String()
}

func TestV3ReadOnlyCLIGenesisPinnedZEV3RealSignaturesNoMainnetOrSlashing(t *testing.T) {
	f := testSignedV3CLIInput(t)
	for _, tc := range []struct {
		purpose pqwire.Purpose
		name    string
	}{
		{pqwire.PurposeProposal, "proposal"},
		{pqwire.PurposePrevote, "prevote"},
		{pqwire.PurposePrecommit, "precommit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := testGenesisPinnedZEV3(t, f, f.validators[0], tc.purpose, 0, 1, 0)
			code, stdout, stderr := testRunGenesisPinnedZEV3CLI(t, f, raw, tc.name, "0")
			if code != 0 {
				t.Fatalf("genuine independently pinned genesis validator ZEV3 refused: %s", stderr)
			}
			var report equivocationSuccessDocument
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatal(err)
			}
			if !report.EquivocationVerified || report.MainnetAuthorized ||
				report.SlashingAuthorized ||
				report.EquivocationPurpose != tc.name || report.EquivocationRound != 0 ||
				report.GenesisHeight != 0 ||
				report.ValidatorPublicKey != base64.StdEncoding.EncodeToString(f.validators[0].PublicKey().Bytes()) {
				t.Fatalf("read-only proof output was ambiguous or activated unsafe policy: %+v", report)
			}
			if strings.Contains(stdout, "private_key") {
				t.Fatal("verifier leaked private custody data")
			}
		})
	}
}

func TestV3ReadOnlyCLIGenesisPinnedZEV3RejectsUntrustedSlotAndForeignKey(t *testing.T) {
	f := testSignedV3CLIInput(t)
	genuine := testGenesisPinnedZEV3(t, f, f.validators[1], pqwire.PurposePrecommit, 0, 1, 2)
	reject := func(name string, proof []byte, phase, round string, input testCLIInput) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			code, stdout, _ := testRunGenesisPinnedZEV3CLI(t, input, proof, phase, round)
			if code == 0 || stdout != "" {
				t.Fatalf("untrusted evidence passed or emitted a success report: %d %q", code, stdout)
			}
		})
	}
	reject("wrong externally selected purpose", genuine, "prevote", "2", f)
	reject("wrong externally selected round", genuine, "precommit", "3", f)
	reject("noncanonical padded round", genuine, "precommit", "02", f)
	reject("unrecognized role", genuine, "vote", "2", f)
	reject("missing round", genuine, "precommit", "", f)
	reject("crossheight signed key", testGenesisPinnedZEV3(
		t, f, f.validators[1], pqwire.PurposePrecommit, 0, 2, 2,
	), "precommit", "2", f)
	reject("crossepoch signed key", testGenesisPinnedZEV3(
		t, f, f.validators[1], pqwire.PurposePrecommit, 1, 1, 2,
	), "precommit", "2", f)
	outsider, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	reject("foreign authentic ML-DSA key not in genesis roster", testGenesisPinnedZEV3(
		t, f, outsider, pqwire.PurposePrecommit, 0, 1, 2,
	), "precommit", "2", f)
	tampered := append([]byte(nil), genuine...)
	tampered[len(tampered)-1] ^= 0x80
	reject("forged ML-DSA signature", tampered, "precommit", "2", f)
	reject("old V2 ZQC3 frame", []byte("ZQC3"), "precommit", "2", f)
	reject("trailing bytes", append(append([]byte(nil), genuine...), 0xff), "precommit", "2", f)
	bad := f
	bad.pin = bytes.Repeat([]byte("X"), maxTrustedPinBytes+1)
	reject("untrusted independent genesis pin", genuine, "precommit", "2", bad)
}
