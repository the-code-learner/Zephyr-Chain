package pqwire

// Original-run GH multi-VM -> Fly research proof. The roster is assembled
// from real source-bound signatures, not a governance-trusted validator set.
// A pinned, OIDC-provisioned GH transport key must separately ENDORSE the
// complete bundle hash in the inner hybrid TLS signed PREVOTE. Never treat
// this helper as independent membership, custody, execution or BFT finality.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

var ErrGHRunnerPolka = errors.New("invalid or unendorsed original GitHub multi-runner PREVOTE polka")

var ghRunnerBootID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

type GHRunnerSignedBoot struct {
	Slot       int
	BootID     string
	PublicKey  []byte
	HostZPQ    []byte
}

type GHRunnerPolkaBundle struct {
	SourceSHA string
	RunID     string
	Attempt   string
	Hosts     []GHRunnerSignedBoot
	PrevoteQC []byte
}

func ghRunnerValidSource(sha, run, attempt string) bool {
	if len(sha) != 40 {
		return false
	}
	raw, err := hex.DecodeString(sha)
	if err != nil || len(raw) != 20 || hex.EncodeToString(raw) != sha {
		return false
	}
	for _, s := range []string{run, attempt} {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
			return false
		}
	}
	return true
}

// Mirrors the existing source-only zephyr-v3-runner-evidence original GH
// signing transcript byte-for-byte; never accept a peer-selected digest.
func ghRunnerSourceTarget(domain, sha, run, attempt, suffix string) [32]byte {
	var buf bytes.Buffer
	buf.WriteString(domain)
	buf.WriteByte(0)
	for _, field := range []string{sha, run, attempt, suffix} {
		fmt.Fprintf(&buf, "%d:%s;", len(field), field)
	}
	return sha256.Sum256(buf.Bytes())
}

// VerifyOriginalGHRunnerPolka authenticates exact one-run four original
// signed Linux boot identity claims and a canonical genuine 3/4 ML-DSA-65
// PREVOTE QC. A Linux boot UUID is signed *by the runner itself*, NOT a
// provider attestation of separate physical hardware or autonomous custody.
// The assembled roster is NOT trusted genesis. Only a separate original
// OIDC-enrolled GH transport signer endorsing this exact bundle hash can
// authorize it for the disposable Fly source lab.
func VerifyOriginalGHRunnerPolka(
	b GHRunnerPolkaBundle, sourceSHA, runID, attempt string,
) ([32]byte, [32]byte, error) {
	if !ghRunnerValidSource(sourceSHA, runID, attempt) ||
		b.SourceSHA != sourceSHA || b.RunID != runID ||
		b.Attempt != attempt || len(b.Hosts) != 4 ||
		len(b.PrevoteQC) != phaseCertificateHeaderSize+3*certificateEntrySize {
		return [32]byte{}, [32]byte{}, ErrGHRunnerPolka
	}
	network := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-network/1", sourceSHA, runID, attempt, "")
	target := ghRunnerSourceTarget("zephyr/v3/ci/gh-runner-prevote/1", sourceSHA, runID, attempt, "")
	boots := make(map[string]bool, 4)
	roster := make([]Validator, 4)
	for slot, host := range b.Hosts {
		if host.Slot != slot || len(host.PublicKey) != PublicKeySize ||
			len(host.HostZPQ) != WireSize ||
			!ghRunnerBootID.MatchString(host.BootID) ||
			host.BootID == "00000000-0000-0000-0000-000000000000" ||
			boots[host.BootID] {
			return [32]byte{}, [32]byte{}, ErrGHRunnerPolka
		}
		boots[host.BootID] = true
		hostTarget := ghRunnerSourceTarget(
			"zephyr/v3/ci/gh-runner-boot-receipt/1",
			sourceSHA, runID, attempt, fmt.Sprintf("%d:%s", slot, host.BootID),
		)
		original, err := ParseBinary(host.HostZPQ)
		if err != nil ||
			!bytes.Equal(original.PublicKey, host.PublicKey) ||
			original.Purpose != PurposeWitness || original.Network != network ||
			original.Epoch != 0 || original.Height != 1 || original.Round != 0 ||
			original.Target != hostTarget ||
			original.VerifyCryptographic(network, 0, PurposeWitness) != nil {
			return [32]byte{}, [32]byte{}, ErrGHRunnerPolka
		}
		roster[slot] = Validator{PublicKey: append([]byte(nil), host.PublicKey...), Power: 1}
	}
	root, err := RosterCommitment(network, 0, roster)
	if err != nil {
		return [32]byte{}, [32]byte{}, ErrGHRunnerPolka
	}
	qc, err := ParseExperimentalPhaseCertificate(b.PrevoteQC)
	if err != nil || len(qc.Signers) != 3 ||
		VerifyPinnedExperimentalPhaseCertificate(
			qc, PurposePrevote, network, 0, 1, 0, target, root, roster,
		) != nil {
		return [32]byte{}, [32]byte{}, ErrGHRunnerPolka
	}
	return sha256.Sum256(b.PrevoteQC), root, nil
}
