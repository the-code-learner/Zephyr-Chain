package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Every GitHub runner retains its private ML-DSA-65 key in its own process.
// The additional PUBLIC ZPQ3 PRECOMMIT is detached from the existing eight-
// field JSON PREVOTE receipt, so the existing OIDC-bound Cloudflare receipt
// schema and already deployed edge Worker are not silently changed.
//
// Deliberately research-only: PRECOMMIT here is signed independently at a
// static test challenge, not after witnessing a live PREVOTE QC/polka. This
// is NOT a safe BFT state machine, an execution-verified block or finality.
func signedIndependentPrecommit(key *mldsa.PrivateKey, c challenge) ([]byte, error) {
	if key == nil || c.validate() != nil {
		return nil, errRunnerEvidence
	}
	vote, err := pqwire.SignExperimental(
		key, pqwire.PurposePrecommit, c.network(), 0, 1, 0, c.target(),
	)
	if err != nil {
		return nil, errRunnerEvidence
	}
	wire, err := vote.MarshalBinary()
	if err != nil || len(wire) != pqwire.WireSize {
		return nil, errRunnerEvidence
	}
	return wire, nil
}

func writeIndependentPrecommit(path string, key *mldsa.PrivateKey, c challenge) error {
	if path == "" {
		return errRunnerEvidence
	}
	wire, err := signedIndependentPrecommit(key, c)
	if err != nil {
		return errRunnerEvidence
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(wire); err != nil {
		return err
	}
	return f.Sync()
}

// Public phase evidence is read only from four fixed, regular, non-symlinked
// paths. Never accept caller-selected arbitrary host files or private keys.
func readIndependentPrecommit(dir string) ([][]byte, error) {
	if dir == "" {
		return nil, errRunnerEvidence
	}
	raw := make([][]byte, 4)
	for i := range raw {
		path := filepath.Join(dir, fmt.Sprintf("precommit-%d.zpq3", i))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(pqwire.WireSize) {
			return nil, errRunnerEvidence
		}
		raw[i], err = os.ReadFile(path)
		if err != nil || len(raw[i]) != pqwire.WireSize {
			return nil, errRunnerEvidence
		}
	}
	return raw, nil
}

// verifyIndependentTwoPhaseRunnerProof verifies original four signed source,
// run and host identities first. The exact SAME four ephemeral ML-DSA keys
// must sign source-pinned PRECOMMIT votes as signed PREVOTE and boot receipts.
// Signed evidence is sent via GitHub artifacts, never live peer connections.
// No peer may introduce a second roster or self-asserted independent root.
func verifyIndependentTwoPhaseRunnerProof(
	c challenge, receipts []runnerReceipt, precommitWire [][]byte,
) (runnerReport, error) {
	report, err := verifyReceipts(c, receipts)
	if err != nil || len(precommitWire) != 4 {
		return runnerReport{}, errRunnerEvidence
	}
	roster := make([]pqwire.Validator, 4)
	votes := make([]pqwire.Evidence, 4)
	for i := range precommitWire {
		if len(precommitWire[i]) != pqwire.WireSize {
			return runnerReport{}, errRunnerEvidence
		}
		prevote, err := pqwire.ParseBinary(receipts[i].PrevoteZPQ)
		if err != nil {
			return runnerReport{}, errRunnerEvidence
		}
		precommit, err := pqwire.ParseBinary(precommitWire[i])
		if err != nil || verifyEvidence(precommit, pqwire.PurposePrecommit, c, c.target()) != nil ||
			!bytes.Equal(prevote.PublicKey, precommit.PublicKey) {
			return runnerReport{}, errRunnerEvidence
		}
		votes[i] = precommit
		roster[i] = pqwire.Validator{
			PublicKey: append([]byte(nil), prevote.PublicKey...),
			Power:     1,
		}
	}
	root, err := pqwire.RosterCommitment(c.network(), 0, roster)
	if err != nil || hex.EncodeToString(root[:]) != report.QuorumRosterRoot {
		return runnerReport{}, errRunnerEvidence
	}
	// Three genuine 3/4 signatures, same source/run/target/round, with a
	// strict different ML-DSA purpose from the previously proven PREVOTE QC.
	qc, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, c.network(), 0, 1, 0,
		c.target(), root, roster, votes[:3],
	)
	if err != nil {
		return runnerReport{}, errRunnerEvidence
	}
	wire, err := qc.MarshalBinary()
	if err != nil {
		return runnerReport{}, errRunnerEvidence
	}
	reparsed, err := pqwire.ParseExperimentalPhaseCertificate(wire)
	if err != nil || pqwire.VerifyPinnedExperimentalPhaseCertificate(
		reparsed, pqwire.PurposePrecommit, c.network(), 0, 1, 0,
		c.target(), root, roster,
	) != nil {
		return runnerReport{}, errRunnerEvidence
	}
	if _, err = pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, c.network(), 0, 1, 0,
		c.target(), root, roster, votes[:2],
	); err == nil {
		return runnerReport{}, errRunnerEvidence
	}
	sum := sha256.Sum256(wire)
	report.PrecommitQCDigest = hex.EncodeToString(sum[:])
	report.ThreeOfFourTwoPhaseVerified = true
	report.TwoOfFourPrecommitRejected = true
	report.Protocol = "zephyr/v3/ML-DSA-65/source-only/github-multi-runner-two-phase"
	return report, nil
}
