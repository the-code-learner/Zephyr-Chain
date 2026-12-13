package pqwire

import (
	"bytes"
	"crypto/sha256"
)

// GHRunnerConditionalPhaseBundle is a PUBLIC, source-scoped two-phase
// research proof. Witnesses sign the precise genuine PREVOTE QC digest with
// each original validator key; they do not prove causal ordering, executed
// state, durable signing intent, or independent operator custody.
type GHRunnerConditionalPhaseBundle struct {
	Polka          GHRunnerPolkaBundle
	PrecommitQC    []byte
	PolkaWitnesses [][]byte
}

// VerifyOriginalGHRunnerConditionalPhases independently verifies an original
// four-host boot/roster/PREVOTE proof, all four original-key acknowledgements
// of the exact 3/4 PREVOTE QC, and a 3/4 PRECOMMIT QC from that same roster.
// The original GH identities are self-assembled CI identities, NOT genesis
// authority. A witness acknowledges the polka cryptographically but does NOT
// establish that PRECOMMIT happened after delivery or that any candidate was
// executed. The caller must enforce genuine causality and trusted state.
func VerifyOriginalGHRunnerConditionalPhases(
	b GHRunnerConditionalPhaseBundle, sourceSHA, runID, attempt string,
) ([32]byte, [32]byte, [32]byte, error) {
	var zero [32]byte
	if len(b.PolkaWitnesses) != ExperimentalWANFourSignerCount ||
		len(b.PrecommitQC) != phaseCertificateHeaderSize+3*certificateEntrySize {
		return zero, zero, zero, ErrGHRunnerPolka
	}
	// The first verifier rejects foreign scope, missing original signed
	// boot evidence, duplicate identities, bad roster and 2/4 PREVOTE.
	prevoteDigest, root, err := VerifyOriginalGHRunnerPolka(
		b.Polka, sourceSHA, runID, attempt,
	)
	if err != nil {
		return zero, zero, zero, ErrGHRunnerPolka
	}
	network := ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-network/1", sourceSHA, runID, attempt, "",
	)
	target := ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-prevote/1", sourceSHA, runID, attempt, "",
	)
	roster := make([]Validator, ExperimentalWANFourSignerCount)
	for i, host := range b.Polka.Hosts {
		if len(b.PolkaWitnesses[i]) != WireSize {
			return zero, zero, zero, ErrGHRunnerPolka
		}
		w, err := ParseBinary(b.PolkaWitnesses[i])
		if err != nil ||
			!bytes.Equal(w.PublicKey, host.PublicKey) ||
			w.Purpose != PurposeWitness ||
			w.Network != network || w.Epoch != 0 ||
			w.Height != 1 || w.Round != 0 ||
			w.Target != prevoteDigest ||
			w.VerifyCryptographic(network, 0, PurposeWitness) != nil {
			return zero, zero, zero, ErrGHRunnerPolka
		}
		roster[i] = Validator{PublicKey: append([]byte(nil), host.PublicKey...), Power: 1}
	}
	qc, err := ParseExperimentalPhaseCertificate(b.PrecommitQC)
	if err != nil || len(qc.Signers) != 3 ||
		VerifyPinnedExperimentalPhaseCertificate(
			qc, PurposePrecommit, network, 0, 1, 0, target, root, roster,
		) != nil {
		return zero, zero, zero, ErrGHRunnerPolka
	}
	return prevoteDigest, sha256.Sum256(b.PrecommitQC), root, nil
}
