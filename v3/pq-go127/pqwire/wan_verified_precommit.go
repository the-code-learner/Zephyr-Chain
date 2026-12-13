package pqwire

import (
	"bytes"
	"context"
)

// SignWANPinnedVerifiedPrecommit is a narrow, source-only bridge between an
// independently trust-pinned incoming WAN PREVOTE polka and the existing
// execution-verified, persistent-JOURNAL-contract PRECOMMIT signer.
//
// The new WAN gate authenticates a real 3/4 original signer PREVOTE QC and
// an exporter/challenge-bound signed receipt. It NEVER grants raw signing
// permission, swaps to an inbound roster, invents votes, or bypasses the
// protected journal's CAS and verified executed-candidate admission.
//
// The signer/provider must independently anchor the parent, executed state
// root, roster and expected original transport identity. A CI mock journal,
// a copyable local ML-DSA private key or a certificate enrolled only by the
// caller is NOT independent custody or safe BFT/mainnet finality.
func (s *ExperimentalVerifiedCandidateSigner) SignWANPinnedVerifiedPrecommit(
	ctx context.Context,
	candidate ExperimentalProposedCandidate,
	pin ExperimentalWANFourSignerPin,
	qcWire, signedReceiptWire []byte,
) (Evidence, error) {
	if s == nil || s.privateKey == nil || s.journal == nil ||
		ctx == nil || ctx.Err() != nil ||
		pin.Network != s.network ||
		pin.Epoch != s.epoch ||
		pin.Height != s.height ||
		pin.Height != candidate.Header.Height ||
		pin.Network != candidate.Header.Network ||
		pin.Epoch != candidate.Header.Epoch ||
		pin.Round != candidate.Proposal.Round ||
		pin.RosterRoot != candidate.Header.RosterRoot ||
		len(pin.Roster) != len(candidate.ActiveRoster) ||
		len(pin.Roster) != ExperimentalWANFourSignerCount {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	// The transport pin and candidate's local roster must be identical.
	// A root taken from a remote packet or a committee reordered to
	// smuggle in an unauthorized signer must never authorize PRECOMMIT.
	for i := range pin.Roster {
		if pin.Roster[i].Power != candidate.ActiveRoster[i].Power ||
			!bytes.Equal(pin.Roster[i].PublicKey, candidate.ActiveRoster[i].PublicKey) {
			return Evidence{}, ErrExperimentalProposalAdmission
		}
	}
	// Verify actual executed transfers, correct parent and active proposer
	// before requesting any new signature.
	target, err := VerifyPinnedExperimentalCandidateForPrevote(candidate)
	if err != nil || target != pin.Target {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(
		pin, qcWire, signedReceiptWire,
	); err != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	qc, err := ParseExperimentalPhaseCertificate(qcWire)
	if err != nil {
		return Evidence{}, ErrExperimentalProposalAdmission
	}
	// Reuse the authoritative phase signer and provider-side atomic CAS:
	// PREVOTE intent, conservative lock, independently re-executed state,
	// journal floor, canonical QC, revision and readback are all rechecked.
	// The caller receives no standalone or unguarded signature API.
	return s.SignVerifiedPrecommit(ctx, candidate, qc)
}
