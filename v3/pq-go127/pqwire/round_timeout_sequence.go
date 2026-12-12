package pqwire

import (
	"math"
)

// MaxExperimentalTimeoutSequenceRounds bounds the number of consecutive
// cryptographically verified round-change certificates in one offline proof.
// This is a conservative source-only verification limit, not a BFT timer.
const MaxExperimentalTimeoutSequenceRounds = 16

// MaxExperimentalTimeoutSequenceSignatures bounds the total number of
// ML-DSA-65 verifications in an untrusted batch of timeout certificates.
const MaxExperimentalTimeoutSequenceSignatures = MaxQuorumValidators

// VerifyPinnedExperimentalRoundTimeoutSequence requires a REAL >2/3 ML-DSA-65
// TIMEOUT QC for *every* skipped round in [fromRound, toRound). Certificates
// must be in strictly ascending order, with no omission, duplicate, or
// future-round substitution. Each QC is independently checked against the
// caller's exact trusted parent checkpoint, state root, and roster.
//
// IMPORTANT: these trusted pins must be obtained independently of the
// certificates, not copied from a peer or the proofs themselves. This helper
// proves only an ordered, source-level round-advance precondition; it does
// NOT show elapsed time, proposer safety, network liveness, safe unlocking,
// remote nonrollbackable signing custody, executed finality, or mainnet GO.
// In particular, a valid timeout NEVER releases a non-nil block lock.
func VerifyPinnedExperimentalRoundTimeoutSequence(
	parent ExperimentalCheckpoint,
	parentStateRoot [32]byte,
	roster []Validator,
	fromRound, toRound uint64,
	certificates []ExperimentalRoundTimeoutCertificate,
) error {
	if toRound <= fromRound || toRound == math.MaxUint64 ||
		toRound-fromRound > MaxExperimentalTimeoutSequenceRounds ||
		len(certificates) != int(toRound-fromRound) {
		return ErrExperimentalRoundTimeout
	}
	// Check the total signature budget before undertaking expensive
	// FIPS 204 verification. Individual ZTC3 parsing/verification also
	// applies its own canonical framing and signer limits.
	totalSignatures := 0
	for _, certificate := range certificates {
		if certificate.validateShape() != nil ||
			len(certificate.Signers) > MaxExperimentalTimeoutSequenceSignatures-totalSignatures {
			return ErrExperimentalRoundTimeout
		}
		totalSignatures += len(certificate.Signers)
	}
	for i, certificate := range certificates {
		round := fromRound + uint64(i) // bounded above before this loop
		if certificate.Round != round ||
			VerifyPinnedExperimentalRoundTimeoutCertificate(
				certificate, parent, parentStateRoot, roster,
			) != nil {
			return ErrExperimentalRoundTimeout
		}
	}
	return nil
}
