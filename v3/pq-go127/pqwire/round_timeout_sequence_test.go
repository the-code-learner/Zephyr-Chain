package pqwire

import (
	"errors"
	"math"
	"testing"
)

func cloneRoundTimeoutSequence(in []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
	out := append([]ExperimentalRoundTimeoutCertificate(nil), in...)
	for i := range out {
		out[i].Signers = append([]IndexedVote(nil), in[i].Signers...)
		for j := range out[i].Signers {
			out[i].Signers[j].Signature = append([]byte(nil), in[i].Signers[j].Signature...)
		}
	}
	return out
}

func TestV3RoundTimeoutSequenceRequiresEveryGenuineOrderedMLDSAQuorum(t *testing.T) {
	f := testExecutedFixture(t)
	const start, end uint64 = 2, 5
	proofs := make([]ExperimentalRoundTimeoutCertificate, 0, end-start)
	for round := start; round < end; round++ {
		proof, _ := testGenuineRoundTimeout(t, f, round)
		proofs = append(proofs, proof)
	}
	verify := func(certs []ExperimentalRoundTimeoutCertificate, from, to uint64) error {
		return VerifyPinnedExperimentalRoundTimeoutSequence(
			f.parent, f.parentRoot, f.rosterA, from, to, certs,
		)
	}
	if err := verify(proofs, start, end); err != nil {
		t.Fatalf("three genuinely signed consecutive timeout QCs rejected: %v", err)
	}
	if err := verify(proofs[:1], start, start+1); err != nil {
		t.Fatalf("single-step timeout refused: %v", err)
	}

	tests := []struct {
		name   string
		mutate func([]ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate
	}{
		{"missing middle certificate", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			return append(c[:1], c[2:]...)
		}},
		{"duplicate round", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1] = c[0]
			return c
		}},
		{"reordered genuine certificates", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[0], c[1] = c[1], c[0]
			return c
		}},
		{"later round used early", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1] = c[2]
			return c
		}},
		{"changed signed round", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1].Round++
			return c
		}},
		{"changed signed parent target", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1].Target[0] ^= 0x80
			return c
		}},
		{"forged signature", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1].Signers[0].Signature[0] ^= 0x80
			return c
		}},
		{"underquorum timeout", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1].Signers = c[1].Signers[:2]
			return c
		}},
		{"duplicate signer index", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1].Signers[1].Index = c[1].Signers[0].Index
			return c
		}},
		{"classical-size signature", func(c []ExperimentalRoundTimeoutCertificate) []ExperimentalRoundTimeoutCertificate {
			c[1].Signers[0].Signature = make([]byte, 64)
			return c
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certs := tc.mutate(cloneRoundTimeoutSequence(proofs))
			if err := verify(certs, start, end); !errors.Is(err, ErrExperimentalRoundTimeout) {
				t.Fatalf("invalid timeout sequence accepted: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		from uint64
		to   uint64
	}{
		{"zero steps forbidden", start, start},
		{"backwards round forbidden", end, start},
		{"wrong starting round", start + 1, end + 1},
		{"wrong ending round", start, end + 1},
		{"overlong sequence capped", 0, MaxExperimentalTimeoutSequenceRounds + 1},
		{"round uint64 overflow boundary", math.MaxUint64 - 1, math.MaxUint64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verify(proofs, tc.from, tc.to); !errors.Is(err, ErrExperimentalRoundTimeout) {
				t.Fatalf("unsafe span accepted: %v", err)
			}
		})
	}
	t.Run("changed independently pinned parent", func(t *testing.T) {
		parent := f.parent
		parent.BlockHash[0] ^= 0x40
		if err := VerifyPinnedExperimentalRoundTimeoutSequence(
			parent, f.parentRoot, f.rosterA, start, end, proofs,
		); !errors.Is(err, ErrExperimentalRoundTimeout) {
			t.Fatalf("changed parent checkpoint accepted: %v", err)
		}
	})
	t.Run("changed independently pinned state", func(t *testing.T) {
		state := f.parentRoot
		state[0] ^= 0x40
		if err := VerifyPinnedExperimentalRoundTimeoutSequence(
			f.parent, state, f.rosterA, start, end, proofs,
		); !errors.Is(err, ErrExperimentalRoundTimeout) {
			t.Fatalf("changed parent state root accepted: %v", err)
		}
	})
	t.Run("modified committee power", func(t *testing.T) {
		roster := append([]Validator(nil), f.rosterA...)
		roster[0].Power++
		if err := VerifyPinnedExperimentalRoundTimeoutSequence(
			f.parent, f.parentRoot, roster, start, end, proofs,
		); !errors.Is(err, ErrExperimentalRoundTimeout) {
			t.Fatalf("untrusted voting power accepted: %v", err)
		}
	})
}

func TestV3RoundTimeoutSequenceTotalSignatureBudgetFailClosed(t *testing.T) {
	f := testExecutedFixture(t)
	// Reject an excessive untrusted batch BEFORE ML-DSA verification.
	certs := make([]ExperimentalRoundTimeoutCertificate, MaxExperimentalTimeoutSequenceRounds)
	realQC, _ := testGenuineRoundTimeout(t, f, 0)
	for i := range certs {
		certs[i] = realQC
		certs[i].Round = uint64(i)
		certs[i].Signers = make([]IndexedVote, MaxExperimentalTimeoutSequenceSignatures/MaxExperimentalTimeoutSequenceRounds+1)
		for j := range certs[i].Signers {
			certs[i].Signers[j] = IndexedVote{Index: uint16(j), Signature: make([]byte, SignatureSize)}
		}
	}
	if err := VerifyPinnedExperimentalRoundTimeoutSequence(
		f.parent, f.parentRoot, f.rosterA, 0, MaxExperimentalTimeoutSequenceRounds, certs,
	); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatalf("too many untrusted signatures reached verifier: %v", err)
	}
}
