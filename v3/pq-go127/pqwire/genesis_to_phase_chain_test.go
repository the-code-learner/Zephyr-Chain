package pqwire

import (
	"crypto/mldsa"
	"errors"
	"testing"
)

// This uses REAL FIPS204 signatures throughout, but every actor lives in
// one process with software keys. It tests that the new independently pinned
// 3/4-authority genesis output is a valid starting trust checkpoint for the
// existing phase-only executed chain verifier, not distributed BFT finality.
func TestV3PinnedThreeOfFourGenesisToExecutedPhaseOnlyHeightOne(t *testing.T) {
	f := testMakeGenesisFixture(t)
	validators := make([]Validator, 4)
	keys := make([]*mldsa.PrivateKey, 4)
	for i := range keys {
		var err error
		keys[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		validators[i] = Validator{
			PublicKey: keys[i].PublicKey().Bytes(), Power: 1,
		}
	}
	manifest, err := NewExperimentalGenesisManifest(
		f.manifest.ChainID, f.network, f.manifest.ReleaseDigest,
		f.manifest.ProtocolPolicyDigest, f.accounts, validators, f.council,
	)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	pin := f.pin
	pin.ManifestCommitment = commitment
	cert := ExperimentalGenesisCertificate{Manifest: manifest}
	for i := 0; i < 3; i++ {
		v, err := SignExperimentalGenesisApproval(f.authorities[i], manifest, uint16(i))
		if err != nil {
			t.Fatal(err)
		}
		cert.Approvals = append(cert.Approvals, v)
	}
	genesis, genesisState, err := VerifyPinnedExperimentalGenesis(
		cert, pin, f.council, validators, f.accounts,
	)
	if err != nil {
		t.Fatalf("real three-of-four genesis failed independent pin: %v", err)
	}
	// A height-one block with no transfers STILL has a nonzero signed
	// ordered-body commitment and deterministic executed account state.
	signed, tip, _, tipState := testMakeExecutedBlock(
		t, genesis, validators, keys, f.accounts, nil, nil,
	)
	proof := ExperimentalPhaseOnlyExecutedBlock{
		Header: signed.Signed.Header, Transfers: signed.Transfers,
		Phases: testTwoPhaseProof(t, signed.Signed.Header, validators, keys, 2),
	}
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, f.accounts, validators,
		[]ExperimentalPhaseOnlyExecutedBlock{proof}, tip, tipState,
	); err != nil {
		t.Fatalf("authenticated genesis to executed H1 PREVOTE/PRECOMMIT chain refused: %v", err)
	}
	// No use of the redundant generic vote certificate; source-only
	// phase-authenticated ancestry must not depend on legacy ZQC3.
	signed.Signed.VoteQC.Signers = nil
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, f.accounts, validators,
		[]ExperimentalPhaseOnlyExecutedBlock{proof}, tip, tipState,
	); err != nil {
		t.Fatalf("phase-only height-one ancestry depended on legacy vote: %v", err)
	}
	// A stale/undersigned genesis cannot authorize even a mathematically
	// valid separately phase-signed height-one proposal.
	cert.Approvals = cert.Approvals[:2]
	if _, _, err := VerifyPinnedExperimentalGenesis(
		cert, pin, f.council, validators, f.accounts,
	); !errors.Is(err, ErrExperimentalGenesis) {
		t.Fatalf("2/4 genesis authority incorrectly trusted: %v", err)
	}
	// A peer cannot replace the expected tip/executed state when the
	// independent caller keeps the original trusted genesis.
	badState := tipState
	badState[0] ^= 1
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, f.accounts, validators,
		[]ExperimentalPhaseOnlyExecutedBlock{proof}, tip, badState,
	); !errors.Is(err, ErrExperimentalPhaseOnlyChain) {
		t.Fatalf("altered independently pinned executed tip accepted: %v", err)
	}
}
