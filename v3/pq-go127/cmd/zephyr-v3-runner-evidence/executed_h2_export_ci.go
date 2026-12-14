package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Public original four-runner H1->H2 wire export is a bridge to the separately
// opt-in GH->Fly lab. It never contains an operator key, private validator key,
// a remotely trusted anchor, an enrollment claim or a mainnet authorization.
const maxExecutedFlyH1H2BundleBytes = 512 << 10

// buildExecutedFlyH1H2Packet rechecks the FULL public report before extracting
// only the canonical packet. Reverified source-generated H0 pins remain synthetic
// and MUST NOT be substituted for remotely trusted provider enrollment.
func buildExecutedFlyH1H2Packet(c challenge, p executedH2PublicProof) (pqwire.GHRunnerExecutedTwoHeightBundle, error) {
	fail := func() (pqwire.GHRunnerExecutedTwoHeightBundle, error) {
		return pqwire.GHRunnerExecutedTwoHeightBundle{}, errRunnerEvidence
	}
	if c.validate() != nil ||
		p.Protocol != "zephyr/v3/ML-DSA-65/original-GH-H1-H2-executed-two-phase/source-lab" ||
		p.Commit != c.Commit || p.RunID != c.RunID || p.Attempt != c.Attempt ||
		p.Height1 != 1 || p.Height2 != 2 ||
		!p.SameFourOriginalValidatorKeys || !p.SameOriginalLinuxVMProcesses ||
		!p.H1SignedTransferReexecuted || !p.H2EmptyBlockStateContinuity ||
		!p.H2ScheduledOriginalProposer || !p.H1H2ThreeOfFourPhaseQCs ||
		!p.H2FourOriginalPolkaWitnesses ||
		p.ExternalGenesisTrustVerified || p.IndependentOperatorsVerified ||
		p.RealWANTransportVerified || p.ExecutedBFTFinalityVerified ||
		p.MainnetAuthorized || len(p.H1.Candidate.Transfers) != 1 ||
		len(p.H2.Transfers) != 0 {
		return fail()
	}
	b := pqwire.GHRunnerExecutedTwoHeightBundle{
		H1: p.H1, H2: p.H2,
		H2Prevotes: p.H2Prevotes, H2PrevoteQC: p.H2PrevoteQC,
		H2Precommits: p.H2Precommits, H2PrecommitQC: p.H2PrecommitQC,
		H2PolkaWitnesses: p.H2PolkaWitnesses,
	}
	h1 := b.H1.Candidate
	result, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		b, h1.Parent, h1.ParentStateRoot,
		h1.Proposal.Target, h1.Header.StateRoot,
		b.H2.Proposal.Target, b.H2.Header.StateRoot,
		c.Commit, c.RunID, c.Attempt,
	)
	if err != nil || result.H1.ExecutedBlockHash != h1.Proposal.Target ||
		result.H1.ExecutedStateRoot != h1.Header.StateRoot ||
		result.H2BlockHash != b.H2.Proposal.Target ||
		result.H2StateRoot != b.H2.Header.StateRoot ||
		hex.EncodeToString(result.H1.ExecutedBlockHash[:]) != p.H1Hash ||
		hex.EncodeToString(result.H2BlockHash[:]) != p.H2Hash ||
		hex.EncodeToString(result.H2StateRoot[:]) != p.H2StateRoot {
		return fail()
	}
	// The separate Fly verifier imposes the same bounded canonical size.
	raw, err := json.Marshal(b)
	if err != nil || len(raw) == 0 || len(raw) > maxExecutedFlyH1H2BundleBytes ||
		bytes.Contains(raw, []byte("private_seed")) ||
		bytes.Contains(raw, []byte("PrivateKey")) {
		return fail()
	}
	return b, nil
}

func exportOriginalGHFlyH1H2(c challenge, input, output string) error {
	// Exact file locations and source run are enforced by the runner CLI;
	// protect the public report against symlink/duplicate-key input.
	workspace := filepath.Clean(filepath.Join(filepath.Dir(input), ".."))
	if filepath.Clean(input) != filepath.Join(workspace, "report", "original-gh-executed-h1-h2-source-proof.json") ||
		filepath.Clean(output) != filepath.Join(workspace, "report", "original-gh-fly-executed-h1-h2-public-bundle.json") {
		return errRunnerEvidence
	}
	var p executedH2PublicProof
	if readExecutedJSON(input, 1024<<10, &p) != nil {
		return errRunnerEvidence
	}
	b, err := buildExecutedFlyH1H2Packet(c, p)
	if err != nil {
		return errRunnerEvidence
	}
	return writeJSON(output, b)
}
