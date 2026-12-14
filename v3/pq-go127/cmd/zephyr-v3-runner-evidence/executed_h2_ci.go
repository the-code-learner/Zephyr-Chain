package main

// Research-only H1 -> H2 transition on the SAME four original GitHub runner
// ML-DSA-65 identities. Source-scoped GitHub artifacts carry public proofs;
// neither these local 0600 seeds nor the coordinator's synthetic account pins
// establish independent operators, trusted genesis or production BFT finality.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const maxExecutedH2ManifestBytes = 512 << 10

// H2 is chained to the COMPLETE original four-key executed H1 proof, not a
// sender-selected H1 hash or the H1 coordinator's unsigned claim.
type executedH2Manifest struct {
	H1 pqwire.GHRunnerExecutedPhaseBundle
	H2 executedManifest
}

type executedH2PublicProof struct {
	Protocol                      string                               `json:"protocol"`
	Commit                        string                               `json:"commit_sha"`
	RunID                         string                               `json:"github_run_id"`
	Attempt                       string                               `json:"github_attempt"`
	Height1                       uint64                               `json:"verified_h1"`
	Height2                       uint64                               `json:"verified_h2"`
	H1Hash                        string                               `json:"verified_h1_hash_hex"`
	H2Hash                        string                               `json:"verified_h2_hash_hex"`
	H2StateRoot                   string                               `json:"verified_h2_state_root_hex"`
	SameFourOriginalValidatorKeys bool                                 `json:"same_four_original_validator_keys"`
	SameOriginalLinuxVMProcesses  bool                                 `json:"same_original_github_vm_jobs"`
	H1SignedTransferReexecuted    bool                                 `json:"h1_signed_transfer_reexecuted"`
	H2EmptyBlockStateContinuity   bool                                 `json:"h2_empty_body_and_state_continuity_verified"`
	H2ScheduledOriginalProposer   bool                                 `json:"h2_original_scheduled_proposer_verified"`
	H1H2ThreeOfFourPhaseQCs       bool                                 `json:"both_heights_3of4_phase_qcs_verified"`
	H2FourOriginalPolkaWitnesses  bool                                 `json:"h2_four_original_polka_witnesses_verified"`
	ExternalGenesisTrustVerified  bool                                 `json:"independent_genesis_and_roster_provenance_verified"`
	IndependentOperatorsVerified  bool                                 `json:"independent_operator_custody_verified"`
	RealWANTransportVerified      bool                                 `json:"physical_cross_provider_transport_verified"`
	ExecutedBFTFinalityVerified   bool                                 `json:"executed_bft_finality_verified"`
	MainnetAuthorized             bool                                 `json:"mainnet_authorized"`
	H1                            pqwire.GHRunnerExecutedPhaseBundle   `json:"h1"`
	H2                            pqwire.ExperimentalProposedCandidate `json:"h2"`
	H2Prevotes                    [][]byte                             `json:"h2_prevotes"`
	H2PrevoteQC                   []byte                               `json:"h2_prevote_qc"`
	H2Precommits                  [][]byte                             `json:"h2_precommits"`
	H2PrecommitQC                 []byte                               `json:"h2_precommit_qc"`
	H2PolkaWitnesses              [][]byte                             `json:"h2_polka_witnesses"`
}

// The source H0 pin and first transfer are intentionally synthetic. Verify
// them all before deriving a candidate H2 parent: H1 is never a mere hash
// supplied by the fifth coordinator, and original signatures remain pinned.
func verifySourceExecutedH1(c challenge, h1 pqwire.GHRunnerExecutedPhaseBundle) (pqwire.GHRunnerExecutedPhaseResult, error) {
	if c.validate() != nil || len(h1.Boots) != 4 {
		return pqwire.GHRunnerExecutedPhaseResult{}, errRunnerEvidence
	}
	selected := -1
	for i, b := range h1.Boots {
		if bytes.Equal(b.PublicKey, h1.Candidate.Proposal.PublicKey) {
			selected = i
		}
	}
	m := executedManifest{
		SourceSHA: c.Commit, RunID: c.RunID, Attempt: c.Attempt,
		Boots: h1.Boots, ProposerSlot: selected, Candidate: h1.Candidate,
	}
	if _, err := checkExecutedManifest(c, m, true); err != nil {
		return pqwire.GHRunnerExecutedPhaseResult{}, errRunnerEvidence
	}
	return pqwire.VerifyOriginalGHRunnerExecutedPhases(
		h1, h1.Candidate.Parent, h1.Candidate.ParentStateRoot,
		h1.Candidate.Header.StateRoot, c.Commit, c.RunID, c.Attempt,
	)
}

// Verify the exact H1 -> H2 ancestry and FULL account-snapshot continuity.
// H2 has an intentionally empty transfer body; H1 has the real signed wallet
// transfer. Both H2 proposer and votes are produced by ORIGINAL GH keys.
func checkExecutedH2(c challenge, m executedH2Manifest, signed bool) ([32]byte, error) {
	fail := func() ([32]byte, error) { return [32]byte{}, errRunnerEvidence }
	h1, err := verifySourceExecutedH1(c, m.H1)
	if err != nil {
		return fail()
	}
	p := m.H2.Candidate
	if m.H2.SourceSHA != c.Commit || m.H2.RunID != c.RunID || m.H2.Attempt != c.Attempt ||
		len(m.H2.Boots) != 4 || m.H2.ProposerSlot < 0 || m.H2.ProposerSlot > 3 ||
		p.Parent.Network != c.network() || p.Parent.Height != 1 ||
		p.Parent.BlockHash != h1.ExecutedBlockHash || p.Parent.ActiveEpoch != 0 ||
		p.Parent.ActiveRosterRoot != h1.OriginalRosterRoot ||
		p.ParentStateRoot != h1.ExecutedStateRoot ||
		p.Header.Network != c.network() || p.Header.Height != 2 || p.Header.Epoch != 0 ||
		p.Header.ParentHash != h1.ExecutedBlockHash ||
		p.Header.RosterRoot != h1.OriginalRosterRoot ||
		p.Header.StateRoot != h1.ExecutedStateRoot ||
		p.Header.TransitionDigest != ([32]byte{}) ||
		len(p.ParentAccounts) != 2 || len(p.ActiveRoster) != 4 || len(p.Transfers) != 0 {
		return fail()
	}
	original := m.H1.Candidate
	post, root, err := pqwire.ExecuteExperimentalTransfers(
		c.network(), 0, 1, original.ParentAccounts, original.Transfers,
	)
	if err != nil || root != h1.ExecutedStateRoot || len(post) != len(p.ParentAccounts) {
		return fail()
	}
	for i := range post {
		if !bytes.Equal(post[i].PublicKey, p.ParentAccounts[i].PublicKey) ||
			post[i].Balance != p.ParentAccounts[i].Balance ||
			post[i].Nonce != p.ParentAccounts[i].Nonce {
			return fail()
		}
	}
	for i, b := range m.H1.Boots {
		if b.Slot != m.H2.Boots[i].Slot || b.BootID != m.H2.Boots[i].BootID ||
			!bytes.Equal(b.PublicKey, m.H2.Boots[i].PublicKey) ||
			!bytes.Equal(b.HostZPQ, m.H2.Boots[i].HostZPQ) ||
			!bytes.Equal(p.ActiveRoster[i].PublicKey, b.PublicKey) ||
			p.ActiveRoster[i].Power != 1 {
			return fail()
		}
	}
	body, err := pqwire.ExperimentalTransfersRoot(c.network(), 0, 2, nil)
	if err != nil || p.Header.TransfersRoot != body {
		return fail()
	}
	target, err := p.Header.Commitment()
	if err != nil {
		return fail()
	}
	roster := p.ActiveRoster
	proposer, err := pqwire.ExperimentalScheduledProposer(c.network(), 0, 2, 0, h1.OriginalRosterRoot, roster)
	if err != nil || !bytes.Equal(proposer, roster[m.H2.ProposerSlot].PublicKey) {
		return fail()
	}
	if signed {
		if p.Proposal.Round != 0 || !bytes.Equal(p.Proposal.PublicKey, proposer) {
			return fail()
		}
		verified, err := pqwire.VerifyPinnedExperimentalCandidateForPrevote(p)
		if err != nil || verified != target {
			return fail()
		}
	} else if len(p.Proposal.PublicKey) != 0 || len(p.Proposal.Signature) != 0 ||
		p.Proposal.Purpose != 0 || p.Proposal.Network != ([32]byte{}) ||
		p.Proposal.Target != ([32]byte{}) || p.Proposal.Height != 0 {
		return fail()
	}
	return target, nil
}

func readExecutedH2(c challenge, path string, signed bool) (executedH2Manifest, [32]byte, error) {
	var m executedH2Manifest
	if readExecutedJSON(path, maxExecutedH2ManifestBytes, &m) != nil {
		return executedH2Manifest{}, [32]byte{}, errRunnerEvidence
	}
	target, err := checkExecutedH2(c, m, signed)
	if err != nil {
		return executedH2Manifest{}, [32]byte{}, errRunnerEvidence
	}
	return m, target, nil
}

func executedH2Votes(c challenge, dir string, m executedH2Manifest, prefix string, phase pqwire.Purpose, target [32]byte) ([]pqwire.Evidence, [][]byte, error) {
	if dir == "" {
		return nil, nil, errRunnerEvidence
	}
	votes := make([]pqwire.Evidence, 4)
	wires := make([][]byte, 4)
	for i, b := range m.H1.Boots {
		raw, err := readLiveWire(dir, prefix, i)
		if err != nil {
			return nil, nil, errRunnerEvidence
		}
		e, err := pqwire.ParseBinary(raw)
		if err != nil || e.Purpose != phase || e.Network != c.network() ||
			e.Epoch != 0 || e.Height != 2 || e.Round != 0 || e.Target != target ||
			!bytes.Equal(e.PublicKey, b.PublicKey) ||
			e.VerifyCryptographic(c.network(), 0, phase) != nil {
			return nil, nil, errRunnerEvidence
		}
		votes[i], wires[i] = e, raw
	}
	return votes, wires, nil
}

func executedH2QC(c challenge, m executedH2Manifest, target [32]byte, phase pqwire.Purpose, votes []pqwire.Evidence) ([]byte, error) {
	if len(votes) != 4 {
		return nil, errRunnerEvidence
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		phase, c.network(), 0, 2, 0, target, m.H2.Candidate.Header.RosterRoot,
		m.H2.Candidate.ActiveRoster, votes[:2],
	); err == nil {
		return nil, errRunnerEvidence
	}
	qc, err := pqwire.BuildExperimentalPhaseCertificate(
		phase, c.network(), 0, 2, 0, target, m.H2.Candidate.Header.RosterRoot,
		m.H2.Candidate.ActiveRoster, votes[:3],
	)
	if err != nil {
		return nil, errRunnerEvidence
	}
	return qc.MarshalBinary()
}

func requireOriginalH1Reservation(slot int) error {
	key, err := liveKeyFile(slot)
	if err != nil {
		return errRunnerEvidence
	}
	fi, err := os.Lstat(key + ".exec-precommit-reserved")
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return errRunnerEvidence
	}
	return nil
}

func runExecutedH2(mode string, c challenge, slot int, dir, candidate, qcPath, output, witness string, out, stderr io.Writer) int {
	refuse := func(reason string) int {
		fmt.Fprintln(stderr, "refused: "+reason)
		return 2
	}
	switch mode {
	case "exec-h2-candidate":
		if slot != -1 || dir == "" || candidate != "" || qcPath != "" || witness != "" {
			return 2
		}
		var h1 executedGHReport
		if readExecutedJSON(filepath.Join(dir, "exec-h1-report.json"), maxExecutedH2ManifestBytes, &h1) != nil ||
			h1.Commit != c.Commit || h1.RunID != c.RunID || h1.Attempt != c.Attempt {
			return refuse("missing original H1 precommit public proof")
		}
		v, err := verifySourceExecutedH1(c, h1.PublicBundle)
		if err != nil {
			return refuse("H1 has no real signed executed-block two-phase QC")
		}
		first := h1.PublicBundle.Candidate
		accounts, root, err := pqwire.ExecuteExperimentalTransfers(
			c.network(), 0, 1, first.ParentAccounts, first.Transfers,
		)
		if err != nil || root != v.ExecutedStateRoot {
			return 2
		}
		body, err := pqwire.ExperimentalTransfersRoot(c.network(), 0, 2, nil)
		if err != nil {
			return 2
		}
		roster := first.ActiveRoster
		proposer, err := pqwire.ExperimentalScheduledProposer(c.network(), 0, 2, 0, v.OriginalRosterRoot, roster)
		if err != nil {
			return 2
		}
		selected := -1
		for i, b := range h1.PublicBundle.Boots {
			if bytes.Equal(b.PublicKey, proposer) {
				selected = i
			}
		}
		m := executedH2Manifest{H1: h1.PublicBundle, H2: executedManifest{
			SourceSHA: c.Commit, RunID: c.RunID, Attempt: c.Attempt,
			Boots: h1.PublicBundle.Boots, ProposerSlot: selected,
			Candidate: pqwire.ExperimentalProposedCandidate{
				Parent: pqwire.ExperimentalCheckpoint{
					Network: c.network(), Height: 1, ActiveEpoch: 0,
					ActiveRosterRoot: v.OriginalRosterRoot, BlockHash: v.ExecutedBlockHash,
				},
				ParentStateRoot: v.ExecutedStateRoot, ParentAccounts: accounts,
				ActiveRoster: roster, Header: pqwire.ExperimentalBlockHeader{
					Network: c.network(), Epoch: 0, Height: 2,
					ParentHash: v.ExecutedBlockHash, RosterRoot: v.OriginalRosterRoot,
					StateRoot: root, TransfersRoot: body,
				},
			},
		}}
		if _, err := checkExecutedH2(c, m, false); err != nil || writeJSON(output, m) != nil {
			return 2
		}
		fmt.Fprintf(out, "fifth GH VM verified H1 QCs then derived exact source-only empty-body H2 from executed state; scheduled original proposer=%d\n", selected)
		return 0
	case "exec-h2-propose", "exec-h2-prevote", "exec-h2-precommit", "exec-h2-polka", "exec-h2-finalize":
		if candidate == "" {
			return 2
		}
		signed := mode != "exec-h2-propose"
		m, target, err := readExecutedH2(c, candidate, signed)
		if err != nil {
			return refuse("H1 -> H2 signed parent/execution/proposer chain invalid")
		}
		if mode == "exec-h2-polka" {
			if slot != -1 || dir == "" || qcPath != "" || witness != "" {
				return 2
			}
			votes, _, err := executedH2Votes(c, dir, m, "exec-h2-prevote", pqwire.PurposePrevote, target)
			if err != nil {
				return 2
			}
			qc, err := executedH2QC(c, m, target, pqwire.PurposePrevote, votes)
			if err != nil || writeLiveBytes(output, qc) != nil {
				return 2
			}
			fmt.Fprintln(out, "fifth GH VM verified four original same-key H2 PREVOTEs and published canonical 3/4 H2 polka")
			return 0
		}
		if mode == "exec-h2-finalize" {
			if slot != -1 || dir == "" || qcPath == "" || witness != "" {
				return 2
			}
			h1, err := verifySourceExecutedH1(c, m.H1)
			if err != nil {
				return 2
			}
			pVotes, pWires, err := executedH2Votes(c, dir, m, "exec-h2-prevote", pqwire.PurposePrevote, target)
			if err != nil {
				return 2
			}
			commits, cWires, err := executedH2Votes(c, dir, m, "exec-h2-precommit", pqwire.PurposePrecommit, target)
			if err != nil {
				return 2
			}
			polka, err := executedH2QC(c, m, target, pqwire.PurposePrevote, pVotes)
			if err != nil {
				return 2
			}
			got, err := os.ReadFile(qcPath)
			if err != nil || !bytes.Equal(got, polka) {
				return refuse("H2 PREVOTE QC differs from independently recomputed original-keys polka")
			}
			commitQC, err := executedH2QC(c, m, target, pqwire.PurposePrecommit, commits)
			if err != nil {
				return 2
			}
			wires := make([][]byte, 4)
			digest := sha256.Sum256(polka)
			for i, host := range m.H1.Boots {
				wires[i], err = readLiveWire(dir, "exec-h2-witness", i)
				if err != nil {
					return 2
				}
				w, err := pqwire.ParseBinary(wires[i])
				if err != nil || w.Purpose != pqwire.PurposeWitness ||
					w.Network != c.network() || w.Epoch != 0 || w.Height != 2 ||
					w.Round != 0 || w.Target != digest ||
					!bytes.Equal(w.PublicKey, host.PublicKey) ||
					w.VerifyCryptographic(c.network(), 0, pqwire.PurposeWitness) != nil {
					return refuse("H2 original same-key witness missing or forged")
				}
			}
			report := executedH2PublicProof{
				Protocol: "zephyr/v3/ML-DSA-65/original-GH-H1-H2-executed-two-phase/source-lab",
				Commit:   c.Commit, RunID: c.RunID, Attempt: c.Attempt,
				Height1: 1, Height2: 2,
				H1Hash:                        hex.EncodeToString(h1.ExecutedBlockHash[:]),
				H2Hash:                        hex.EncodeToString(target[:]),
				H2StateRoot:                   hex.EncodeToString(h1.ExecutedStateRoot[:]),
				SameFourOriginalValidatorKeys: true, SameOriginalLinuxVMProcesses: true,
				H1SignedTransferReexecuted: true, H2EmptyBlockStateContinuity: true,
				H2ScheduledOriginalProposer: true, H1H2ThreeOfFourPhaseQCs: true,
				H2FourOriginalPolkaWitnesses: true,
				H1:                           m.H1, H2: m.H2.Candidate,
				H2Prevotes: pWires, H2PrevoteQC: polka,
				H2Precommits: cWires, H2PrecommitQC: commitQC, H2PolkaWitnesses: wires,
			}
			// Run the same independent public verifier a future separately
			// pinned Fly receiver will use. This runner's H0 pins remain
			// synthetic; re-verification does NOT make them independent.
			independent, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
				pqwire.GHRunnerExecutedTwoHeightBundle{
					H1: m.H1, H2: m.H2.Candidate,
					H2Prevotes: pWires, H2PrevoteQC: polka,
					H2Precommits: cWires, H2PrecommitQC: commitQC,
					H2PolkaWitnesses: wires,
				},
				m.H1.Candidate.Parent, m.H1.Candidate.ParentStateRoot,
				h1.ExecutedBlockHash, h1.ExecutedStateRoot, target, h1.ExecutedStateRoot,
				c.Commit, c.RunID, c.Attempt,
			)
			if err != nil || independent.H2BlockHash != target ||
				independent.H2StateRoot != h1.ExecutedStateRoot ||
				independent.H2PrevoteQCSHA256 != sha256.Sum256(polka) ||
				independent.H2PrecommitQCSHA256 != sha256.Sum256(commitQC) {
				return refuse("source-independent original H1/H2 ML-DSA verifier rejected original signed evidence")
			}
			if writeJSON(output, report) != nil {
				return 2
			}
			fmt.Fprintln(out, "PASS: same four original GH keys H1->H2 proposer/PREVOTE/polka/PRECOMMIT; zero-transfer H2, no remote HSM or BFT finality")
			return 0
		}
		if slot < 0 || slot > 3 || requireOriginalH1Reservation(slot) != nil {
			return refuse("H2 signer has no original H1 same-VM reserved PRECOMMIT")
		}
		if mode != "exec-h2-precommit" && (dir != "" || qcPath != "" || witness != "") {
			return 2
		}
		key, keyPath, err := executedOriginalKey(c, slot, m.H2)
		if err != nil {
			return 2
		}
		switch mode {
		case "exec-h2-propose":
			if slot != m.H2.ProposerSlot {
				return refuse("H2 scheduled proposer is not this ORIGINAL GH signer")
			}
			m.H2.Candidate.Proposal, err = pqwire.SignExperimental(
				key, pqwire.PurposeProposal, c.network(), 0, 2, 0, target,
			)
			if err != nil {
				return 2
			}
			if _, err := checkExecutedH2(c, m, true); err != nil || writeJSON(output, m) != nil {
				return 2
			}
			fmt.Fprintf(out, "original GH VM %d signed H2 proposer with same H1 retained key\n", slot)
			return 0
		case "exec-h2-prevote":
			if writeLiveBytes(keyPath+".exec-h2-prevote-reserved", []byte("original-executed-H2-prevote-reserved\n")) != nil {
				return 2
			}
			vote, err := pqwire.SignExperimental(
				key, pqwire.PurposePrevote, c.network(), 0, 2, 0, target,
			)
			if err != nil {
				return 2
			}
			wire, err := vote.MarshalBinary()
			if err != nil || writeLiveBytes(output, wire) != nil {
				return 2
			}
			fmt.Fprintf(out, "original GH VM %d reexecuted full H1 ancestry then reserved/signed H2 PREVOTE\n", slot)
			return 0
		case "exec-h2-precommit":
			if dir == "" || qcPath == "" || witness == "" {
				return 2
			}
			fi, err := os.Lstat(keyPath + ".exec-h2-prevote-reserved")
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
				return refuse("no original H2 PREVOTE signing reservation")
			}
			votes, _, err := executedH2Votes(c, dir, m, "exec-h2-prevote", pqwire.PurposePrevote, target)
			if err != nil || !bytes.Equal(votes[slot].PublicKey, key.PublicKey().Bytes()) {
				return 2
			}
			expected, err := executedH2QC(c, m, target, pqwire.PurposePrevote, votes)
			if err != nil {
				return 2
			}
			got, err := os.ReadFile(qcPath)
			if err != nil || !bytes.Equal(expected, got) {
				return refuse("H2 polka not independently verified before PRECOMMIT")
			}
			if writeLiveBytes(keyPath+".exec-h2-precommit-reserved", []byte("original-executed-H2-precommit-reserved\n")) != nil {
				return 2
			}
			w, err := pqwire.SignExperimental(
				key, pqwire.PurposeWitness, c.network(), 0, 2, 0, sha256.Sum256(got),
			)
			if err != nil {
				return 2
			}
			v, err := pqwire.SignExperimental(
				key, pqwire.PurposePrecommit, c.network(), 0, 2, 0, target,
			)
			if err != nil {
				return 2
			}
			wr, err := w.MarshalBinary()
			if err != nil {
				return 2
			}
			vr, err := v.MarshalBinary()
			if err != nil || writeLiveBytes(witness, wr) != nil || writeLiveBytes(output, vr) != nil {
				return 2
			}
			fmt.Fprintf(out, "original GH VM %d verified H2 polka and reserved/signed H2 PRECOMMIT with same H1 key\n", slot)
			return 0
		}
	}
	return refuse("unsupported executed H2 mode")
}
