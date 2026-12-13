package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

const executedGHFixtureSHA = "b485d7c8481fcd757e261c00ecc05f083c83e769"

type originalGHExecutedFixture struct {
	bundle   GHRunnerExecutedPhaseBundle
	parent   ExperimentalCheckpoint
	start    [32]byte
	tipRoot  [32]byte
	keys     []*mldsa.PrivateKey
	wallet   *mldsa.PrivateKey
}

func makeOriginalGHExecutedFixture(t *testing.T) originalGHExecutedFixture {
	t.Helper()
	const runID, attempt = "49160035105", "1"
	sha := executedGHFixtureSHA
	network := ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-network/1", sha, runID, attempt, "",
	)
	keys := make([]*mldsa.PrivateKey, 4)
	roster := make([]Validator, 4)
	boots := make([]GHRunnerSignedBoot, 4)
	for i := range keys {
		var err error
		keys[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		key := keys[i].PublicKey().Bytes()
		roster[i] = Validator{PublicKey: key, Power: 1}
		bootID := []string{
			"11111111-2222-3333-4444-555555555551",
			"11111111-2222-3333-4444-555555555552",
			"11111111-2222-3333-4444-555555555553",
			"11111111-2222-3333-4444-555555555554",
		}[i]
		target := ghRunnerSourceTarget(
			"zephyr/v3/ci/gh-runner-boot-receipt/1",
			sha, runID, attempt, string('0'+rune(i))+":"+bootID,
		)
		boot, err := SignExperimental(keys[i], PurposeWitness, network, 0, 1, 0, target)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := boot.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		boots[i] = GHRunnerSignedBoot{
			Slot: i, BootID: bootID, PublicKey: key, HostZPQ: raw,
		}
	}
	root, err := RosterCommitment(network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	accounts := []ExperimentalAccount{
		{PublicKey: sender.PublicKey().Bytes(), Balance: 23},
		{PublicKey: recipient.PublicKey().Bytes(), Balance: 0},
	}
	start, err := ExperimentalAccountsRoot(network, accounts)
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{
		Network: network, Height: 0, ActiveEpoch: 0, ActiveRosterRoot: root,
		BlockHash: ghRunnerSourceTarget(
			"zephyr/v3/ci/gh-runner-executed-parent/1", sha, runID, attempt, "",
		),
	}
	tx, err := SignExperimentalTransfer(
		sender, network, 0, 1, 1, 7, recipient.PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	transfers := []ExperimentalTransfer{tx}
	_, stateRoot, err := ExecuteExperimentalTransfers(network, 0, 1, accounts, transfers)
	if err != nil {
		t.Fatal(err)
	}
	bodyRoot, err := ExperimentalTransfersRoot(network, 0, 1, transfers)
	if err != nil {
		t.Fatal(err)
	}
	header := ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 1,
		ParentHash: parent.BlockHash, RosterRoot: root,
		TransfersRoot: bodyRoot, StateRoot: stateRoot,
	}
	target, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := ExperimentalScheduledProposer(network, 0, 1, 0, root, roster)
	if err != nil {
		t.Fatal(err)
	}
	var proposer *mldsa.PrivateKey
	for _, key := range keys {
		if bytes.Equal(selected, key.PublicKey().Bytes()) {
			proposer = key
		}
	}
	if proposer == nil {
		t.Fatal("scheduled proposer missing")
	}
	proposal, err := SignExperimental(proposer, PurposeProposal, network, 0, 1, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	b := GHRunnerExecutedPhaseBundle{
		SourceSHA: sha, RunID: runID, Attempt: attempt,
		Boots: boots,
		Candidate: ExperimentalProposedCandidate{
			Parent: parent, ParentStateRoot: start, ParentAccounts: accounts,
			ActiveRoster: roster, Header: header,
			Transfers: transfers, Proposal: proposal,
		},
	}
	makeVotes := func(phase Purpose) ([][]byte, []byte) {
		t.Helper()
		wires := make([][]byte, 4)
		votes := make([]Evidence, 4)
		for i, key := range keys {
			vote, err := SignExperimental(key, phase, network, 0, 1, 0, target)
			if err != nil {
				t.Fatal(err)
			}
			votes[i] = vote
			wires[i], err = vote.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		}
		qc, err := BuildExperimentalPhaseCertificate(
			phase, network, 0, 1, 0, target, root, roster, votes[:3],
		)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := qc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return wires, raw
	}
	b.Prevotes, b.PrevoteQC = makeVotes(PurposePrevote)
	b.Precommits, b.PrecommitQC = makeVotes(PurposePrecommit)
	digest := sha256.Sum256(b.PrevoteQC)
	for _, key := range keys {
		w, err := SignExperimental(key, PurposeWitness, network, 0, 1, 0, digest)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := w.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		b.PolkaWitnesses = append(b.PolkaWitnesses, raw)
	}
	return originalGHExecutedFixture{
		bundle: b, parent: parent, start: start, tipRoot: stateRoot,
		keys: keys, wallet: sender,
	}
}

func cloneOriginalGHExecutedBundle(t *testing.T, b GHRunnerExecutedPhaseBundle) GHRunnerExecutedPhaseBundle {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var out GHRunnerExecutedPhaseBundle
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOriginalGHRunnerExecutedFourRealMLDSASignedBlockQuorums(t *testing.T) {
	f := makeOriginalGHExecutedFixture(t)
	got, err := VerifyOriginalGHRunnerExecutedPhases(
		f.bundle, f.parent, f.start, f.tipRoot,
		f.bundle.SourceSHA, f.bundle.RunID, f.bundle.Attempt,
	)
	want, errHash := f.bundle.Candidate.Header.Commitment()
	if err != nil || errHash != nil ||
		got.ExecutedBlockHash != want || got.ExecutedStateRoot != f.tipRoot ||
		got.OriginalRosterRoot != f.parent.ActiveRosterRoot ||
		got.PrevoteQCSHA256 != sha256.Sum256(f.bundle.PrevoteQC) ||
		got.PrecommitQCSHA256 != sha256.Sum256(f.bundle.PrecommitQC) {
		t.Fatalf("genuine executed H1 signed original-key two-phase quorum refused: %v, %+v", err, got)
	}
	if got.PrevoteQCSHA256 == got.PrecommitQCSHA256 {
		t.Fatal("original PREVOTE and PRECOMMIT purpose-separated QCs are identical")
	}
}

func TestOriginalGHRunnerExecutedProofHostileSignedInputsFailClosed(t *testing.T) {
	f := makeOriginalGHExecutedFixture(t)
	reject := func(name string, edit func(*GHRunnerExecutedPhaseBundle, *ExperimentalCheckpoint, *[32]byte, *[32]byte)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			b := cloneOriginalGHExecutedBundle(t, f.bundle)
			parent, start, tip := f.parent, f.start, f.tipRoot
			edit(&b, &parent, &start, &tip)
			if result, err := VerifyOriginalGHRunnerExecutedPhases(
				b, parent, start, tip, f.bundle.SourceSHA, f.bundle.RunID, f.bundle.Attempt,
			); err == nil || result != (GHRunnerExecutedPhaseResult{}) {
				t.Fatalf("modified original GH executed block incorrectly approved: %v %+v", err, result)
			}
		})
	}
	reject("wrong externally trusted parent", func(_ *GHRunnerExecutedPhaseBundle, p *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		p.BlockHash[0] ^= 0x11
	})
	reject("wrong operator pinned input state", func(_ *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, root *[32]byte, _ *[32]byte) {
		root[0] ^= 0x11
	})
	reject("wrong operator pinned post state", func(_ *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, root *[32]byte) {
		root[0] ^= 0x11
	})
	reject("source SHA replay", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.SourceSHA = "aa" + b.SourceSHA[2:]
	})
	reject("GH run replay", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.RunID = "7"
	})
	reject("foreign boot identity", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Boots[0].BootID = "aaaaaaaa-2222-3333-4444-555555555551"
	})
	reject("swapped original boot slot", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Boots[0], b.Boots[1] = b.Boots[1], b.Boots[0]
	})
	reject("duplicate original key", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Boots[1].PublicKey = b.Boots[0].PublicKey
	})
	reject("forged original ML-DSA boot signature", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Boots[1].HostZPQ[180] ^= 1
	})
	reject("foreign validator roster injected", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.ActiveRoster[0].Power = 100
	})
	reject("unexecuted but signed header state root", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.Header.StateRoot[0] ^= 1
	})
	reject("signed wallet transfer amount changed", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.Transfers[0].Amount++
	})
	reject("forged signed wallet transfer", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.Transfers[0].Signature[100] ^= 1
	})
	reject("untrusted injected starting balance", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.ParentAccounts[0].Balance++
	})
	reject("premature signed proposer phase", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.Proposal.Purpose = PurposePrevote
	})
	reject("fake proposer ML-DSA signature", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.Proposal.Signature[0] ^= 1
	})
	reject("wrong scheduled proposer", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Candidate.Proposal.PublicKey = b.Boots[0].PublicKey
		b.Candidate.Proposal.Signature[0] ^= 1
	})
	reject("corrupted original PREVOTE", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Prevotes[3][150] ^= 1
	})
	reject("corrupted PREVOTE QC", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.PrevoteQC[len(b.PrevoteQC)-1] ^= 1
	})
	reject("only two PREVOTE QC signers", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.PrevoteQC = b.PrevoteQC[:len(b.PrevoteQC)-certificateEntrySize]
	})
	reject("phase-reflected PRECOMMIT QC", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.PrecommitQC = append([]byte(nil), b.PrevoteQC...)
	})
	reject("wrong original PRECOMMIT", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.Precommits[0][120] ^= 1
	})
	reject("missing fourth original polka witness", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.PolkaWitnesses = b.PolkaWitnesses[:3]
	})
	reject("QC digest witness changed", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.PolkaWitnesses[0][240] ^= 1
	})
	reject("PRECOMMIT QC wrong selection", func(b *GHRunnerExecutedPhaseBundle, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[32]byte) {
		b.PrecommitQC[125] = 0xff
	})
}
