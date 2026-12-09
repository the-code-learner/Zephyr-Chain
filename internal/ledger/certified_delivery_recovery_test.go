package ledger

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/internal/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/dpos"
	"github.com/zephyr-chain/zephyr-chain/internal/protocol"
	"github.com/zephyr-chain/zephyr-chain/internal/tx"
)

// A seven-validator signed quorum must remain independently transferable
// across two committed heights and a cold ledger reopen. This exercises the
// actual certified JSON envelope, not merely the arithmetic wire budget.
// All signers run in this one Go test process: this is NOT a multi-host proof.
func TestCertifiedDeliveryTwoHeightSevenValidatorColdRecoveryWithEscapedTransactions(t *testing.T) {
	const validatorsCount = 7
	validators := make([]dpos.Validator, 0, validatorsCount)
	signers := make(map[string]certifiedImportSigner, validatorsCount)
	for i := 0; i < validatorsCount; i++ {
		signer := newCertifiedImportSigner(t)
		signers[signer.address] = signer
		validators = append(validators, dpos.Validator{
			Rank: i + 1, Address: signer.address,
			VotingPower: 10_000, SelfStake: 10_000,
		})
	}
	config := dpos.ElectionConfig{MaxValidators: validatorsCount, MinSelfStake: 1, MaxMissedBlocks: 100}
	owner := newCertifiedImportSigner(t)
	sourceDir, receiverDir := t.TempDir(), t.TempDir()
	open := func(dir string) *Store {
		t.Helper()
		store, err := NewStoreWithChainID(dir, protocol.DefaultChainID)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	source, receiver := open(sourceDir), open(receiverDir)
	for _, store := range []*Store{source, receiver} {
		if _, err := store.SetValidators(validators, config); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Credit(owner.address, 100); err != nil {
			t.Fatal(err)
		}
	}

	for height := uint64(1); height <= 2; height++ {
		envelope := tx.Envelope{
			ChainID: protocol.DefaultChainID,
			Domain:  protocol.TransactionDomain,
			From:    owner.address, To: "zph_certified_recovery_receiver",
			Amount: 1, Nonce: height,
			// NUL, slash, quotes and newline expand under JSON escaping.
			Memo:      strings.Repeat("\x00\\\"\n", 350),
			PublicKey: owner.publicKey,
		}
		envelope.Payload = envelope.CanonicalPayload()
		var err error
		envelope.Signature, err = tx.SignPayload(owner.privateKey, envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := envelope.ValidateWireSize(); err != nil {
			t.Fatalf("admissible escaping fixture exceeded envelope cap: %v", err)
		}
		for _, store := range []*Store{source, receiver} {
			if _, err := store.Accept(envelope); err != nil {
				t.Fatalf("height %d transaction admission: %v", height, err)
			}
		}

		candidate, err := source.BuildNextBlock(100, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		view := source.Consensus()
		proposer, ok := signers[view.NextProposer]
		if !ok {
			t.Fatalf("height %d missing proposer %q", height, view.NextProposer)
		}
		proposal := consensus.Proposal{
			ChainID: protocol.DefaultChainID, Domain: protocol.ConsensusProposalDomain,
			Height: candidate.Height, Round: view.CurrentRound,
			BlockHash: candidate.Hash, PreviousHash: candidate.PreviousHash,
			StateRoot: candidate.StateRoot, ProducedAt: candidate.ProducedAt,
			TransactionIDs: append([]string(nil), candidate.TransactionIDs...),
			Transactions:   append([]tx.Envelope(nil), candidate.Transactions...),
			Proposer:       proposer.address, PublicKey: proposer.publicKey,
			ProposedAt: time.Now().UTC(),
		}
		proposal.Payload = proposal.CanonicalPayload()
		proposal.Signature, err = tx.SignPayload(proposer.privateKey, proposal.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := source.RecordProposal(proposal); err != nil {
			t.Fatalf("height %d signed proposal: %v", height, err)
		}
		for i := 0; i < 5; i++ {
			signer := signers[validators[i].Address]
			vote := consensus.Vote{
				ChainID: protocol.DefaultChainID, Domain: protocol.ConsensusVoteDomain,
				Height: proposal.Height, Round: proposal.Round, BlockHash: proposal.BlockHash,
				Voter: signer.address, PublicKey: signer.publicKey, VotedAt: time.Now().UTC(),
			}
			vote.Payload = vote.CanonicalPayload()
			vote.Signature, err = tx.SignPayload(signer.privateKey, vote.Payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := source.RecordVote(vote); err != nil {
				t.Fatalf("height %d signed vote %d: %v", height, i, err)
			}
		}
		block, err := source.ProduceBlockWithOptions(100, candidate.ProducedAt, true)
		if err != nil {
			t.Fatalf("height %d certified block: %v", height, err)
		}
		evidence, ok := source.CertifiedBlockEvidenceAt(height)
		if !ok || len(evidence.Votes) != 5 {
			t.Fatalf("height %d did not export full signed quorum", height)
		}
		// Exact shape used by /v1/internal/certified-blocks; the receiver
		// verifies independently after a normal JSON marshal/unmarshal.
		delivery := struct {
			Block    Block                  `json:"block"`
			Evidence CertifiedBlockEvidence `json:"evidence"`
		}{Block: block, Evidence: evidence}
		wire, err := json.Marshal(delivery)
		if err != nil {
			t.Fatal(err)
		}
		blockJSON, err := json.Marshal(block)
		if err != nil {
			t.Fatal(err)
		}
		proposalJSON, err := json.Marshal(proposal)
		if err != nil {
			t.Fatal(err)
		}
		reservation := int64(len(blockJSON)+len(proposalJSON)) +
			certifiedDeliveryWrapperBudget +
			validatorsCount*(consensus.MaxSignedVoteJSONBytes+1)
		if int64(len(wire)) > reservation || reservation > MaxCertifiedDeliveryJSONBytes {
			t.Fatalf("height %d signed certified JSON exceeds pre-quorum reservation: got %d reserve %d limit %d",
				height, len(wire), reservation, MaxCertifiedDeliveryJSONBytes)
		}
		var decoded struct {
			Block    Block                  `json:"block"`
			Evidence CertifiedBlockEvidence `json:"evidence"`
		}
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		// More vote entries than the pinned roster is invalid even when
		// the block is malformed. The preflight must run before expensive
		// block import, state cloning and any signature checks.
		oversubscribed := decoded.Evidence
		oversubscribed.Votes = make([]consensus.Vote, validatorsCount+1)
		for i := range oversubscribed.Votes {
			oversubscribed.Votes[i] = decoded.Evidence.Votes[i%len(decoded.Evidence.Votes)]
		}
		if err := receiver.ImportBlockWithEvidence(Block{}, oversubscribed); !errors.Is(err, ErrCertifiedEvidenceInvalid) {
			t.Fatalf("height %d malformed block bypassed vote-count preflight: %v", height, err)
		}
		if err := receiver.ImportBlockWithEvidence(decoded.Block, oversubscribed); !errors.Is(err, ErrCertifiedEvidenceInvalid) {
			t.Fatalf("height %d accepted %d votes for %d validators: %v",
				height, len(oversubscribed.Votes), validatorsCount, err)
		}
		// A below-threshold certificate and an authentic-looking but
		// cryptographically invalid vote must never advance disk state.
		minority := decoded.Evidence
		minority.Votes = append([]consensus.Vote(nil), decoded.Evidence.Votes[:4]...)
		if err := receiver.ImportBlockWithEvidence(decoded.Block, minority); !errors.Is(err, ErrCertifiedEvidenceQuorum) {
			t.Fatalf("height %d imported minority certificate: %v", height, err)
		}
		forged := decoded.Evidence
		forged.Votes = append([]consensus.Vote(nil), decoded.Evidence.Votes...)
		forged.Votes[0].Signature = "forged"
		if err := receiver.ImportBlockWithEvidence(decoded.Block, forged); !errors.Is(err, ErrCertifiedEvidenceInvalid) {
			t.Fatalf("height %d imported forged signature: %v", height, err)
		}
		if got := receiver.Status().Height; got != height-1 {
			t.Fatalf("height %d negative certificate mutated receiver to %d", height, got)
		}
		if err := receiver.ImportBlockWithEvidence(decoded.Block, decoded.Evidence); err != nil {
			t.Fatalf("height %d independently certified recovery: %v", height, err)
		}
		if got := receiver.Status().Height; got != height {
			t.Fatalf("height %d receiver finalized %d", height, got)
		}
		// Reopen BOTH durable stores without re-provisioning validator
		// keys or resetting history. Repeat on the restored next height.
		source, receiver = open(sourceDir), open(receiverDir)
		if got := receiver.Status().Height; got != height {
			t.Fatalf("height %d cold-reopened receiver height %d", height, got)
		}
		if got := source.Status().Height; got != height {
			t.Fatalf("height %d cold-reopened source height %d", height, got)
		}
		if latest, ok := receiver.LatestBlock(); !ok || latest.Hash != block.Hash {
			t.Fatalf("height %d cold-reopened receiver lost verified block", height)
		}
	}
}
