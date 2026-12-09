package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/internal/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/dpos"
	"github.com/zephyr-chain/zephyr-chain/internal/ledger"
	"github.com/zephyr-chain/zephyr-chain/internal/protocol"
	"github.com/zephyr-chain/zephyr-chain/internal/tx"
)

// The 64 MiB HTTP cap is a conservative outer bound, not an achievable
// 64 MiB certified block for a seven-validator roster: at most 512
// transactions of 16 KiB each are serialized twice (block + proposal).
// Exercise the actual upper transaction-count boundary with individually
// signed near-16-KiB envelopes and seven genuine P-256 votes, not padded
// JSON or unsigned/inconsistent transaction fixtures.
//
// The source constructs a fully executable signed proposal directly,
// without O(n^2) disk writes from admitting 512 huge mempool entries.
// Only the receiver actually commits it. Both HTTP nodes live on ONE
// test host; the test does not prove a distributed seven-host devnet.
func TestCertifiedDeliveryMaxAdmissibleSignedTransactionsOverHTTP(t *testing.T) {
	const (
		validatorCount   = 7
		transactionCount = consensus.MaxConsensusBlockTransactions
		receiverAddress  = "zph_max_admissible_certified_receiver"
	)
	validators := make([]dpos.Validator, 0, validatorCount)
	signers := make(map[string]consensusSigner, validatorCount)
	var sender consensusSigner
	for i := 0; i < validatorCount; i++ {
		signer := newConsensusSigner(t)
		if i == 0 {
			sender = signer
		}
		signers[signer.address] = signer
		validators = append(validators, dpos.Validator{
			Rank: i + 1, Address: signer.address,
			VotingPower: 10_000, SelfStake: 10_000,
		})
	}
	cfg := dpos.ElectionConfig{MaxValidators: validatorCount, MinSelfStake: 1, MaxMissedBlocks: 100}
	producer := newTestServer(t, Config{
		DataDir: t.TempDir(), NodeID: "max-admissible-certified-producer",
		ValidatorPrivateKey: encodedPrivateKey(t, sender.privateKey),
		EnablePeerSync:      false, BlockInterval: 0, SyncInterval: 0,
		RequireConsensusCertificates: true,
	})
	receiverConfig := Config{
		DataDir: t.TempDir(), NodeID: "max-admissible-certified-receiver",
		EnablePeerSync: false, BlockInterval: 0, SyncInterval: 0,
		RequireConsensusCertificates: true,
	}
	receiver := newTestServer(t, receiverConfig)
	for _, node := range []*Server{producer, receiver} {
		if _, err := node.ledger.SetValidators(validators, cfg); err != nil {
			t.Fatal(err)
		}
	}
	owner := newConsensusSigner(t)
	// A second independent sender is funded BEFORE height one so both
	// databases agree on the initial state root at each certified height.
	secondOwner := newConsensusSigner(t)
	for _, node := range []*Server{producer, receiver} {
		if _, err := node.ledger.Credit(owner.address, transactionCount); err != nil {
			t.Fatal(err)
		}
		if _, err := node.ledger.Credit(secondOwner.address, 1); err != nil {
			t.Fatal(err)
		}
	}
	transactions := make([]tx.Envelope, 0, transactionCount)
	for i := 0; i < transactionCount; i++ {
		envelope := tx.Envelope{
			ChainID: protocol.DefaultChainID, Domain: protocol.TransactionDomain,
			From: owner.address, To: receiverAddress,
			Amount: 1, Nonce: uint64(i + 1), PublicKey: owner.publicKey,
		}
		// JSON escaping can grow a byte into several encoded bytes, and
		// the signed canonical payload is JSON-escaped again inside the
		// outer transaction. Find the largest admissible memo *for this
		// exact nonce and character pattern*, not an unmeasured byte cap.
		pattern := "A"
		if i%2 == 1 {
			pattern = "\x00\\\"\n"
		}
		low, high := 0, tx.MaxEnvelopeJSONBytes
		for low < high {
			mid := low + (high-low+1)/2
			envelope.Memo = strings.Repeat(pattern, mid)
			envelope.Payload = envelope.CanonicalPayload()
			// A real low-S P-256 signature always encodes to 88 bytes.
			// Length-only search saves signing 14 times per transaction;
			// the FINAL candidate below is cryptographically signed.
			envelope.Signature = strings.Repeat("X", 88)
			if envelope.ValidateWireSize() == nil {
				low = mid
			} else {
				high = mid - 1
			}
		}
		envelope.Memo = strings.Repeat(pattern, low)
		envelope.Payload = envelope.CanonicalPayload()
		envelope.Signature = signPayload(t, owner.privateKey, envelope.Payload)
		encoded, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) < tx.MaxEnvelopeJSONBytes-48 {
			t.Fatalf("nonce %d envelope only %d bytes, not near the actual 16 KiB wire limit", envelope.Nonce, len(encoded))
		}
		if err := envelope.ValidateForChain(protocol.DefaultChainID); err != nil {
			t.Fatalf("nonce %d maximal signed envelope rejected: %v", envelope.Nonce, err)
		}
		tooLarge := envelope
		tooLarge.Memo += pattern
		tooLarge.Payload = tooLarge.CanonicalPayload()
		if err := tooLarge.ValidateWireSize(); !errors.Is(err, tx.ErrEnvelopeTooLarge) {
			t.Fatalf("nonce %d one-more-pattern envelope did not fail its byte cap: %v", envelope.Nonce, err)
		}
		transactions = append(transactions, envelope)
	}

	scheduled := producer.ledger.Consensus().NextProposer
	proposer, ok := signers[scheduled]
	if !ok {
		t.Fatalf("no scheduled proposer for pinned seven-validator roster: %s", scheduled)
	}
	proposal := signedConsensusProposalForServer(t, producer, proposer, 1, 0, "", time.Now().UTC(), transactions)
	if err := proposal.ValidateForChain(protocol.DefaultChainID); err != nil {
		t.Fatalf("512 real signed transactions fail proposal validation: %v", err)
	}
	overCount := proposal
	overCount.Transactions = append(append([]tx.Envelope(nil), proposal.Transactions...), proposal.Transactions[0])
	overCount.TransactionIDs = append(append([]string(nil), proposal.TransactionIDs...), proposal.TransactionIDs[0])
	if err := overCount.ValidateForChain(protocol.DefaultChainID); !errors.Is(err, consensus.ErrTooManyTransactions) {
		t.Fatalf("513 transactions bypassed consensus count bound: %v", err)
	}

	block := ledger.Block{
		ChainID: proposal.ChainID, Height: proposal.Height, Hash: proposal.BlockHash,
		PreviousHash: proposal.PreviousHash, StateRoot: proposal.StateRoot,
		ProducedAt: proposal.ProducedAt, TransactionCount: len(transactions),
		TransactionIDs: append([]string(nil), proposal.TransactionIDs...),
		Transactions:   append([]tx.Envelope(nil), transactions...),
	}
	votes := make([]consensus.Vote, 0, validatorCount)
	for i := 0; i < validatorCount; i++ {
		vote := signedConsensusVote(t, signers[validators[i].Address], 1, 0, proposal.BlockHash)
		if err := vote.ValidateForChain(protocol.DefaultChainID); err != nil {
			t.Fatalf("validator %d signed vote invalid: %v", i, err)
		}
		votes = append(votes, vote)
	}
	delivery := certifiedBlockDelivery{Block: block, Evidence: ledger.CertifiedBlockEvidence{
		Proposal: proposal, Votes: votes,
	}}
	wire, err := json.Marshal(delivery)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) <= 15<<20 || len(wire) >= 18<<20 ||
		int64(len(wire)) > maxCertifiedBlockDeliveryBytes {
		t.Fatalf("512 near-max signed tx + 7 valid QC votes produced unexpected wire size %d", len(wire))
	}
	// The seven-validator fixed-roster maximum is bounded well below
	// 64 MiB; the separately enforced protocol byte budget also
	// reserves up to 4 KiB per *possible* authorized voter. This is
	// NOT a proof of a universal 18 MiB limit for arbitrarily large
	// validator rosters or a replacement for the 64 MiB fail-closed cap.
	t.Logf("max-count real signed certified wire bytes=%d; transactions=%d, signed votes=%d; outer cap=%d",
		len(wire), len(transactions), len(votes), maxCertifiedBlockDeliveryBytes)

	transport, ok := producer.transport.(certifiedBlockDeliveryTransport)
	if !ok {
		t.Fatal("producer missing authenticated certified delivery transport")
	}
	httpReceiver := httptest.NewServer(receiver.PublicHandler(PublicHandlerOptions{}))
	defer httpReceiver.Close()
	oversubscribed := delivery
	oversubscribed.Evidence.Votes = append(append([]consensus.Vote(nil), votes...), votes[0])
	if err := transport.PostCertifiedBlock(httpReceiver.URL, oversubscribed); err == nil {
		t.Fatal("eight authentically signed votes bypassed pinned 7-validator preflight")
	}
	if receiver.ledger.Status().Height != 0 {
		t.Fatal("oversubscribed signed delivery changed receiver finalized height")
	}
	if err := transport.PostCertifiedBlock(httpReceiver.URL, delivery); err != nil {
		t.Fatalf("real 512 transaction near-max certified HTTP delivery: %v", err)
	}
	if got := receiver.ledger.Status().Height; got != 1 {
		t.Fatalf("receiver finalized height %d, want 1", got)
	}
	if latest, ok := receiver.ledger.LatestBlock(); !ok ||
		latest.Hash != block.Hash || len(latest.Transactions) != transactionCount {
		t.Fatalf("receiver lost maximal signed delivery block: %+v", latest)
	}
	if view := receiver.ledger.View(owner.address); view.Nonce != transactionCount || view.Balance != 0 {
		t.Fatalf("receiver failed to execute all 512 signed nonce-ordered transfers: %+v", view)
	}
	if view := receiver.ledger.View(receiverAddress); view.Balance != transactionCount {
		t.Fatalf("receiver credited %d expected %d", view.Balance, transactionCount)
	}
	// This is the FULL 15-18 MiB signed 7-validator body with an unknown
	// Content-Length (not an unsigned or whitespace-filled size probe).
	// Authenticated chunked replay must be accepted without height drift.
	chunked := signedPeerRequestWithSigner(t, signers[validators[0].Address], http.MethodPost,
		"/v1/internal/certified-blocks", wire)
	chunked.ContentLength = -1
	recorder := httptest.NewRecorder()
	receiver.PublicHandler(PublicHandlerOptions{}).ServeHTTP(recorder, chunked)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("maximum signed 512-tx chunked replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if receiver.ledger.Status().Height != 1 {
		t.Fatal("maximum signed chunked replay unexpectedly changed finalized height")
	}

	// Continue from the 512-transaction finalized state with a DIFFERENT
	// signed transaction and a new 7-vote QC. This checks that near-wire-cap
	// delivery does not poison the next height or its recovered state root.
	secondTx := tx.Envelope{
		ChainID: protocol.DefaultChainID, Domain: protocol.TransactionDomain,
		From: secondOwner.address, To: receiverAddress,
		Amount: 1, Nonce: 1, PublicKey: secondOwner.publicKey,
		Memo: "following maximal signed certified delivery",
	}
	secondTx.Payload = secondTx.CanonicalPayload()
	secondTx.Signature = signPayload(t, secondOwner.privateKey, secondTx.Payload)
	if err := secondTx.ValidateForChain(protocol.DefaultChainID); err != nil {
		t.Fatalf("second-height signed transaction invalid: %v", err)
	}
	nextProposerAddress := receiver.ledger.Consensus().NextProposer
	nextProposer, ok := signers[nextProposerAddress]
	if !ok {
		t.Fatalf("no scheduled height-two proposer in pinned roster: %s", nextProposerAddress)
	}
	secondProposal := signedConsensusProposalForServer(t, receiver, nextProposer, 2, 0,
		block.Hash, time.Now().UTC(), []tx.Envelope{secondTx})
	if err := secondProposal.ValidateForChain(protocol.DefaultChainID); err != nil {
		t.Fatalf("height-two consensus proposal invalid: %v", err)
	}
	secondBlock := ledger.Block{
		ChainID: secondProposal.ChainID, Height: secondProposal.Height,
		Hash: secondProposal.BlockHash, PreviousHash: secondProposal.PreviousHash,
		StateRoot: secondProposal.StateRoot, ProducedAt: secondProposal.ProducedAt,
		TransactionCount: 1,
		TransactionIDs:   append([]string(nil), secondProposal.TransactionIDs...),
		Transactions:     []tx.Envelope{secondTx},
	}
	secondVotes := make([]consensus.Vote, 0, validatorCount)
	for _, validator := range validators {
		secondVotes = append(secondVotes, signedConsensusVote(t, signers[validator.Address], 2, 0, secondProposal.BlockHash))
	}
	secondDelivery := certifiedBlockDelivery{Block: secondBlock, Evidence: ledger.CertifiedBlockEvidence{
		Proposal: secondProposal, Votes: secondVotes,
	}}
	brokenAncestry := secondDelivery
	brokenAncestry.Block.PreviousHash = strings.Repeat("0", 64)
	if err := transport.PostCertifiedBlock(httpReceiver.URL, brokenAncestry); err == nil {
		t.Fatal("validly signed height-two QC with tampered block ancestry unexpectedly imported")
	}
	if receiver.ledger.Status().Height != 1 {
		t.Fatal("tampered height-two block changed finalized state")
	}
	if err := transport.PostCertifiedBlock(httpReceiver.URL, secondDelivery); err != nil {
		t.Fatalf("real second-height seven-vote HTTP certified delivery after maximal body: %v", err)
	}
	if receiver.ledger.Status().Height != 2 {
		t.Fatalf("receiver failed to finalize second certified height: %d", receiver.ledger.Status().Height)
	}
	if view := receiver.ledger.View(secondOwner.address); view.Nonce != 1 || view.Balance != 0 {
		t.Fatalf("second-height sender state invalid: %+v", view)
	}
	if view := receiver.ledger.View(receiverAddress); view.Balance != transactionCount+1 {
		t.Fatalf("second-height recipient balance %d, want %d", view.Balance, transactionCount+1)
	}

	receiver.Close()
	reopened, err := NewServerWithConfig(receiverConfig)
	if err != nil {
		t.Fatalf("cold-open 512-transaction recipient: %v", err)
	}
	defer reopened.Close()
	if first, ok := reopened.ledger.BlockAtHeight(1); !ok ||
		first.Hash != block.Hash || len(first.Transactions) != transactionCount {
		t.Fatal("cold-reopened recipient lost original 512-transaction signed block")
	}
	if latest, ok := reopened.ledger.LatestBlock(); !ok ||
		reopened.ledger.Status().Height != 2 || latest.Hash != secondBlock.Hash ||
		len(latest.Transactions) != 1 {
		t.Fatal("cold-reopened recipient lost signed second height after maximum body")
	}
	for _, height := range []uint64{1, 2} {
		if _, ok := reopened.ledger.CertifiedBlockEvidenceAt(height); !ok {
			t.Fatalf("cold-reopened recipient lost genuine signed certificate at height %d", height)
		}
	}
	if view := reopened.ledger.View(owner.address); view.Nonce != transactionCount {
		t.Fatalf("reopened sender nonce %d, expected %d", view.Nonce, transactionCount)
	}
	if view := reopened.ledger.View(receiverAddress); view.Balance != transactionCount+1 {
		t.Fatalf("reopened recipient balance %d, expected %d", view.Balance, transactionCount+1)
	}
	if view := reopened.ledger.View(secondOwner.address); view.Nonce != 1 || view.Balance != 0 {
		t.Fatalf("reopened second-height signer state invalid: %+v", view)
	}
}
