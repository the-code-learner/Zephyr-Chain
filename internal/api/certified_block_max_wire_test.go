package api

import (
	"encoding/json"
	"errors"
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
	for _, node := range []*Server{producer, receiver} {
		if _, err := node.ledger.Credit(owner.address, transactionCount); err != nil {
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
	receiver.Close()
	reopened, err := NewServerWithConfig(receiverConfig)
	if err != nil {
		t.Fatalf("cold-open 512-transaction recipient: %v", err)
	}
	defer reopened.Close()
	if latest, ok := reopened.ledger.LatestBlock(); !ok ||
		reopened.ledger.Status().Height != 1 || latest.Hash != block.Hash ||
		len(latest.Transactions) != transactionCount {
		t.Fatal("cold-reopened recipient lost 512-transaction signed block")
	}
	if view := reopened.ledger.View(owner.address); view.Nonce != transactionCount {
		t.Fatalf("reopened sender nonce %d, expected %d", view.Nonce, transactionCount)
	}
	if view := reopened.ledger.View(receiverAddress); view.Balance != transactionCount {
		t.Fatalf("reopened recipient balance %d, expected %d", view.Balance, transactionCount)
	}
}
