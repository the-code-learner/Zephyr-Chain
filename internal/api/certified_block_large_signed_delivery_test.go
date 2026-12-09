package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/internal/consensus"
	"github.com/zephyr-chain/zephyr-chain/internal/dpos"
	"github.com/zephyr-chain/zephyr-chain/internal/protocol"
	"github.com/zephyr-chain/zephyr-chain/internal/tx"
)

// Proves an ACTUAL admitted >1 MiB certified-block JSON body is transported
// with an authenticated P-256 peer proof, validated against five independently
// signed votes for seven local validators, executed, and persisted after a cold
// receiver restart. No simulated QC or malformed JSON is counted as finality.
// These are separate HTTP node runtimes on ONE test host, not independent hosts.
func TestCertifiedDeliveryValidSignedLargeBodyOverRealHTTPWithColdRecovery(t *testing.T) {
	const (
		validatorCount   = 7
		transactionCount = 100
		route            = "/v1/internal/certified-blocks"
		recipient        = "zph_large_certified_wire_recipient"
	)
	signers := make([]consensusSigner, 0, validatorCount)
	validators := make([]dpos.Validator, 0, validatorCount)
	signerByAddress := make(map[string]consensusSigner, validatorCount)
	for i := 0; i < validatorCount; i++ {
		signer := newConsensusSigner(t)
		signers = append(signers, signer)
		signerByAddress[signer.address] = signer
		validators = append(validators, dpos.Validator{
			Rank: i + 1, Address: signer.address,
			VotingPower: 10_000, SelfStake: 10_000,
		})
	}
	config := dpos.ElectionConfig{MaxValidators: validatorCount, MinSelfStake: 1, MaxMissedBlocks: 100}
	producerConfig := Config{
		DataDir: t.TempDir(), NodeID: "large-certified-producer",
		ValidatorPrivateKey:   encodedPrivateKey(t, signers[0].privateKey),
		EnableBlockProduction: false, EnablePeerSync: false,
		BlockInterval: 0, SyncInterval: 0, MaxTransactionsPerBlock: 128,
		RequireConsensusCertificates: true,
	}
	receiverConfig := Config{
		DataDir: t.TempDir(), NodeID: "large-certified-receiver",
		EnableBlockProduction: false, EnablePeerSync: false,
		BlockInterval: 0, SyncInterval: 0, MaxTransactionsPerBlock: 128,
		RequireConsensusCertificates: true,
	}
	producer := newTestServer(t, producerConfig)
	receiver := newTestServer(t, receiverConfig)
	for _, node := range []*Server{producer, receiver} {
		if _, err := node.ledger.SetValidators(validators, config); err != nil {
			t.Fatalf("pin validator roster: %v", err)
		}
	}

	owner := newConsensusSigner(t)
	for _, node := range []*Server{producer, receiver} {
		if _, err := node.ledger.Credit(owner.address, 1_000); err != nil {
			t.Fatalf("seed IDENTICAL local test-only account state: %v", err)
		}
	}
	transactions := make([]tx.Envelope, 0, transactionCount)
	for i := 0; i < transactionCount; i++ {
		envelope := tx.Envelope{
			ChainID: protocol.DefaultChainID, Domain: protocol.TransactionDomain,
			From: owner.address, To: recipient, Amount: 1, Nonce: uint64(i + 1),
			Memo: strings.Repeat("signed-wire-", 450), PublicKey: owner.publicKey,
		}
		envelope.Payload = envelope.CanonicalPayload()
		envelope.Signature = signPayload(t, owner.privateKey, envelope.Payload)
		if err := envelope.ValidateWireSize(); err != nil {
			t.Fatalf("transaction %d not admissible: %v", i, err)
		}
		if _, err := producer.ledger.Accept(envelope); err != nil {
			t.Fatalf("transaction %d failed mempool admission: %v", i, err)
		}
		transactions = append(transactions, envelope)
	}

	producedAt := time.Now().UTC()
	candidate, err := producer.ledger.BuildNextBlock(128, producedAt)
	if err != nil || len(candidate.Transactions) != transactionCount {
		t.Fatalf("build full certified candidate: txs=%d err=%v", len(candidate.Transactions), err)
	}
	proposer, ok := signerByAddress[producer.ledger.Consensus().NextProposer]
	if !ok {
		t.Fatal("scheduled proposer not in pinned seven-validator roster")
	}
	proposal := signedConsensusProposalForServer(t, producer, proposer, candidate.Height, 0,
		candidate.PreviousHash, candidate.ProducedAt, transactions)
	if err := producer.ledger.RecordProposal(proposal); err != nil {
		t.Fatalf("signed large proposal: %v", err)
	}
	for i := 0; i < 5; i++ {
		vote := signedConsensusVote(t, signers[i], candidate.Height, proposal.Round, proposal.BlockHash)
		if _, _, err := producer.ledger.RecordVote(vote); err != nil {
			t.Fatalf("signed vote %d: %v", i, err)
		}
	}
	block, err := producer.ledger.ProduceBlockWithOptions(128, candidate.ProducedAt, true)
	if err != nil {
		t.Fatalf("produce real certified block: %v", err)
	}
	evidence, ok := producer.ledger.CertifiedBlockEvidenceAt(block.Height)
	if !ok || len(evidence.Votes) != 5 {
		t.Fatalf("producer did not export authentic 5/7 QC: votes=%d", len(evidence.Votes))
	}
	delivery := certifiedBlockDelivery{Block: block, Evidence: evidence}
	wire, err := json.Marshal(delivery)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) <= int(maxPublicRequestBodyBytes) || int64(len(wire)) > maxCertifiedBlockDeliveryBytes {
		t.Fatalf("expected valid signed wire strictly inside (1 MiB, 64 MiB]: got %d bytes", len(wire))
	}
	t.Logf("real certified signed wire bytes=%d, tx=%d, votes=%d/7", len(wire), len(block.Transactions), len(evidence.Votes))

	// Real outbound transport posts the full serialized evidence over HTTP
	// with its own signed request identity. The receiver uses the process
	// PublicHandler, not the test-only direct internal handler.
	httpReceiver := httptest.NewServer(receiver.PublicHandler(PublicHandlerOptions{}))
	defer httpReceiver.Close()
	transport, ok := producer.transport.(certifiedBlockDeliveryTransport)
	if !ok {
		t.Fatal("signed production transport lacks certified delivery")
	}

	minority := delivery
	minority.Evidence.Votes = append([]consensus.Vote(nil), evidence.Votes[:4]...)
	if err := transport.PostCertifiedBlock(httpReceiver.URL, minority); err == nil {
		t.Fatal("authenticated over-1-MiB minority QC unexpectedly accepted")
	}
	forged := delivery
	forged.Evidence.Votes = append([]consensus.Vote(nil), evidence.Votes...)
	forged.Evidence.Votes[0].Signature = "forged"
	if err := transport.PostCertifiedBlock(httpReceiver.URL, forged); err == nil {
		t.Fatal("authenticated over-1-MiB forged vote unexpectedly accepted")
	}
	if receiver.ledger.Status().Height != 0 {
		t.Fatal("negative signed deliveries advanced recipient before valid quorum")
	}
	if err := transport.PostCertifiedBlock(httpReceiver.URL, delivery); err != nil {
		t.Fatalf("real >1 MiB signed certified HTTP transfer rejected: %v", err)
	}
	if receiver.ledger.Status().Height != 1 {
		t.Fatal("receiver did not finalize real signed HTTP block at height 1")
	}
	if latest, ok := receiver.ledger.LatestBlock(); !ok ||
		latest.Hash != block.Hash || len(latest.Transactions) != transactionCount {
		t.Fatalf("receiver committed different certified block: %+v", latest)
	}
	if view := receiver.ledger.View(owner.address); view.Nonce != transactionCount {
		t.Fatalf("receiver did not execute all signed transactions: nonce=%d", view.Nonce)
	}
	if view := receiver.ledger.View(recipient); view.Balance != transactionCount {
		t.Fatalf("receiver recipient balance=%d, want %d", view.Balance, transactionCount)
	}

	// A second independent signed request using chunked framing must also
	// survive the public wrapper and cryptographic peer proof reader.
	chunked := signedPeerRequestWithSigner(t, signers[0], http.MethodPost, route, wire)
	chunked.ContentLength = -1
	recorder := httptest.NewRecorder()
	receiver.PublicHandler(PublicHandlerOptions{}).ServeHTTP(recorder, chunked)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("valid chunked >1 MiB certified replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// Close the receiver and recreate it from its previously committed disk
	// state; no mempool replay, validator re-enrollment or faucet refill.
	receiver.Close()
	reopened, err := NewServerWithConfig(receiverConfig)
	if err != nil {
		t.Fatalf("cold-open independently finalized receiver: %v", err)
	}
	defer reopened.Close()
	if reopened.ledger.Status().Height != block.Height {
		t.Fatalf("cold-reopened height=%d, want %d", reopened.ledger.Status().Height, block.Height)
	}
	if latest, ok := reopened.ledger.LatestBlock(); !ok || latest.Hash != block.Hash {
		t.Fatalf("cold-reopened receiver lost verified block hash %s", block.Hash)
	}
	if view := reopened.ledger.View(owner.address); view.Nonce != transactionCount {
		t.Fatalf("cold-reopened receiver lost executed account nonce: %d", view.Nonce)
	}
	if view := reopened.ledger.View(recipient); view.Balance != transactionCount {
		t.Fatalf("cold-reopened receiver lost executed recipient balance: %d", view.Balance)
	}
}
