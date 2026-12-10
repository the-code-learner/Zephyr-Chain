package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

var ErrExperimentalExecution = errors.New("invalid or unpinned experimental V3 PQ transaction execution")

const (
	// Small, deliberately restrictive offline-only resource budgets.
	MaxExperimentalAccounts          = 256
	MaxExperimentalTransfersPerBlock = 128
	MaxExperimentalChainTransfers    = 1024
	experimentalAccountsDomain       = "zephyr/v3/experimental/accounts-state/1"
	experimentalTransferDomain       = "zephyr/v3/experimental/transfer/1"
	experimentalTransferBodyDomain   = "zephyr/v3/experimental/ordered-transfer-body/1"
)

// ExperimentalAccount is a pre-provisioned FIPS 204 ML-DSA-65 account.
// Balance is denominated in abstract indivisible lab units; no fees,
// issuance, minting, account creation, freeze policy or production economics.
// Nonce denotes the most recent successfully executed outgoing transfer.
type ExperimentalAccount struct {
	PublicKey []byte
	Balance   uint64
	Nonce     uint64
}

// ExperimentalTransfer is a bounded, single-sender, deterministic
// transfer over an ALREADY AUTHORIZED ledger account. A signer-provided
// From key is not enough: the execution verifier checks membership in
// externally state-root-pinned accounts and the next exact nonce.
type ExperimentalTransfer struct {
	Network   [32]byte
	Epoch     uint64
	Height    uint64
	Nonce     uint64
	Amount    uint64
	From      []byte
	To        []byte
	Signature []byte
}

func (tx ExperimentalTransfer) shape(needSignature bool) error {
	if tx.Network == ([32]byte{}) || tx.Height == 0 || tx.Nonce == 0 ||
		tx.Amount == 0 || len(tx.From) != PublicKeySize ||
		len(tx.To) != PublicKeySize || bytes.Equal(tx.From, tx.To) ||
		(needSignature && len(tx.Signature) != SignatureSize) {
		return ErrExperimentalExecution
	}
	return nil
}

// Commitment binds the canonical signed-transfer MESSAGE, including
// network, epoch, exact height, nonce, amount and both full ML-DSA keys.
// The cryptographic signature is NOT itself hashed into this digest;
// ExperimentalTransfersRoot separately binds full signatures as part of
// the exact, order-sensitive candidate body committed by the block header.
func (tx ExperimentalTransfer) Commitment() ([32]byte, error) {
	if err := tx.shape(false); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(experimentalTransferDomain))
	h.Write([]byte{0})
	h.Write(tx.Network[:])
	var n [8]byte
	for _, v := range []uint64{tx.Epoch, tx.Height, tx.Nonce, tx.Amount} {
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	h.Write(tx.From)
	h.Write(tx.To)
	var root [32]byte
	copy(root[:], h.Sum(nil))
	return root, nil
}

// SignExperimentalTransfer creates real ML-DSA-65 signatures with a
// transfer-only signing context. The caller must enforce hardware-backed
// policy, key protection and anti-double-sign custody independently.
// The recipient must already exist in the state authorized by the client.
func SignExperimentalTransfer(
	key *mldsa.PrivateKey,
	network [32]byte, epoch, height, nonce, amount uint64,
	recipient []byte,
) (ExperimentalTransfer, error) {
	if key == nil {
		return ExperimentalTransfer{}, ErrExperimentalExecution
	}
	tx := ExperimentalTransfer{
		Network: network, Epoch: epoch, Height: height,
		Nonce: nonce, Amount: amount,
		From: append([]byte(nil), key.PublicKey().Bytes()...),
		To:   append([]byte(nil), recipient...),
	}
	if err := tx.shape(false); err != nil {
		return ExperimentalTransfer{}, err
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), tx.To); err != nil {
		return ExperimentalTransfer{}, ErrExperimentalExecution
	}
	digest, _ := tx.Commitment()
	signature, err := key.Sign(nil, digest[:], &mldsa.Options{Context: experimentalTransferDomain})
	if err != nil || len(signature) != SignatureSize {
		return ExperimentalTransfer{}, ErrExperimentalExecution
	}
	tx.Signature = signature
	return tx, nil
}

// VerifyExperimentalTransferSignature does only cryptographic validation;
// alone it cannot prove balance, account authorization, nonce freshness or
// membership in a finalized chain. All are checked during execution.
func VerifyExperimentalTransferSignature(tx ExperimentalTransfer) error {
	if err := tx.shape(true); err != nil {
		return err
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), tx.From)
	if err != nil {
		return ErrExperimentalExecution
	}
	digest, err := tx.Commitment()
	if err != nil {
		return err
	}
	if err := mldsa.Verify(key, digest[:], tx.Signature, &mldsa.Options{Context: experimentalTransferDomain}); err != nil {
		return ErrExperimentalExecution
	}
	return nil
}

// ExperimentalAccountsRoot commits a complete, bounded account snapshot
// in canonical public-key order with explicit network/length framing.
// This is NOT a sparse-Merkle or efficient Citizen inclusion proof.
// The EXPECTED parent root MUST be independently authenticated; a peer
// may supply these accounts as untrusted proof data, never as the pin.
func ExperimentalAccountsRoot(network [32]byte, accounts []ExperimentalAccount) ([32]byte, error) {
	if network == ([32]byte{}) || len(accounts) == 0 ||
		len(accounts) > MaxExperimentalAccounts {
		return [32]byte{}, ErrExperimentalExecution
	}
	ordered := append([]ExperimentalAccount(nil), accounts...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	var supply uint64
	for i, a := range ordered {
		if len(a.PublicKey) != PublicKeySize {
			return [32]byte{}, ErrExperimentalExecution
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), a.PublicKey); err != nil {
			return [32]byte{}, ErrExperimentalExecution
		}
		if i > 0 && bytes.Equal(ordered[i-1].PublicKey, a.PublicKey) {
			return [32]byte{}, ErrExperimentalExecution
		}
		if a.Balance > math.MaxUint64-supply {
			return [32]byte{}, ErrExperimentalExecution
		}
		supply += a.Balance
	}
	h := sha256.New()
	h.Write([]byte(experimentalAccountsDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var count [2]byte
	binary.BigEndian.PutUint16(count[:], uint16(len(ordered)))
	h.Write(count[:])
	var n [8]byte
	for _, a := range ordered {
		h.Write(a.PublicKey)
		binary.BigEndian.PutUint64(n[:], a.Balance)
		h.Write(n[:])
		binary.BigEndian.PutUint64(n[:], a.Nonce)
		h.Write(n[:])
	}
	var root [32]byte
	copy(root[:], h.Sum(nil))
	return root, nil
}

// ExperimentalTransfersRoot is an order-sensitive body commitment. All
// signatures, not just transfer messages, are committed by the header.
// A zero-length body has a DISTINCT, nonzero deterministic commitment.
func ExperimentalTransfersRoot(
	network [32]byte, epoch, height uint64, transfers []ExperimentalTransfer,
) ([32]byte, error) {
	if network == ([32]byte{}) || height == 0 ||
		len(transfers) > MaxExperimentalTransfersPerBlock {
		return [32]byte{}, ErrExperimentalExecution
	}
	h := sha256.New()
	h.Write([]byte(experimentalTransferBodyDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], epoch)
	h.Write(n[:])
	binary.BigEndian.PutUint64(n[:], height)
	h.Write(n[:])
	var count [2]byte
	binary.BigEndian.PutUint16(count[:], uint16(len(transfers)))
	h.Write(count[:])
	for _, tx := range transfers {
		if tx.Network != network || tx.Epoch != epoch || tx.Height != height ||
			tx.shape(true) != nil {
			return [32]byte{}, ErrExperimentalExecution
		}
		digest, err := tx.Commitment()
		if err != nil {
			return [32]byte{}, err
		}
		h.Write(digest[:])
		h.Write(tx.Signature)
	}
	var root [32]byte
	copy(root[:], h.Sum(nil))
	return root, nil
}

// ExecuteExperimentalTransfers replays ONE height against a defensive copy
// of a bounded, fully enumerated and independently authenticated account
// snapshot. Caller must pin the INPUT state root before accepting results.
// No account auto-creation, partial transaction acceptance or inflation.
func ExecuteExperimentalTransfers(
	network [32]byte, epoch, height uint64,
	accounts []ExperimentalAccount,
	transfers []ExperimentalTransfer,
) ([]ExperimentalAccount, [32]byte, error) {
	if _, err := ExperimentalAccountsRoot(network, accounts); err != nil {
		return nil, [32]byte{}, err
	}
	if _, err := ExperimentalTransfersRoot(network, epoch, height, transfers); err != nil {
		return nil, [32]byte{}, err
	}
	next := make([]ExperimentalAccount, len(accounts))
	index := make(map[string]int, len(accounts))
	for i, a := range accounts {
		next[i] = ExperimentalAccount{
			PublicKey: append([]byte(nil), a.PublicKey...),
			Balance:   a.Balance, Nonce: a.Nonce,
		}
		index[string(a.PublicKey)] = i
	}
	for i, tx := range transfers {
		from, okFrom := index[string(tx.From)]
		to, okTo := index[string(tx.To)]
		if !okFrom || !okTo || from == to ||
			tx.Amount > next[from].Balance ||
			next[from].Nonce == math.MaxUint64 ||
			tx.Nonce != next[from].Nonce+1 ||
			tx.Amount > math.MaxUint64-next[to].Balance {
			return nil, [32]byte{}, fmt.Errorf("%w: transfer %d state or nonce mismatch", ErrExperimentalExecution, i)
		}
		if err := VerifyExperimentalTransferSignature(tx); err != nil {
			return nil, [32]byte{}, fmt.Errorf("%w: transfer %d ML-DSA signature mismatch", ErrExperimentalExecution, i)
		}
		next[from].Balance -= tx.Amount
		next[from].Nonce++
		next[to].Balance += tx.Amount
	}
	root, err := ExperimentalAccountsRoot(network, next)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return next, root, nil
}

// ExperimentalExecutedBlockEvidence couples an offline signed header + QC
// with its complete, ordered ML-DSA-65 transfer body. It is still NOT
// evidence of a true multi-phase BFT commit or a finalized production state.
type ExperimentalExecutedBlockEvidence struct {
	Signed    ExperimentalBlockEvidence
	Transfers []ExperimentalTransfer
}

// VerifyPinnedExperimentalExecutedBlockChain checks both the previously
// implemented bounded old-roster -> next-height new-roster signed-header QC
// proof and deterministic, non-inflationary ML-DSA transfer execution.
// The parent state root and final tip state root MUST both be independent
// authenticated pins (never copied from untrusted peer-supplied headers).
// This is an offline source-only execution precondition, not BFT finality,
// public genesis authenticity, production wallet or account key custody.
func VerifyPinnedExperimentalExecutedBlockChain(
	pinnedParent ExperimentalCheckpoint,
	pinnedParentStateRoot [32]byte,
	initialAccounts []ExperimentalAccount,
	initialRoster []Validator,
	blocks []ExperimentalExecutedBlockEvidence,
	pinnedTip ExperimentalCheckpoint,
	pinnedTipStateRoot [32]byte,
) error {
	if pinnedParentStateRoot == ([32]byte{}) ||
		pinnedTipStateRoot == ([32]byte{}) ||
		len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks {
		return ErrExperimentalExecution
	}
	count := 0
	chain := make([]ExperimentalBlockEvidence, len(blocks))
	for i, block := range blocks {
		if len(block.Transfers) > MaxExperimentalTransfersPerBlock ||
			len(block.Transfers) > MaxExperimentalChainTransfers-count {
			return ErrExperimentalExecution
		}
		count += len(block.Transfers)
		chain[i] = block.Signed
	}
	// The signer roster and both QC/transition proofs are authenticated
	// BEFORE accepting any execution-backed state root as part of a chain.
	if err := VerifyPinnedExperimentalBlockChain(pinnedParent, initialRoster, chain, pinnedTip); err != nil {
		return fmt.Errorf("%w: invalid signed QC/epoch ancestry: %v", ErrExperimentalExecution, err)
	}
	startRoot, err := ExperimentalAccountsRoot(pinnedParent.Network, initialAccounts)
	if err != nil || startRoot != pinnedParentStateRoot {
		return ErrExperimentalExecution
	}
	current := append([]ExperimentalAccount(nil), initialAccounts...)
	for i, block := range blocks {
		header := block.Signed.Header
		bodyRoot, err := ExperimentalTransfersRoot(header.Network, header.Epoch, header.Height, block.Transfers)
		if err != nil || bodyRoot != header.TransfersRoot {
			return fmt.Errorf("%w: block %d committed body mismatch", ErrExperimentalExecution, i)
		}
		next, stateRoot, err := ExecuteExperimentalTransfers(
			header.Network, header.Epoch, header.Height, current, block.Transfers,
		)
		if err != nil || stateRoot != header.StateRoot {
			return fmt.Errorf("%w: block %d executed state mismatch: %v", ErrExperimentalExecution, i, err)
		}
		current = next
	}
	tipRoot, err := ExperimentalAccountsRoot(pinnedTip.Network, current)
	if err != nil || tipRoot != pinnedTipStateRoot {
		return ErrExperimentalExecution
	}
	return nil
}
