package main

import (
	"encoding/hex"
	"strconv"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Absence in a verified bounded history omits all inclusion-only fields.
// Decimal strings preserve exact uint64 values in browser clients.
type verifiedTransferDocument struct {
	Commitment      string                   `json:"transfer_commitment_hex"`
	Found           bool                     `json:"found_in_verified_history"`
	SignatureSHA256 string                   `json:"signature_sha256,omitempty"`
	BlockHash       string                   `json:"block_hash_hex,omitempty"`
	Height          string                   `json:"height,omitempty"`
	Epoch           string                   `json:"epoch,omitempty"`
	Index           string                   `json:"body_index,omitempty"`
	Amount          string                   `json:"amount_atomic_units,omitempty"`
	Nonce           string                   `json:"transfer_nonce,omitempty"`
	SenderAtTip     *verifiedAccountDocument `json:"sender_at_verified_tip,omitempty"`
	RecipientAtTip  *verifiedAccountDocument `json:"recipient_at_verified_tip,omitempty"`
}

func verifiedTransferReport(r pqwire.ExperimentalVerifiedTransferReceipt) *verifiedTransferDocument {
	doc := &verifiedTransferDocument{Commitment: hex.EncodeToString(r.Commitment[:]), Found: r.Found}
	if !r.Found {
		return doc
	}
	account := func(pin [32]byte, a pqwire.ExperimentalVerifiedAccount) *verifiedAccountDocument {
		return &verifiedAccountDocument{
			PublicKeySHA256: hex.EncodeToString(pin[:]),
			Exists:          a.Exists,
			Balance:         strconv.FormatUint(a.Balance, 10),
			Nonce:           strconv.FormatUint(a.Nonce, 10),
		}
	}
	doc.SignatureSHA256 = hex.EncodeToString(r.SignatureSHA256[:])
	doc.BlockHash = hex.EncodeToString(r.BlockHash[:])
	doc.Height = strconv.FormatUint(r.Height, 10)
	doc.Epoch = strconv.FormatUint(r.Epoch, 10)
	doc.Index = strconv.FormatUint(r.Index, 10)
	doc.Amount = strconv.FormatUint(r.Amount, 10)
	doc.Nonce = strconv.FormatUint(r.Nonce, 10)
	doc.SenderAtTip = account(r.SenderKeySHA256, r.SenderAtTip)
	doc.RecipientAtTip = account(r.RecipientKeySHA256, r.RecipientAtTip)
	return doc
}
