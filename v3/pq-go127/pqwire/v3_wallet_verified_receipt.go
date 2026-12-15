package pqwire

import (
	"bytes"
	"crypto/sha256"
)

// ExperimentalVerifiedTransferReceipt describes a message in the exact
// authenticated history ending at the separately pinned checkpoint.
// Found=false means absence in that bounded history, not mempool absence,
// a failed payment, or global non-inclusion. Balances refer to the tip,
// not the instant the transfer executed. No production finality is implied.
type ExperimentalVerifiedTransferReceipt struct {
	Found              bool
	Commitment         [32]byte
	SignatureSHA256    [32]byte
	BlockHash          [32]byte
	Height             uint64
	Epoch              uint64
	Index              uint64
	Amount             uint64
	Nonce              uint64
	SenderKeySHA256    [32]byte
	RecipientKeySHA256 [32]byte
	SenderAtTip        ExperimentalVerifiedAccount
	RecipientAtTip     ExperimentalVerifiedAccount
}

// VerifyPinnedExperimentalV3OnlyTransfer searches for one caller-selected
// message commitment only AFTER the entire V3 genesis, signed proposer,
// dual phase QC, executed body, roster handover and terminal pin checks.
// The message commitment excludes the signature bytes; the verified block
// body binds those bytes, whose separate SHA256 is returned on inclusion.
// No caller may derive trust pins from the untrusted history.
func VerifyPinnedExperimentalV3OnlyTransfer(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot, transferCommitment [32]byte,
) (ExperimentalVerifiedTransferReceipt, error) {
	fail := func() (ExperimentalVerifiedTransferReceipt, error) {
		return ExperimentalVerifiedTransferReceipt{}, ErrExperimentalV3Only
	}
	if transferCommitment == ([32]byte{}) {
		return fail()
	}
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedTipStateRoot,
	)
	if err != nil {
		return ExperimentalVerifiedTransferReceipt{}, err
	}
	result := ExperimentalVerifiedTransferReceipt{Commitment: transferCommitment}
	for _, block := range blocks {
		for i, tx := range block.Executed.Transfers {
			digest, err := tx.Commitment()
			if err != nil {
				return fail()
			}
			if digest != transferCommitment {
				continue
			}
			// A duplicate matching message is impossible in a valid
			// nonce-checked chain; refuse rather than choose one.
			if result.Found {
				return fail()
			}
			hash, err := block.Executed.Header.Commitment()
			if err != nil {
				return fail()
			}
			result = ExperimentalVerifiedTransferReceipt{
				Found:              true,
				Commitment:         digest,
				SignatureSHA256:    sha256.Sum256(tx.Signature),
				BlockHash:          hash,
				Height:             tx.Height,
				Epoch:              tx.Epoch,
				Index:              uint64(i),
				Amount:             tx.Amount,
				Nonce:              tx.Nonce,
				SenderKeySHA256:    sha256.Sum256(tx.From),
				RecipientKeySHA256: sha256.Sum256(tx.To),
			}
			for _, account := range accounts {
				if bytes.Equal(account.PublicKey, tx.From) {
					result.SenderAtTip = ExperimentalVerifiedAccount{Exists: true, Balance: account.Balance, Nonce: account.Nonce}
				}
				if bytes.Equal(account.PublicKey, tx.To) {
					result.RecipientAtTip = ExperimentalVerifiedAccount{Exists: true, Balance: account.Balance, Nonce: account.Nonce}
				}
			}
			if !result.SenderAtTip.Exists || !result.RecipientAtTip.Exists {
				return fail()
			}
		}
	}
	return result, nil
}
