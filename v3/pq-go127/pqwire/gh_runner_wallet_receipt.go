package pqwire

import (
	"bytes"
	"crypto/sha256"
)

// GHRunnerVerifiedWalletReceipt is a read-only historical result from the
// bounded original-runner H1->H2 proof. It is not a production payment
// confirmation, trust pin, signing authorization or live wallet balance.
type GHRunnerVerifiedWalletReceipt struct {
	TransferCommitment [32]byte
	SenderKeySHA256    [32]byte
	RecipientKeySHA256 [32]byte
	Sender             ExperimentalVerifiedAccount
	Recipient          ExperimentalVerifiedAccount
	Tip                GHRunnerExecutedTwoHeightResult
	Amount             uint64
	Nonce              uint64
}

// VerifyPinnedOriginalGHRunnerWalletReceipt requires separately supplied
// source/H0/H1/H2 pins AND the intended signed transfer message commitment.
// The caller authenticates these pins; a source-lab candidate is not an
// independently governed genesis. No receipt is returned before the full
// original-key proof and both phase QCs at both heights have passed.
//
// H2 is empty in this particular proof format. Its ParentAccounts snapshot
// is compared account-for-account with reexecuted H1 by the underlying
// verifier, and H2's state root is independently pinned. Reading those
// checked accounts therefore does not require a second execution pass.
func VerifyPinnedOriginalGHRunnerWalletReceipt(
	b GHRunnerExecutedTwoHeightBundle,
	pinnedH0 ExperimentalCheckpoint,
	pinnedH0StateRoot, expectedH1BlockHash, expectedH1StateRoot,
	expectedH2BlockHash, expectedH2StateRoot, expectedTransfer [32]byte,
	sha, runID, attempt string,
) (GHRunnerVerifiedWalletReceipt, error) {
	fail := func() (GHRunnerVerifiedWalletReceipt, error) {
		return GHRunnerVerifiedWalletReceipt{}, ErrGHRunnerPolka
	}
	if expectedTransfer == ([32]byte{}) || len(b.H1.Candidate.Transfers) != 1 {
		return fail()
	}
	tx := b.H1.Candidate.Transfers[0]
	digest, err := tx.Commitment()
	if err != nil || digest != expectedTransfer {
		return fail()
	}
	tip, err := VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		b, pinnedH0, pinnedH0StateRoot, expectedH1BlockHash, expectedH1StateRoot,
		expectedH2BlockHash, expectedH2StateRoot, sha, runID, attempt,
	)
	if err != nil {
		return fail()
	}
	var from, to ExperimentalVerifiedAccount
	for _, account := range b.H2.ParentAccounts {
		if bytes.Equal(account.PublicKey, tx.From) {
			from = ExperimentalVerifiedAccount{Exists: true, Balance: account.Balance, Nonce: account.Nonce}
		}
		if bytes.Equal(account.PublicKey, tx.To) {
			to = ExperimentalVerifiedAccount{Exists: true, Balance: account.Balance, Nonce: account.Nonce}
		}
	}
	if !from.Exists || !to.Exists {
		return fail()
	}
	return GHRunnerVerifiedWalletReceipt{
		TransferCommitment: digest,
		SenderKeySHA256:    sha256.Sum256(tx.From),
		RecipientKeySHA256: sha256.Sum256(tx.To),
		Sender:             from,
		Recipient:          to,
		Tip:                tip,
		Amount:             tx.Amount,
		Nonce:              tx.Nonce,
	}, nil
}
