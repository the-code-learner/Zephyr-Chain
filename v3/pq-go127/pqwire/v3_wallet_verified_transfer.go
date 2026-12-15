package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"math"
)

// SignPinnedExperimentalV3OnlyNextTransfer prepares and signs one transfer
// for the height immediately after an independently authenticated historical
// tip. All sender/recipient balances and the nonce come from the complete
// verified V3 execution, not a peer's wallet response or a caller-selected
// nonce/epoch/height. The caller must establish the freshness of the pins,
// control the wallet key securely and intentionally approve the recipient
// and amount. No transaction is published, reserved, minted or finalized.
//
// Research-only: the transfer signature binds network, epoch, height,
// nonce, amount and both account keys, not the exact parent block hash.
// A stale but valid external pin or a conflicting history can still cause
// a signed intent to be unusable or accepted on a different eligible fork.
// This function is not a mempool, anti-double-spend custody mechanism,
// production wallet, independently governed finality or signing journal.
func SignPinnedExperimentalV3OnlyNextTransfer(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
	key *mldsa.PrivateKey,
	recipient []byte,
	amount uint64,
) (ExperimentalTransfer, error) {
	if key == nil || amount == 0 || expectedTip.Height == math.MaxUint64 ||
		len(recipient) != PublicKeySize {
		return ExperimentalTransfer{}, ErrExperimentalExecution
	}
	sender := key.PublicKey().Bytes()
	if len(sender) != PublicKeySize || bytes.Equal(sender, recipient) {
		return ExperimentalTransfer{}, ErrExperimentalExecution
	}
	// Snapshot the caller's public recipient before verification.
	to := append([]byte(nil), recipient...)
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedTipStateRoot,
	)
	if err != nil {
		return ExperimentalTransfer{}, err
	}
	nonce, err := nextVerifiedWalletNonce(accounts, sender, to, amount)
	if err != nil {
		return ExperimentalTransfer{}, err
	}
	// Only after ALL genesis, phase, proposer, committee, execution and
	// independent pin checks, plus exact account membership and funding.
	tx, err := SignExperimentalTransfer(
		key, expectedTip.Network, expectedTip.ActiveEpoch, expectedTip.Height+1,
		nonce, amount, to,
	)
	if err != nil || VerifyExperimentalTransferSignature(tx) != nil {
		return ExperimentalTransfer{}, ErrExperimentalExecution
	}
	return tx, nil
}

// accounts must be the verified, complete executed snapshot. This does
// not itself authenticate any caller-supplied state and is not exported.
func nextVerifiedWalletNonce(accounts []ExperimentalAccount, sender, recipient []byte, amount uint64) (uint64, error) {
	if amount == 0 || bytes.Equal(sender, recipient) {
		return 0, ErrExperimentalExecution
	}
	var from, to *ExperimentalAccount
	for i := range accounts {
		switch {
		case bytes.Equal(accounts[i].PublicKey, sender):
			from = &accounts[i]
		case bytes.Equal(accounts[i].PublicKey, recipient):
			to = &accounts[i]
		}
	}
	if from == nil || to == nil || from.Nonce == math.MaxUint64 ||
		amount > from.Balance || amount > math.MaxUint64-to.Balance {
		return 0, ErrExperimentalExecution
	}
	return from.Nonce + 1, nil
}
