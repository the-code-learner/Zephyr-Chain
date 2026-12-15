package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"math"
	"testing"
)

func testSignNextWalletTransfer(f testV3OnlyChainFixture, key *mldsa.PrivateKey, recipient []byte, amount uint64) (ExperimentalTransfer, error) {
	return SignPinnedExperimentalV3OnlyNextTransfer(
		f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
		f.accounts, f.proposed, f.tip, f.tipStateRoot, key, recipient, amount,
	)
}

func TestV3OnlyWalletSignsNextHeightAfterVerifiedHandoff(t *testing.T) {
	f := testV3OnlyChain(t)
	sender := f.walletKeys[0]
	recipient := f.walletKeys[2].PublicKey().Bytes()
	tx, err := testSignNextWalletTransfer(f, sender, recipient, 13)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Network != f.genesis.network || tx.Epoch != 1 || tx.Height != 3 ||
		tx.Nonce != 2 || tx.Amount != 13 || !bytes.Equal(tx.From, sender.PublicKey().Bytes()) ||
		!bytes.Equal(tx.To, recipient) || VerifyExperimentalTransferSignature(tx) != nil {
		t.Fatal("wallet did not derive the exact next-height V3 transfer")
	}
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
		f.accounts, f.proposed, f.tip, f.tipStateRoot,
	)
	if err != nil {
		t.Fatal(err)
	}
	// The existing fixture genuinely executes H1 under roster A, activates
	// roster B at H2 and executes another transfer. Now build H3 using
	// the wallet-produced signature and the same new committee.
	signed, tip, next, root := testMakeExecutedBlock(
		t, f.tip, f.rosterB, f.validatorB, accounts,
		[]ExperimentalTransfer{tx}, nil,
	)
	header := signed.Signed.Header
	block := ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: header, Transfers: signed.Transfers,
			Phases: testTwoPhaseProof(t, header, f.rosterB, f.validatorB, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, header, f.rosterB, f.validatorB, 2),
	}
	f.proposed = append(f.proposed, block)
	f.tip, f.tipStateRoot = tip, root
	for i, want := range []ExperimentalVerifiedAccount{
		{Exists: true, Balance: 80, Nonce: 2},
		{Exists: true, Balance: 78, Nonce: 1},
		{Exists: true, Balance: 52, Nonce: 0},
	} {
		got, err := VerifyPinnedExperimentalV3OnlyAccount(
			f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA, f.accounts,
			f.proposed, f.tip, f.tipStateRoot, f.walletKeys[i].PublicKey().Bytes(),
		)
		if err != nil || got != want {
			t.Fatalf("H3 account %d: %+v, want %+v (%v)", i, got, want, err)
		}
	}
	if _, _, err := ExecuteExperimentalTransfers(f.genesis.network, 1, 4, next, []ExperimentalTransfer{tx}); err == nil {
		t.Fatal("old H3 transfer replayed at H4")
	}
	fresh, err := testSignNextWalletTransfer(f, sender, recipient, 1)
	if err != nil || fresh.Nonce != 3 || fresh.Height != 4 {
		t.Fatalf("next transfer did not advance after certified H3: %v", err)
	}
	// Mutating the caller-owned recipient buffer cannot change the signed
	// output after the verified signing operation.
	recipient[0] ^= 1
	if VerifyExperimentalTransferSignature(tx) != nil {
		t.Fatal("signed transfer aliases caller-owned recipient")
	}
}

func TestV3OnlyWalletNextTransferRejectsUnverifiedStateAndInvalidAccounts(t *testing.T) {
	original := testV3OnlyChain(t)
	sender := original.walletKeys[0]
	to := original.walletKeys[2].PublicKey().Bytes()
	unknown, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	reject := func(name string, edit func(*testV3OnlyChainFixture), key *mldsa.PrivateKey, recipient []byte, amount uint64) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			f := original
			f.proposed = cloneV3OnlyProposed(original.proposed)
			f.genesis.cert = testCloneGenesisCert(original.genesis.cert)
			if edit != nil {
				edit(&f)
			}
			tx, err := testSignNextWalletTransfer(f, key, recipient, amount)
			if err == nil || tx.Signature != nil || tx.From != nil || tx.To != nil ||
				tx.Network != ([32]byte{}) || tx.Height != 0 || tx.Nonce != 0 || tx.Amount != 0 {
				t.Fatal("unverified wallet state produced a transfer")
			}
		})
	}
	reject("wrong independently pinned state", func(f *testV3OnlyChainFixture) { f.tipStateRoot[0] ^= 1 }, sender, to, 1)
	reject("wrong terminal hash", func(f *testV3OnlyChainFixture) { f.tip.BlockHash[0] ^= 1 }, sender, to, 1)
	reject("forged final proposer after real phase QC", func(f *testV3OnlyChainFixture) { f.proposed[1].Proposal.Signature[0] ^= 1 }, sender, to, 1)
	reject("tampered original transfer", func(f *testV3OnlyChainFixture) { f.proposed[0].Executed.Transfers[0].Amount++ }, sender, to, 1)
	reject("truncated handover", func(f *testV3OnlyChainFixture) { f.proposed = f.proposed[:1] }, sender, to, 1)
	reject("underquorum genesis", func(f *testV3OnlyChainFixture) { f.genesis.cert.Approvals = f.genesis.cert.Approvals[:2] }, sender, to, 1)
	reject("overflow next height", func(f *testV3OnlyChainFixture) { f.tip.Height = math.MaxUint64 }, sender, to, 1)
	reject("unfunded unknown sender", nil, unknown, to, 1)
	reject("unknown recipient", nil, sender, unknown.PublicKey().Bytes(), 1)
	reject("classical recipient", nil, sender, make([]byte, 65), 1)
	reject("self transfer", nil, sender, sender.PublicKey().Bytes(), 1)
	reject("nil private key", nil, nil, to, 1)
	reject("zero amount", nil, sender, to, 0)
	// H1 already spent 17 from 110, so 94 is greater than the actual
	// verified H2 balance of 93 despite being below the genesis balance.
	reject("overspend from stale genesis balance", nil, sender, to, 94)
}

func TestV3OnlyWalletRejectsNonceAndRecipientArithmeticOverflow(t *testing.T) {
	// Arithmetic is tested independently here; the exported function only
	// calls this internal helper with a completely verified snapshot.
	a, b := []byte{1}, []byte{2}
	for _, accounts := range [][]ExperimentalAccount{
		{{PublicKey: a, Balance: 10, Nonce: math.MaxUint64}, {PublicKey: b}},
		{{PublicKey: a, Balance: 10}, {PublicKey: b, Balance: math.MaxUint64}},
	} {
		if nonce, err := nextVerifiedWalletNonce(accounts, a, b, 1); err == nil || nonce != 0 {
			t.Fatal("overflow produced a next nonce")
		}
	}
}
