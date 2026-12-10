package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"math"
	"testing"
)

type testExecutedChainFixture struct {
	network    [32]byte
	parent     ExperimentalCheckpoint
	tip        ExperimentalCheckpoint
	parentRoot [32]byte
	tipRoot    [32]byte
	accounts   []ExperimentalAccount
	rosterA    []Validator
	rosterB    []Validator
	validatorA []*mldsa.PrivateKey
	validatorB []*mldsa.PrivateKey
	users      []*mldsa.PrivateKey
	blocks     []ExperimentalExecutedBlockEvidence
}

func testMakeExecutedBlock(
	t *testing.T, parent ExperimentalCheckpoint, roster []Validator,
	validators []*mldsa.PrivateKey, accounts []ExperimentalAccount,
	transfers []ExperimentalTransfer, transition *RosterTransition,
) (ExperimentalExecutedBlockEvidence, ExperimentalCheckpoint, []ExperimentalAccount, [32]byte) {
	t.Helper()
	height := parent.Height + 1
	nextAccounts, stateRoot, err := ExecuteExperimentalTransfers(
		parent.Network, parent.ActiveEpoch, height, accounts, transfers,
	)
	if err != nil {
		t.Fatal(err)
	}
	bodyRoot, err := ExperimentalTransfersRoot(parent.Network, parent.ActiveEpoch, height, transfers)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalBlockHeader{
		Network: parent.Network, Epoch: parent.ActiveEpoch, Height: height,
		ParentHash: parent.BlockHash, RosterRoot: parent.ActiveRosterRoot,
		StateRoot: stateRoot, TransfersRoot: bodyRoot,
	}
	if transition != nil {
		digest, err := RosterTransitionDigest(
			parent.Network, parent.ActiveEpoch, transition.ToEpoch,
			transition.ActivationHeight, parent.ActiveRosterRoot, transition.ToRoot,
		)
		if err != nil {
			t.Fatal(err)
		}
		h.TransitionDigest = digest
	}
	target, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	votes := make([]Evidence, 0, 3)
	for _, i := range []int{0, 1, 2} {
		e, err := SignExperimental(validators[i], PurposeVote, h.Network, h.Epoch, h.Height, 2, target)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, e)
	}
	qc, err := BuildExperimentalVoteCertificate(
		h.Network, h.Epoch, h.Height, 2, target,
		parent.ActiveRosterRoot, roster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	next := parent
	next.Height = h.Height
	next.BlockHash = target
	if transition != nil {
		next.ActiveEpoch = transition.ToEpoch
		next.ActiveRosterRoot = transition.ToRoot
	}
	return ExperimentalExecutedBlockEvidence{
		Signed:    ExperimentalBlockEvidence{Header: h, VoteQC: qc, Transition: transition},
		Transfers: transfers,
	}, next, nextAccounts, stateRoot
}

func testExecutedFixture(t *testing.T) testExecutedChainFixture {
	t.Helper()
	network := [32]byte{0x85, 0x17}
	rosterA, validatorsA := testTransitionRoster(t)
	rosterB, validatorsB := testTransitionRoster(t)
	rootA, err := RosterCommitment(network, 7, rosterA)
	if err != nil {
		t.Fatal(err)
	}
	users := make([]*mldsa.PrivateKey, 3)
	for i := range users {
		users[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
	}
	accounts := []ExperimentalAccount{
		{PublicKey: users[0].PublicKey().Bytes(), Balance: 100},
		{PublicKey: users[1].PublicKey().Bytes(), Balance: 0},
		{PublicKey: users[2].PublicKey().Bytes(), Balance: 2},
	}
	parentRoot, err := ExperimentalAccountsRoot(network, accounts)
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{
		Network: network, Height: 9, BlockHash: [32]byte{0x17},
		ActiveEpoch: 7, ActiveRosterRoot: rootA,
	}
	tr, _, _ := testSignedTransition(
		t, network, 7, 11, rosterA, validatorsA, rosterB, []int{0, 1, 2},
	)
	tx10A, err := SignExperimentalTransfer(
		users[0], network, 7, 10, 1, 17, users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	tx10B, err := SignExperimentalTransfer(
		users[1], network, 7, 10, 1, 4, users[2].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	block10, post10, after10, _ := testMakeExecutedBlock(
		t, parent, rosterA, validatorsA, accounts,
		[]ExperimentalTransfer{tx10A, tx10B}, &tr,
	)
	tx11B, err := SignExperimentalTransfer(
		users[1], network, 8, 11, 2, 3, users[0].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	tx11A, err := SignExperimentalTransfer(
		users[0], network, 8, 11, 2, 11, users[2].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	block11, post11, _, tipRoot := testMakeExecutedBlock(
		t, post10, rosterB, validatorsB, after10,
		[]ExperimentalTransfer{tx11B, tx11A}, nil,
	)
	return testExecutedChainFixture{
		network: network, parent: parent, tip: post11,
		parentRoot: parentRoot, tipRoot: tipRoot,
		accounts: accounts, rosterA: rosterA, rosterB: rosterB,
		validatorA: validatorsA, validatorB: validatorsB, users: users,
		blocks: []ExperimentalExecutedBlockEvidence{block10, block11},
	}
}

func cloneExecutedBlocks(src []ExperimentalExecutedBlockEvidence) []ExperimentalExecutedBlockEvidence {
	ordinary := make([]ExperimentalBlockEvidence, len(src))
	for i := range src {
		ordinary[i] = src[i].Signed
	}
	signed := cloneExperimentalBlocks(ordinary)
	out := make([]ExperimentalExecutedBlockEvidence, len(src))
	for i, block := range src {
		out[i].Signed = signed[i]
		out[i].Transfers = make([]ExperimentalTransfer, len(block.Transfers))
		for j, transfer := range block.Transfers {
			tx := transfer
			tx.From = append([]byte(nil), transfer.From...)
			tx.To = append([]byte(nil), transfer.To...)
			tx.Signature = append([]byte(nil), transfer.Signature...)
			out[i].Transfers[j] = tx
		}
	}
	return out
}

func testVerifyExecutedFixture(f testExecutedChainFixture, blocks []ExperimentalExecutedBlockEvidence) error {
	return VerifyPinnedExperimentalExecutedBlockChain(
		f.parent, f.parentRoot, f.accounts, f.rosterA,
		blocks, f.tip, f.tipRoot,
	)
}

func TestV3ExecutedMLDSATransfersCrossEpochSignedQCAndPinnedState(t *testing.T) {
	f := testExecutedFixture(t)
	if err := testVerifyExecutedFixture(f, f.blocks); err != nil {
		t.Fatalf("legitimate two-height ML-DSA65 signed executed roster transition refused: %v", err)
	}
	after10, root10, err := ExecuteExperimentalTransfers(
		f.network, 7, 10, f.accounts, f.blocks[0].Transfers,
	)
	if err != nil {
		t.Fatal(err)
	}
	if root10 != f.blocks[0].Signed.Header.StateRoot {
		t.Fatal("height-10 signed state root was not derived from executed transfers")
	}
	after11, root11, err := ExecuteExperimentalTransfers(
		f.network, 8, 11, after10, f.blocks[1].Transfers,
	)
	if err != nil || root11 != f.tipRoot {
		t.Fatalf("post-handover signed root differs from actual state: %v", err)
	}
	if after11[0].Balance != 75 || after11[1].Balance != 10 ||
		after11[2].Balance != 17 || after11[0].Nonce != 2 ||
		after11[1].Nonce != 2 || after11[2].Nonce != 0 {
		t.Fatalf("non-deterministic accounting or replay nonce: %+v", after11)
	}
	// Explicitly check the COMPLETE original signed-header chain too.
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA,
		[]ExperimentalBlockEvidence{f.blocks[0].Signed, f.blocks[1].Signed}, f.tip,
	); err != nil {
		t.Fatalf("executed block failed cryptographic chain ancestry: %v", err)
	}
	// Input state must never be mutated in a verification operation.
	if f.accounts[0].Balance != 100 || f.accounts[1].Balance != 0 ||
		f.accounts[0].Nonce != 0 {
		t.Fatal("caller-owned pinned parent accounts were silently mutated")
	}
}

func TestV3ExecutedChainRejectsBodyStateAndExternalPinSubstitution(t *testing.T) {
	f := testExecutedFixture(t)
	reject := func(name string, edit func(*[]ExperimentalExecutedBlockEvidence, *testExecutedChainFixture)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			x := f
			x.accounts = append([]ExperimentalAccount(nil), f.accounts...)
			blocks := cloneExecutedBlocks(f.blocks)
			edit(&blocks, &x)
			if err := testVerifyExecutedFixture(x, blocks); !errors.Is(err, ErrExperimentalExecution) {
				t.Fatalf("modified evidence accepted or wrong error: %v", err)
			}
		})
	}
	reject("signed amount altered with no QC adjustment", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers[0].Amount++
	})
	reject("valid ML-DSA signature but not signed ordered block body", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers[0], (*b)[0].Transfers[1] = (*b)[0].Transfers[1], (*b)[0].Transfers[0]
	})
	reject("tampered P256-sized transfer signature", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers[0].Signature = bytes.Repeat([]byte{9}, 64)
	})
	reject("wrong signer public key", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers[0].From = append([]byte(nil), f.users[2].PublicKey().Bytes()...)
	})
	reject("untrusted extra transfer body", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers = append((*b)[0].Transfers, (*b)[0].Transfers[0])
	})
	reject("truncated body with valid old QC", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers = (*b)[0].Transfers[:1]
	})
	reject("erased body root", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[1].Signed.Header.TransfersRoot = [32]byte{}
	})
	reject("rewritten signed state root", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Signed.Header.StateRoot = [32]byte{99}
	})
	reject("changed historical epoch", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[1].Transfers[0].Epoch = 7
	})
	reject("changed network in transfer", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[1].Transfers[0].Network[0] ^= 1
	})
	reject("changed transfer nonce", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[1].Transfers[0].Nonce++
	})
	reject("wrong externally pinned initial state", func(_ *[]ExperimentalExecutedBlockEvidence, x *testExecutedChainFixture) {
		x.parentRoot[0] ^= 1
	})
	reject("wrong externally pinned final state", func(_ *[]ExperimentalExecutedBlockEvidence, x *testExecutedChainFixture) {
		x.tipRoot[0] ^= 1
	})
	reject("untrusted extra balance in pinned parent accounts", func(_ *[]ExperimentalExecutedBlockEvidence, x *testExecutedChainFixture) {
		x.accounts[0].Balance++
	})
	reject("incomplete handover hides new epoch block", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		*b = (*b)[:1]
	})
	reject("change final checkpoint roster", func(_ *[]ExperimentalExecutedBlockEvidence, x *testExecutedChainFixture) {
		x.tip.ActiveRosterRoot[0] ^= 1
	})
	reject("missing roster transition", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Signed.Transition = nil
	})
	reject("wrong signed next-block epoch", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[1].Signed.Header.Epoch++
	})
	reject("oversized body without crypto work", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		(*b)[0].Transfers = make([]ExperimentalTransfer, MaxExperimentalTransfersPerBlock+1)
	})
	reject("oversized aggregate body without crypto work", func(b *[]ExperimentalExecutedBlockEvidence, _ *testExecutedChainFixture) {
		first := (*b)[0]
		first.Transfers = make([]ExperimentalTransfer, MaxExperimentalTransfersPerBlock)
		long := make([]ExperimentalExecutedBlockEvidence, 9)
		for i := range long {
			long[i] = first
		}
		*b = long
	})
	// A standalone, source-only signed QC/header proof cannot check any
	// body's state execution. The augmented proof MUST reject forged bytes.
	blocks := cloneExecutedBlocks(f.blocks)
	blocks[0].Transfers[0].Amount += 2
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA, []ExperimentalBlockEvidence{blocks[0].Signed, blocks[1].Signed}, f.tip,
	); err != nil {
		t.Fatalf("old signed-only chain unexpectedly parsed transfer body: %v", err)
	}
	if err := testVerifyExecutedFixture(f, blocks); err == nil {
		t.Fatal("execution verifier missed data uncommitted by old signed-only proof")
	}
}

// A Byzantine 3/4 committee can genuinely sign a false state root.
// The old QC/chain verifier validates those REAL signatures, but without
// execution cannot determine whether that state root is correct.
// The new execution gate must reject the same signed candidate.
func TestV3RealQCForFabricatedStateRootIsNotProofOfExecution(t *testing.T) {
	f := testExecutedFixture(t)
	h := f.blocks[0].Signed.Header
	h.StateRoot = [32]byte{0xfa, 0x11}
	h.TransitionDigest = [32]byte{}
	hash, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	votes := make([]Evidence, 0, 3)
	for i := 0; i < 3; i++ {
		vote, err := SignExperimental(
			f.validatorA[i], PurposeVote, f.network, 7, h.Height, 2, hash,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	qc, err := BuildExperimentalVoteCertificate(
		f.network, 7, h.Height, 2, hash, f.parent.ActiveRosterRoot, f.rosterA, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	signed := ExperimentalBlockEvidence{Header: h, VoteQC: qc}
	// The pinned tip is a hypothetical external value for this synthetic
	// attack fixture; its signer-quorum authenticity alone is insufficient
	// to establish that the account state was actually computed.
	signedTip := ExperimentalCheckpoint{
		Network: f.network, Height: h.Height, BlockHash: hash,
		ActiveEpoch: 7, ActiveRosterRoot: f.parent.ActiveRosterRoot,
	}
	if err := VerifyPinnedExperimentalBlockChain(
		f.parent, f.rosterA, []ExperimentalBlockEvidence{signed}, signedTip,
	); err != nil {
		t.Fatalf("real 3/4 validator QC over false state rejected by signed-only verifier: %v", err)
	}
	_, actualRoot, err := ExecuteExperimentalTransfers(
		f.network, 7, h.Height, f.accounts, f.blocks[0].Transfers,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExperimentalExecutedBlockChain(
		f.parent, f.parentRoot, f.accounts, f.rosterA,
		[]ExperimentalExecutedBlockEvidence{{Signed: signed, Transfers: f.blocks[0].Transfers}},
		signedTip, actualRoot,
	); !errors.Is(err, ErrExperimentalExecution) {
		t.Fatalf("genuine QC signing a fabricated state root bypassed execution: %v", err)
	}
}

func TestV3MLDSATransferReplayOverspendAndUnauthorizedKeys(t *testing.T) {
	f := testExecutedFixture(t)
	tx := f.blocks[0].Transfers[0]
	if err := VerifyExperimentalTransferSignature(tx); err != nil {
		t.Fatalf("valid real ML-DSA transfer signature rejected: %v", err)
	}
	for name, modify := range map[string]func(*ExperimentalTransfer){
		"wrong amount":        func(x *ExperimentalTransfer) { x.Amount++ },
		"wrong nonce":         func(x *ExperimentalTransfer) { x.Nonce++ },
		"wrong epoch":         func(x *ExperimentalTransfer) { x.Epoch++ },
		"wrong height":        func(x *ExperimentalTransfer) { x.Height++ },
		"wrong network":       func(x *ExperimentalTransfer) { x.Network[0]++ },
		"wrong recipient":     func(x *ExperimentalTransfer) { x.To = f.users[2].PublicKey().Bytes() },
		"wrong sender":        func(x *ExperimentalTransfer) { x.From = f.users[2].PublicKey().Bytes() },
		"fake P256 signature": func(x *ExperimentalTransfer) { x.Signature = make([]byte, 64) },
		"malformed signature": func(x *ExperimentalTransfer) { x.Signature = bytes.Repeat([]byte{1}, SignatureSize) },
		"self transfer":       func(x *ExperimentalTransfer) { x.To = append([]byte(nil), x.From...) },
		"zero amount":         func(x *ExperimentalTransfer) { x.Amount = 0 },
		"zero nonce":          func(x *ExperimentalTransfer) { x.Nonce = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			x := tx
			x.From = append([]byte(nil), x.From...)
			x.To = append([]byte(nil), x.To...)
			x.Signature = append([]byte(nil), x.Signature...)
			modify(&x)
			if err := VerifyExperimentalTransferSignature(x); !errors.Is(err, ErrExperimentalExecution) {
				t.Fatalf("forged or classical transfer accepted: %v", err)
			}
		})
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 7, 10, f.accounts, []ExperimentalTransfer{tx, tx}); err == nil {
		t.Fatal("replayed same nonce within a height")
	}
	overdraft, err := SignExperimentalTransfer(
		f.users[0], f.network, 7, 10, 1, 101, f.users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 7, 10, f.accounts, []ExperimentalTransfer{overdraft}); err == nil {
		t.Fatal("signed overdraft passed execution")
	}
	forged, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := SignExperimentalTransfer(
		forged, f.network, 7, 10, 1, 1, f.users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 7, 10, f.accounts, []ExperimentalTransfer{foreign}); err == nil {
		t.Fatal("self-advertised foreign key gained balance authority")
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 7, 10, f.accounts, []ExperimentalTransfer{f.blocks[0].Transfers[1], tx}); err == nil {
		t.Fatal("permutation allowed spending money before it was received")
	}
	used, _, err := ExecuteExperimentalTransfers(f.network, 7, 10, f.accounts, []ExperimentalTransfer{tx})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 7, 10, used, []ExperimentalTransfer{tx}); err == nil {
		t.Fatal("replayed transfer across committed state")
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 7, 11, f.accounts, []ExperimentalTransfer{tx}); err == nil {
		t.Fatal("cross-height replay of valid height-10 transfer")
	}
	if _, _, err := ExecuteExperimentalTransfers(f.network, 8, 10, f.accounts, []ExperimentalTransfer{tx}); err == nil {
		t.Fatal("cross-epoch replay of valid epoch-7 transfer")
	}
	if _, err := SignExperimentalTransfer(nil, f.network, 7, 10, 1, 1, f.users[1].PublicKey().Bytes()); err == nil {
		t.Fatal("missing account private signer accepted")
	}
	if _, err := SignExperimentalTransfer(f.users[0], f.network, 7, 10, 1, 1, f.users[0].PublicKey().Bytes()); err == nil {
		t.Fatal("self-transfer accepted")
	}
	if _, err := SignExperimentalTransfer(f.users[0], f.network, 7, 10, 1, 1, make([]byte, 65)); err == nil {
		t.Fatal("classical recipient public key accepted")
	}
}

func TestV3ExperimentalAccountStateCanonicalSupplyAndNonceLimits(t *testing.T) {
	f := testExecutedFixture(t)
	expected := f.parentRoot
	reversed := append([]ExperimentalAccount(nil), f.accounts...)
	reversed[0], reversed[2] = reversed[2], reversed[0]
	root, err := ExperimentalAccountsRoot(f.network, reversed)
	if err != nil || root != expected {
		t.Fatalf("account enumeration order changed root: %v", err)
	}
	for name, mutate := range map[string]func(*[]ExperimentalAccount){
		"duplicate account":  func(x *[]ExperimentalAccount) { *x = append(*x, (*x)[0]) },
		"classical P256 key": func(x *[]ExperimentalAccount) { (*x)[0].PublicKey = make([]byte, 65) },
		"changed balance":    func(x *[]ExperimentalAccount) { (*x)[0].Balance++ },
		"changed nonce":      func(x *[]ExperimentalAccount) { (*x)[0].Nonce++ },
	} {
		t.Run(name, func(t *testing.T) {
			accounts := append([]ExperimentalAccount(nil), f.accounts...)
			mutate(&accounts)
			got, err := ExperimentalAccountsRoot(f.network, accounts)
			if err == nil && got == expected {
				t.Fatal("altered state indistinguishable from pinned account root")
			}
			if name == "duplicate account" || name == "classical P256 key" {
				if !errors.Is(err, ErrExperimentalExecution) {
					t.Fatalf("invalid ledger accepted: %v", err)
				}
			}
		})
	}
	if _, err := ExperimentalAccountsRoot(f.network, nil); err == nil {
		t.Fatal("empty accounts accepted")
	}
	if _, err := ExperimentalAccountsRoot([32]byte{}, f.accounts); err == nil {
		t.Fatal("zero network accepted")
	}
	oversized := make([]ExperimentalAccount, MaxExperimentalAccounts+1)
	if _, err := ExperimentalAccountsRoot(f.network, oversized); err == nil {
		t.Fatal("oversized account allocation accepted")
	}
	overflow := append([]ExperimentalAccount(nil), f.accounts...)
	overflow[0].Balance = math.MaxUint64
	if _, err := ExperimentalAccountsRoot(f.network, overflow); err == nil {
		t.Fatal("supply overflow accepted")
	}
	// A user with the maximum nonce cannot sign a replay-safe increment.
	nonceMax := append([]ExperimentalAccount(nil), f.accounts...)
	nonceMax[0].Nonce = math.MaxUint64
	_, _, err = ExecuteExperimentalTransfers(f.network, 7, 10, nonceMax, f.blocks[0].Transfers[:1])
	if err == nil {
		t.Fatal("account sequence overflow accepted")
	}
	// Replaying a genuinely empty block does not change state, but it
	// MUST commit a nonzero, canonical empty transaction-body root.
	emptyBody, err := ExperimentalTransfersRoot(f.network, 7, 10, nil)
	if err != nil || emptyBody == ([32]byte{}) {
		t.Fatalf("empty signed body has no distinct commitment: %v", err)
	}
	next, unchanged, err := ExecuteExperimentalTransfers(f.network, 7, 10, f.accounts, nil)
	if err != nil || unchanged != f.parentRoot || len(next) != len(f.accounts) {
		t.Fatalf("empty deterministic replay changed state: %v", err)
	}
}

func TestV3ExperimentalTransferBodyBindsOrderAndSignatures(t *testing.T) {
	f := testExecutedFixture(t)
	txs := f.blocks[0].Transfers
	original, err := ExperimentalTransfersRoot(f.network, 7, 10, txs)
	if err != nil {
		t.Fatal(err)
	}
	permuted := []ExperimentalTransfer{txs[1], txs[0]}
	orderRoot, err := ExperimentalTransfersRoot(f.network, 7, 10, permuted)
	if err != nil || orderRoot == original {
		t.Fatalf("ordered signed transfer body not committed: %v", err)
	}
	changed := append([]ExperimentalTransfer(nil), txs...)
	changed[0].Signature = append([]byte(nil), changed[0].Signature...)
	changed[0].Signature[0] ^= 1
	sigRoot, err := ExperimentalTransfersRoot(f.network, 7, 10, changed)
	if err != nil || sigRoot == original {
		t.Fatalf("signed signature bytes not in commitment: %v", err)
	}
	for _, tc := range []struct {
		epoch  uint64
		height uint64
	}{
		{8, 10}, {7, 11},
	} {
		if _, err := ExperimentalTransfersRoot(f.network, tc.epoch, tc.height, txs); err == nil {
			t.Fatalf("wrong body epoch/height accepted: %+v", tc)
		}
	}
	if _, err := ExperimentalTransfersRoot([32]byte{}, 7, 10, txs); err == nil {
		t.Fatal("zero network accepted")
	}
	if _, err := ExperimentalTransfersRoot(f.network, 7, 0, txs); err == nil {
		t.Fatal("zero height accepted")
	}
	if _, err := ExperimentalTransfersRoot(f.network, 7, 10, make([]ExperimentalTransfer, MaxExperimentalTransfersPerBlock+1)); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func FuzzV3ExperimentalAccountRootCanonicalOrder(f *testing.F) {
	f.Add(uint64(100), uint64(0), uint64(0))
	f.Add(uint64(math.MaxUint64), uint64(1), uint64(3))
	f.Add(uint64(0), uint64(0), uint64(math.MaxUint64))
	keyA, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		f.Fatal(err)
	}
	keyB, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		f.Fatal(err)
	}
	network := [32]byte{0x91}
	aKey, bKey := keyA.PublicKey().Bytes(), keyB.PublicKey().Bytes()
	f.Fuzz(func(t *testing.T, a, b, nonce uint64) {
		state := []ExperimentalAccount{
			{PublicKey: aKey, Balance: a, Nonce: nonce},
			{PublicKey: bKey, Balance: b, Nonce: 2},
		}
		root, err := ExperimentalAccountsRoot(network, state)
		if a > math.MaxUint64-b {
			if !errors.Is(err, ErrExperimentalExecution) {
				t.Fatalf("overflowed total supply accepted: %v", err)
			}
			return
		}
		if err != nil || root == ([32]byte{}) {
			t.Fatalf("valid canonical account state rejected: %v", err)
		}
		state[0], state[1] = state[1], state[0]
		same, err := ExperimentalAccountsRoot(network, state)
		if err != nil || same != root {
			t.Fatalf("account permutation changed root: %v", err)
		}
		state[0].Nonce ^= 1
		different, err := ExperimentalAccountsRoot(network, state)
		if err != nil || different == root {
			t.Fatal("one-bit nonce mutation did not change root")
		}
	})
}
