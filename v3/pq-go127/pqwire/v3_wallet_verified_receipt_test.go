package pqwire

import (
	"crypto/sha256"
	"testing"
)

func TestV3OnlyWalletReceiptAcrossRosterHandover(t *testing.T) {
	f := testV3OnlyChain(t)
	verify := func(blocks []ExperimentalV3OnlyProposedBlock, digest [32]byte) (ExperimentalVerifiedTransferReceipt, error) {
		return VerifyPinnedExperimentalV3OnlyTransfer(
			f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
			f.accounts, blocks, f.tip, f.tipStateRoot, digest,
		)
	}
	for i, want := range []struct {
		amount, fromBalance, toBalance, toNonce uint64
	}{{17, 93, 78, 1}, {9, 78, 39, 0}} {
		tx := f.proposed[i].Executed.Transfers[0]
		digest, err := tx.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		r, err := verify(f.proposed, digest)
		if err != nil || !r.Found || r.Commitment != digest ||
			r.SignatureSHA256 != sha256.Sum256(tx.Signature) ||
			r.BlockHash != f.proposed[i].Proposal.Target ||
			r.Height != uint64(i+1) || r.Epoch != uint64(i) ||
			r.Index != 0 || r.Amount != want.amount || r.Nonce != 1 ||
			r.SenderKeySHA256 != sha256.Sum256(tx.From) || r.RecipientKeySHA256 != sha256.Sum256(tx.To) ||
			r.SenderAtTip != (ExperimentalVerifiedAccount{Exists: true, Balance: want.fromBalance, Nonce: 1}) ||
			r.RecipientAtTip != (ExperimentalVerifiedAccount{Exists: true, Balance: want.toBalance, Nonce: want.toNonce}) {
			t.Fatalf("unexpected historical receipt across roster handover: %+v %v", r, err)
		}
	}
	unknown := sha256.Sum256([]byte("not in this authenticated history"))
	r, err := verify(f.proposed, unknown)
	if err != nil || r != (ExperimentalVerifiedTransferReceipt{Commitment: unknown}) {
		t.Fatal("absence must be explicitly scoped to verified history")
	}
	digest, _ := f.proposed[0].Executed.Transfers[0].Commitment()
	for _, query := range [][32]byte{digest, unknown} {
		for _, edit := range []func([]ExperimentalV3OnlyProposedBlock){
			func(b []ExperimentalV3OnlyProposedBlock) { b[1].Proposal.Signature[0] ^= 1 },
			func(b []ExperimentalV3OnlyProposedBlock) { b[1].Executed.Transfers[0].Signature[0] ^= 1 },
			func(b []ExperimentalV3OnlyProposedBlock) {
				b[0].Executed.Phases.PrecommitQC.Signers[0].Signature[0] ^= 1
			},
		} {
			b := cloneV3OnlyProposed(f.proposed)
			edit(b)
			if r, err := verify(b, query); err == nil || r != (ExperimentalVerifiedTransferReceipt{}) {
				t.Fatal("partial or invalid history produced a receipt or absence")
			}
		}
	}
	if r, err := verify(f.proposed, [32]byte{}); err == nil || r != (ExperimentalVerifiedTransferReceipt{}) {
		t.Fatal("zero commitment accepted")
	}
}
