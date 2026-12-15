package pqwire

import (
	"crypto/mldsa"
	"testing"
)

func TestV3OnlyCompactCheckpointDerivedFromVerifiedHandover(t *testing.T) {
	f := testV3OnlyChain(t)
	key := f.walletKeys[1].PublicKey().Bytes()
	derive := func(blocks []ExperimentalV3OnlyProposedBlock, account []byte) (ExperimentalCompactCheckpoint, ExperimentalCompactAccountProof, error) {
		return DerivePinnedExperimentalV3OnlyCompactAccount(
			f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
			f.accounts, blocks, f.tip, f.tipStateRoot, account,
		)
	}
	d, proof, err := derive(f.proposed, key)
	if err != nil || d.GenesisPin != f.genesis.pin || d.Tip != f.tip ||
		d.LinearStateRoot != f.tipStateRoot || d.CompactRoot == f.tipStateRoot ||
		d.AccountCount != 3 || proof.Count != 3 {
		t.Fatal("derived checkpoint does not match verified history")
	}
	digest, err := d.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	verify := func(d ExperimentalCompactCheckpoint, key []byte, proof ExperimentalCompactAccountProof) (ExperimentalVerifiedAccount, error) {
		return VerifyPinnedExperimentalV3OnlyCompactAccount(
			f.genesis.pin, f.tip, f.tipStateRoot, digest, d, key, proof,
		)
	}
	want := ExperimentalVerifiedAccount{Exists: true, Balance: 78, Nonce: 1}
	if got, err := verify(d, key, proof); err != nil || got != want {
		t.Fatal("compact reader did not recover verified historical state")
	}
	full, err := VerifyPinnedExperimentalV3OnlyAccount(
		f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
		f.accounts, f.proposed, f.tip, f.tipStateRoot, key,
	)
	if err != nil || full != want {
		t.Fatal("full and compact readback differ")
	}
	for i, wallet := range f.walletKeys {
		other, path, err := derive(f.proposed, wallet.PublicKey().Bytes())
		if err != nil || other != d {
			t.Fatal("different account queries derived different checkpoints")
		}
		got, err := verify(other, wallet.PublicKey().Bytes(), path)
		if err != nil || got.Balance != []uint64{93, 78, 39}[i] ||
			got.Nonce != []uint64{1, 1, 0}[i] {
			t.Fatal("wrong independently derived account")
		}
	}
	for _, edit := range []func(*ExperimentalCompactCheckpoint){
		func(x *ExperimentalCompactCheckpoint) { x.GenesisPin.ReleaseDigest[0] ^= 1 },
		func(x *ExperimentalCompactCheckpoint) { x.GenesisPin.ProtocolPolicyDigest[0] ^= 1 },
		func(x *ExperimentalCompactCheckpoint) { x.Tip.Height-- },
		func(x *ExperimentalCompactCheckpoint) { x.Tip.ActiveEpoch-- },
		func(x *ExperimentalCompactCheckpoint) { x.Tip.BlockHash[0] ^= 1 },
		func(x *ExperimentalCompactCheckpoint) { x.Tip.ActiveRosterRoot[0] ^= 1 },
		func(x *ExperimentalCompactCheckpoint) { x.LinearStateRoot[0] ^= 1 },
		func(x *ExperimentalCompactCheckpoint) { x.CompactRoot[0] ^= 1 },
		func(x *ExperimentalCompactCheckpoint) { x.AccountCount++ },
	} {
		bad := d
		edit(&bad)
		if got, err := verify(bad, key, proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
			t.Fatal("foreign checkpoint or root yielded state")
		}
	}
	badProof := proof
	badProof.Balance++
	if got, err := verify(d, key, badProof); err == nil || got != (ExperimentalVerifiedAccount{}) {
		t.Fatal("forged compact balance")
	}
	if got, err := verify(d, f.walletKeys[0].PublicKey().Bytes(), proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
		t.Fatal("foreign account")
	}
	// The linear root is NOT a descriptor pin, and a peer cannot
	// supply a new descriptor digest through its own proof.
	for _, bad := range [][32]byte{{}, d.LinearStateRoot, d.CompactRoot} {
		if got, err := VerifyPinnedExperimentalV3OnlyCompactAccount(
			f.genesis.pin, f.tip, f.tipStateRoot, bad, d, key, proof,
		); err == nil || got != (ExperimentalVerifiedAccount{}) {
			t.Fatal("missing or wrong independent descriptor pin")
		}
	}
	forged := cloneV3OnlyProposed(f.proposed)
	forged[1].Proposal.Signature[0] ^= 1
	unknown, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		blocks []ExperimentalV3OnlyProposedBlock
		key    []byte
	}{
		{forged, key},
		{f.proposed, unknown.PublicKey().Bytes()},
	} {
		got, p, err := derive(tc.blocks, tc.key)
		if err == nil || got != (ExperimentalCompactCheckpoint{}) ||
			p.Count != 0 || len(p.Siblings) != 0 {
			t.Fatal("invalid history or absent account yielded partial export")
		}
	}
}
