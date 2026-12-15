package pqwire

import "testing"

func TestV3OnlyCompactContinuityRejectsHigherForkAndRollback(t *testing.T) {
	f := testV3OnlyChain(t)
	key := f.walletKeys[0].PublicKey().Bytes()
	derive := func(x testV3OnlyChainFixture) (ExperimentalCompactCheckpoint, ExperimentalCompactAccountProof, ExperimentalCompactCheckpointCertificate) {
		t.Helper()
		d, path, err := DerivePinnedExperimentalV3OnlyCompactAccount(
			x.genesis.cert, x.genesis.pin, x.genesis.council, x.rosterA,
			x.accounts, x.proposed, x.tip, x.tipStateRoot, key,
		)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := d.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		cert := ExperimentalCompactCheckpointCertificate{DescriptorCommitment: digest}
		for i := 0; i < 3; i++ {
			a, err := SignPinnedExperimentalCompactCheckpointApproval(
				x.genesis.authorities[i], uint16(i), x.genesis.cert, x.genesis.pin,
				x.genesis.council, x.rosterA, x.accounts, x.proposed, x.tip, x.tipStateRoot, d,
			)
			if err != nil {
				t.Fatal(err)
			}
			cert.Approvals = append(cert.Approvals, a)
		}
		return d, path, cert
	}
	previous, _, oldCert := derive(f)
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
		f.accounts, f.proposed, f.tip, f.tipStateRoot,
	)
	if err != nil {
		t.Fatal(err)
	}
	// Actual H3: the wallet spends another 13 under the H2-active roster.
	tx, err := testSignNextWalletTransfer(f, f.walletKeys[0], f.walletKeys[2].PublicKey().Bytes(), 13)
	if err != nil {
		t.Fatal(err)
	}
	signed, tip, _, root := testMakeExecutedBlock(
		t, f.tip, f.rosterB, f.validatorB, accounts, []ExperimentalTransfer{tx}, nil,
	)
	h := signed.Signed.Header
	nextFixture := f
	nextFixture.proposed = append(cloneV3OnlyProposed(f.proposed), ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h, Transfers: signed.Transfers,
			Phases: testTwoPhaseProof(t, h, f.rosterB, f.validatorB, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h, f.rosterB, f.validatorB, 2),
	})
	nextFixture.tip, nextFixture.tipStateRoot = tip, root
	next, path, newCert := derive(nextFixture)
	oldPin, newPin := oldCert.DescriptorCommitment, newCert.DescriptorCommitment
	c := ExperimentalCompactContinuityCertificate{PreviousCommitment: oldPin, NextCommitment: newPin}
	for i := 0; i < 3; i++ {
		a, err := SignPinnedExperimentalCompactContinuityApproval(
			f.genesis.authorities[i], uint16(i), f.genesis.cert, f.genesis.pin, f.genesis.council,
			f.rosterA, f.accounts, nextFixture.proposed, previous, next, oldPin, newPin,
		)
		if err != nil {
			t.Fatal(err)
		}
		c.Approvals = append(c.Approvals, a)
	}
	advance := func(old, new ExperimentalCompactCheckpoint, oldC, newC ExperimentalCompactCheckpointCertificate, link ExperimentalCompactContinuityCertificate, p ExperimentalCompactAccountProof) (ExperimentalCompactCheckpoint, ExperimentalVerifiedAccount, error) {
		return AdvancePinnedExperimentalCompactAccount(
			f.genesis.pin, f.genesis.council, old, new, oldPin, newPin, oldC, newC, link, key, p,
		)
	}
	got, balance, err := advance(previous, next, oldCert, newCert, c, path)
	if err != nil || got != next || balance != (ExperimentalVerifiedAccount{Exists: true, Balance: 80, Nonce: 2}) {
		t.Fatal("valid certified H2->H3 continuity refused")
	}
	refuse := func(old, new ExperimentalCompactCheckpoint, oldC, newC ExperimentalCompactCheckpointCertificate, link ExperimentalCompactContinuityCertificate, p ExperimentalCompactAccountProof) {
		t.Helper()
		if d, a, err := advance(old, new, oldC, newC, link, p); err == nil ||
			d != (ExperimentalCompactCheckpoint{}) || a != (ExperimentalVerifiedAccount{}) {
			t.Fatal("invalid transition released new pin or account")
		}
	}
	refuse(next, previous, newCert, oldCert, c, path)
	refuse(previous, previous, oldCert, oldCert, c, path)
	under := c
	under.Approvals = under.Approvals[:2]
	refuse(previous, next, oldCert, newCert, under, path)
	reflected := c
	reflected.Approvals = newCert.Approvals
	refuse(previous, next, oldCert, newCert, reflected, path)
	bad := path
	bad.Balance++
	refuse(previous, next, oldCert, newCert, c, bad)
	refuse(previous, next, newCert, newCert, c, path)
	refuse(previous, next, oldCert, oldCert, c, path)
	// Independently valid higher alternative history: fork at H2 using
	// real new-roster proposal, wallet and QC signatures, then H3.
	// Use a genuine alternate H2 with no transfer instead of the original
	// H2 transfer. Reconstruct the H1 post-transition parent and state.
	h1 := f.proposed[0].Executed
	h1hash, err := h1.Header.Commitment()
	if err != nil || h1.Transition == nil {
		t.Fatal("fixture missing handover")
	}
	postH1, _, err := ExecuteExperimentalTransfers(f.genesis.network, 0, 1, f.accounts, h1.Transfers)
	if err != nil {
		t.Fatal(err)
	}
	parent := ExperimentalCheckpoint{
		Network: f.genesis.network, Height: 1, BlockHash: h1hash,
		ActiveEpoch: h1.Transition.ToEpoch, ActiveRosterRoot: h1.Transition.ToRoot,
	}
	fork := f
	fork.proposed = cloneV3OnlyProposed(f.proposed[:1])
	for i := 0; i < 2; i++ {
		s, end, ledger, state := testMakeExecutedBlock(t, parent, f.rosterB, f.validatorB, postH1, nil, nil)
		header := s.Signed.Header
		fork.proposed = append(fork.proposed, ExperimentalV3OnlyProposedBlock{
			Executed: ExperimentalPhaseOnlyExecutedBlock{
				Header: header, Transfers: s.Transfers,
				Phases: testTwoPhaseProof(t, header, f.rosterB, f.validatorB, 2),
			},
			Proposal: testSignScheduledV3Proposal(t, header, f.rosterB, f.validatorB, 2),
		})
		fork.tip, fork.tipStateRoot = end, state
		parent, postH1 = end, ledger
	}
	foreign, foreignPath, foreignCert := derive(fork)
	if foreign.Tip.Height != next.Tip.Height || foreign.Tip.BlockHash == next.Tip.BlockHash {
		t.Fatal("fixture is not a genuine distinct higher certified fork")
	}
	if a, err := SignPinnedExperimentalCompactContinuityApproval(
		f.genesis.authorities[0], 0, f.genesis.cert, f.genesis.pin, f.genesis.council,
		f.rosterA, f.accounts, fork.proposed, previous, foreign, oldPin, foreignCert.DescriptorCommitment,
	); err == nil || len(a.Signature) != 0 {
		t.Fatal("valid higher fork signed as continuation of retained H2")
	}
	refuse(previous, foreign, oldCert, foreignCert, c, foreignPath)
}
