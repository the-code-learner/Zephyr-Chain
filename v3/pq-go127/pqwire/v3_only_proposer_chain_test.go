package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"sort"
	"testing"
)

type testV3OnlyChainFixture struct {
	genesis      testGenesisProof
	validatorA   []*mldsa.PrivateKey
	validatorB   []*mldsa.PrivateKey
	walletKeys   []*mldsa.PrivateKey
	rosterA      []Validator
	rosterB      []Validator
	accounts     []ExperimentalAccount
	proposed     []ExperimentalV3OnlyProposedBlock
	tip          ExperimentalCheckpoint
	tipStateRoot [32]byte
}

func testSignScheduledV3Proposal(
	t *testing.T, header ExperimentalBlockHeader,
	roster []Validator, keys []*mldsa.PrivateKey,
	round uint64,
) Evidence {
	t.Helper()
	pk, err := ExperimentalScheduledProposer(
		header.Network, header.Epoch, header.Height, round, header.RosterRoot, roster,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if bytes.Equal(key.PublicKey().Bytes(), pk) {
			target, err := header.Commitment()
			if err != nil {
				t.Fatal(err)
			}
			e, err := SignExperimental(
				key, PurposeProposal, header.Network, header.Epoch,
				header.Height, round, target,
			)
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
	}
	t.Fatal("scheduled proposer not found among real committee keys")
	return Evidence{}
}

func testV3OnlyChain(t *testing.T) testV3OnlyChainFixture {
	t.Helper()
	g := testMakeGenesisFixture(t)
	rosterA, keysA := testTransitionRoster(t)
	rosterB, keysB := testTransitionRoster(t)
	users := make([]*mldsa.PrivateKey, 3)
	accounts := make([]ExperimentalAccount, 3)
	for i := range users {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		users[i] = key
		accounts[i] = ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(),
			Balance:   uint64(110 - i*40),
		}
	}
	g.accounts = accounts
	g.validators = rosterA
	var err error
	g.manifest, err = NewExperimentalGenesisManifest(
		g.manifest.ChainID, g.network, g.manifest.ReleaseDigest,
		g.manifest.ProtocolPolicyDigest, accounts, rosterA, g.council,
	)
	if err != nil {
		t.Fatal(err)
	}
	g.pin.ManifestCommitment, err = g.manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	g.cert.Manifest = g.manifest
	g.cert.Approvals = nil
	for i := 0; i < 3; i++ {
		a, err := SignExperimentalGenesisApproval(g.authorities[i], g.manifest, uint16(i))
		if err != nil {
			t.Fatal(err)
		}
		g.cert.Approvals = append(g.cert.Approvals, a)
	}
	start, _, err := VerifyPinnedExperimentalGenesis(
		g.cert, g.pin, g.council, g.validators, g.accounts,
	)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _ := testSignedTransition(
		t, g.network, 0, 2, rosterA, keysA, rosterB, []int{0, 1, 2},
	)
	tx1, err := SignExperimentalTransfer(
		users[0], g.network, 0, 1, 1, 17, users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	signed1, after1, accounts1, _ := testMakeExecutedBlock(
		t, start, rosterA, keysA, accounts,
		[]ExperimentalTransfer{tx1}, &tr,
	)
	h1 := signed1.Signed.Header
	first := ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h1, Transfers: signed1.Transfers,
			Transition: &tr,
			Phases:     testTwoPhaseProof(t, h1, rosterA, keysA, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h1, rosterA, keysA, 2),
	}
	tx2, err := SignExperimentalTransfer(
		users[1], g.network, 1, 2, 1, 9, users[2].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	signed2, tip, _, tipRoot := testMakeExecutedBlock(
		t, after1, rosterB, keysB, accounts1,
		[]ExperimentalTransfer{tx2}, nil,
	)
	h2 := signed2.Signed.Header
	second := ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h2, Transfers: signed2.Transfers,
			Phases: testTwoPhaseProof(t, h2, rosterB, keysB, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h2, rosterB, keysB, 2),
	}
	return testV3OnlyChainFixture{
		genesis: g, validatorA: keysA, validatorB: keysB, walletKeys: users,
		rosterA: rosterA, rosterB: rosterB, accounts: accounts,
		proposed: []ExperimentalV3OnlyProposedBlock{first, second},
		tip:      tip, tipStateRoot: tipRoot,
	}
}

func cloneV3OnlyProposed(src []ExperimentalV3OnlyProposedBlock) []ExperimentalV3OnlyProposedBlock {
	out := make([]ExperimentalV3OnlyProposedBlock, len(src))
	for i, b := range src {
		out[i] = b
		out[i].Proposal.PublicKey = append([]byte(nil), b.Proposal.PublicKey...)
		out[i].Proposal.Signature = append([]byte(nil), b.Proposal.Signature...)
		out[i].Executed.Transfers = append([]ExperimentalTransfer(nil), b.Executed.Transfers...)
		for j := range out[i].Executed.Transfers {
			tx := &out[i].Executed.Transfers[j]
			tx.From = append([]byte(nil), tx.From...)
			tx.To = append([]byte(nil), tx.To...)
			tx.Signature = append([]byte(nil), tx.Signature...)
		}
		out[i].Executed.Phases.PrevoteQC = clonePhaseCert(b.Executed.Phases.PrevoteQC)
		out[i].Executed.Phases.PrecommitQC = clonePhaseCert(b.Executed.Phases.PrecommitQC)
		if b.Executed.Transition != nil {
			tr := *b.Executed.Transition
			tr.NextRoster = append([]Validator(nil), tr.NextRoster...)
			tr.Approvals = append([]Evidence(nil), tr.Approvals...)
			out[i].Executed.Transition = &tr
		}
	}
	return out
}

func testVerifyV3Only(f testV3OnlyChainFixture) error {
	return VerifyPinnedExperimentalV3OnlyChain(
		f.genesis.cert, f.genesis.pin, f.genesis.council,
		f.rosterA, f.accounts, f.proposed, f.tip, f.tipStateRoot,
	)
}

func TestV3OnlyGenesisProposerAndExecutedHandoffMLDSA(t *testing.T) {
	f := testV3OnlyChain(t)
	if err := testVerifyV3Only(f); err != nil {
		t.Fatalf("genuine threshold genesis + old/new scheduled proposer + executed BFT phases rejected: %v", err)
	}
	if len(f.proposed) != 2 || f.proposed[0].Executed.Header.Epoch != 0 ||
		f.proposed[1].Executed.Header.Epoch != 1 ||
		f.proposed[0].Executed.Transition == nil ||
		f.proposed[1].Executed.Transition != nil {
		t.Fatal("not an H0 genesis to H1 old roster to H2 new roster proof")
	}
	for i, b := range f.proposed {
		roster := f.rosterA
		if i == 1 {
			roster = f.rosterB
		}
		pk, err := ExperimentalScheduledProposer(
			b.Executed.Header.Network, b.Executed.Header.Epoch,
			b.Executed.Header.Height, b.Executed.Phases.PrevoteQC.Round,
			b.Executed.Header.RosterRoot, roster,
		)
		if err != nil || !bytes.Equal(pk, b.Proposal.PublicKey) {
			t.Fatalf("height %d proposer not computed from active committee", i+1)
		}
	}
	// The phase-only executed verifier receives NO generic ZQC3 artifact.
	// This verifies a single V3-only PQ ancestry, not two live chains.
}

func TestV3OnlyProposerAndGenesisFailClosedOnAdversarialEvidence(t *testing.T) {
	original := testV3OnlyChain(t)
	reject := func(name string, edit func(*testV3OnlyChainFixture)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			x := original
			x.genesis = original.genesis
			x.genesis.cert = testCloneGenesisCert(original.genesis.cert)
			x.proposed = cloneV3OnlyProposed(original.proposed)
			edit(&x)
			if err := testVerifyV3Only(x); !errors.Is(err, ErrExperimentalV3Only) {
				t.Fatalf("untrusted V3 ancestry/proposer accepted: %v", err)
			}
		})
	}
	reject("old-era or unpinned genesis has only two council signatures", func(f *testV3OnlyChainFixture) {
		f.genesis.cert.Approvals = f.genesis.cert.Approvals[:2]
	})
	reject("signed alternative genesis policy is not the independent pinned policy", func(f *testV3OnlyChainFixture) {
		f.genesis.cert.Manifest.ProtocolPolicyDigest[0] ^= 1
		for i := range f.genesis.cert.Approvals {
			a, err := SignExperimentalGenesisApproval(f.genesis.authorities[i], f.genesis.cert.Manifest, uint16(i))
			if err != nil {
				t.Fatal(err)
			}
			f.genesis.cert.Approvals[i] = a
		}
	})
	reject("wrong independently provisioned chain ID pin", func(f *testV3OnlyChainFixture) {
		f.genesis.pin.ChainID[0] ^= 0x80
	})
	reject("wrong independently provisioned council root pin", func(f *testV3OnlyChainFixture) {
		f.genesis.pin.AuthorityCouncilRoot[0] ^= 0x44
	})
	reject("genuine other validator proposal at H1 not scheduled", func(f *testV3OnlyChainFixture) {
		b := &f.proposed[0]
		target, err := b.Executed.Header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range f.validatorA {
			if !bytes.Equal(k.PublicKey().Bytes(), b.Proposal.PublicKey) {
				b.Proposal, err = SignExperimental(
					k, PurposeProposal, f.genesis.network, 0, 1, 2, target,
				)
				if err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatal("no other validator")
	})
	reject("old proposer tries to lead next committee H2", func(f *testV3OnlyChainFixture) {
		b := &f.proposed[1]
		target, err := b.Executed.Header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		b.Proposal, err = SignExperimental(
			f.validatorA[0], PurposeProposal, f.genesis.network, 1, 2, 2, target,
		)
		if err != nil {
			t.Fatal(err)
		}
	})
	reject("real proposer signature tampered", func(f *testV3OnlyChainFixture) {
		f.proposed[0].Proposal.Signature[10] ^= 0xaa
	})
	reject("classical P-256 sized proposal", func(f *testV3OnlyChainFixture) {
		f.proposed[0].Proposal.Signature = make([]byte, 64)
	})
	reject("generic vote cannot replace purpose-separated proposal", func(f *testV3OnlyChainFixture) {
		b := &f.proposed[0]
		for _, k := range f.validatorA {
			if bytes.Equal(k.PublicKey().Bytes(), b.Proposal.PublicKey) {
				var err error
				b.Proposal, err = SignExperimental(
					k, PurposeVote, b.Executed.Header.Network,
					b.Executed.Header.Epoch, b.Executed.Header.Height,
					2, b.Proposal.Target,
				)
				if err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatal("proposer missing")
	})
	reject("proposal after next-height nonce/height replay", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Proposal = f.proposed[0].Proposal
	})
	reject("proposal wrong round despite real phase signatures", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Proposal.Round++
	})
	reject("proposal wrong epoch", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Proposal.Epoch = 0
	})
	reject("proposal wrong network", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Proposal.Network[0] ^= 0x80
	})
	reject("proposal wrong committed header target", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Proposal.Target[0] ^= 0x80
	})
	reject("tampered executed height-two transfer", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Executed.Transfers[0].Amount++
	})
	reject("wrong H1 old-roster PRECOMMIT", func(f *testV3OnlyChainFixture) {
		f.proposed[0].Executed.Phases.PrecommitQC.Signers[0].Signature[10] ^= 1
	})
	reject("wrong H2 next-committee PREVOTE", func(f *testV3OnlyChainFixture) {
		f.proposed[1].Executed.Phases.PrevoteQC.Signers[0].Signature[10] ^= 1
	})
	reject("substituted independently pinned tip block", func(f *testV3OnlyChainFixture) {
		f.tip.BlockHash[0] ^= 1
	})
	reject("substituted independently pinned tip executed root", func(f *testV3OnlyChainFixture) {
		f.tipStateRoot[0] ^= 1
	})
	reject("truncated H2 committee handover", func(f *testV3OnlyChainFixture) {
		f.proposed = f.proposed[:1]
	})
}

func TestV3OnlyWeightedProposerDeterministicAcrossRosterPermutation(t *testing.T) {
	f := testV3OnlyChain(t)
	roster := append([]Validator(nil), f.rosterA...)
	roster[0].Power = 11
	roster[1].Power = 2
	roster[2].Power = 3
	roster[3].Power = 1
	root, err := RosterCommitment(f.genesis.network, 0, roster)
	if err != nil {
		t.Fatal(err)
	}
	ordered := append([]Validator(nil), roster...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	for round := uint64(0); round < 17; round++ {
		expected, err := ExperimentalScheduledProposer(f.genesis.network, 0, 1, round, root, roster)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(ordered)/2; i++ {
			ordered[i], ordered[len(ordered)-1-i] = ordered[len(ordered)-1-i], ordered[i]
		}
		actual, err := ExperimentalScheduledProposer(f.genesis.network, 0, 1, round, root, ordered)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("roster enumeration changed deterministic proposer at round %d", round)
		}
	}
	for name, modify := range map[string]func(*[32]byte, *[]Validator, *uint64){
		"wrong roster pin": func(root *[32]byte, _ *[]Validator, _ *uint64) { root[0] ^= 0x80 },
		"wrong power":      func(_ *[32]byte, roster *[]Validator, _ *uint64) { (*roster)[0].Power++ },
		"zero height":      func(_ *[32]byte, _ *[]Validator, height *uint64) { *height = 0 },
		"no validators":    func(_ *[32]byte, roster *[]Validator, _ *uint64) { *roster = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := root
			v := append([]Validator(nil), roster...)
			height := uint64(1)
			modify(&r, &v, &height)
			if _, err := ExperimentalScheduledProposer(f.genesis.network, 0, height, 2, r, v); !errors.Is(err, ErrExperimentalV3Only) {
				t.Fatalf("incorrectly admitted forged proposer membership: %v", err)
			}
		})
	}
}

func TestV3OnlyRejectsGenesisCouncilKeyInHPlusOneValidatorSet(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	// A malicious OLD quorum may genuinely authorize a next committee
	// containing a current genesis authority key. Ordinary roster QC
	// verification accepts this syntactically valid handover, but the
	// stronger V3-only trust-role separation must reject it.
	f.rosterB = append([]Validator(nil), f.rosterB...)
	f.validatorB = append([]*mldsa.PrivateKey(nil), f.validatorB...)
	f.validatorB[3] = g.authorities[0]
	f.rosterB[3].PublicKey = g.authorities[0].PublicKey().Bytes()

	start, startRoot, err := VerifyPinnedExperimentalGenesis(
		g.cert, g.pin, g.council, f.rosterA, f.accounts,
	)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _ := testSignedTransition(
		t, g.network, 0, 2, f.rosterA, f.validatorA,
		f.rosterB, []int{0, 1, 2},
	)
	originalH1 := f.proposed[0].Executed.Transfers
	firstSigned, postH1, accountsH1, _ := testMakeExecutedBlock(
		t, start, f.rosterA, f.validatorA, f.accounts, originalH1, &tr,
	)
	h1 := firstSigned.Signed.Header
	first := ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h1, Transfers: originalH1, Transition: &tr,
			Phases: testTwoPhaseProof(t, h1, f.rosterA, f.validatorA, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h1, f.rosterA, f.validatorA, 2),
	}
	originalH2 := f.proposed[1].Executed.Transfers
	secondSigned, tip, _, tipRoot := testMakeExecutedBlock(
		t, postH1, f.rosterB, f.validatorB, accountsH1, originalH2, nil,
	)
	h2 := secondSigned.Signed.Header
	second := ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h2, Transfers: originalH2,
			Phases: testTwoPhaseProof(t, h2, f.rosterB, f.validatorB, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h2, f.rosterB, f.validatorB, 2),
	}
	f.proposed = []ExperimentalV3OnlyProposedBlock{first, second}
	f.tip, f.tipStateRoot = tip, tipRoot

	// Demonstrate this is a genuinely signed, executable phase chain,
	// not a false rejection caused by broken evidence elsewhere.
	if err := VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		start, startRoot, f.accounts, f.rosterA,
		[]ExperimentalPhaseOnlyExecutedBlock{first.Executed, second.Executed},
		f.tip, f.tipStateRoot,
	); err != nil {
		t.Fatalf("malicious but genuinely certified committee alias fixture invalid: %v", err)
	}
	if err := testVerifyV3Only(f); !errors.Is(err, ErrExperimentalV3Only) {
		t.Fatalf("council key became a consensus validator after handover: %v", err)
	}
}
