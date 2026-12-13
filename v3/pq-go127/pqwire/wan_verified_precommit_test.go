package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"sync"
	"testing"
)

type wanPrecommitFixture struct {
	signer    *ExperimentalVerifiedCandidateSigner
	journal   *testVerifiedCandidateJournal
	candidate ExperimentalProposedCandidate
	pin       ExperimentalWANFourSignerPin
	qcWire    []byte
	receipt   []byte
	keys      []*mldsa.PrivateKey
}

func makeWANVerifiedPrecommitFixture(t *testing.T, reservePrevote bool) wanPrecommitFixture {
	t.Helper()
	f, journal, signer, candidate, _, _, _ := testVerifiedCandidateFixture(t)
	ctx := context.Background()
	target, err := VerifyPinnedExperimentalCandidateForPrevote(candidate)
	if err != nil {
		t.Fatal(err)
	}
	votes := make([]Evidence, 0, 3)
	if reservePrevote {
		prevote, err := signer.SignVerifiedPrevote(ctx, candidate)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, prevote)
	} else {
		// This deliberately creates an otherwise-valid public PREVOTE in
		// a lab without authorizing the signer journal. The subsequent
		// protected PRECOMMIT MUST refuse it despite a valid 3/4 QC.
		prevote, err := SignExperimental(
			f.validatorA[0], PurposePrevote, candidate.Header.Network,
			candidate.Header.Epoch, candidate.Header.Height,
			candidate.Proposal.Round, target,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, prevote)
	}
	for i := 1; i < 3; i++ {
		vote, err := SignExperimental(
			f.validatorA[i], PurposePrevote, candidate.Header.Network,
			candidate.Header.Epoch, candidate.Header.Height,
			candidate.Proposal.Round, target,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	h := candidate.Header
	qc, err := BuildExperimentalPhaseCertificate(
		PurposePrevote, h.Network, h.Epoch, h.Height,
		candidate.Proposal.Round, target, h.RosterRoot,
		candidate.ActiveRoster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := qc.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pin := ExperimentalWANFourSignerPin{
		Network: h.Network, Epoch: h.Epoch, Height: h.Height,
		Round: candidate.Proposal.Round, Target: target,
		RosterRoot: h.RosterRoot, Roster: candidate.ActiveRoster,
		TransportSigner: f.validatorA[1].PublicKey().Bytes(),
		InnerExporter:   sha256.Sum256([]byte("original hybrid TLS exporter, not Fly Proxy")),
		Challenge:       sha256.Sum256([]byte("original live sender unique receiver challenge")),
	}
	receiptTarget, err := ExperimentalWANPrevoteReceiptTarget(pin, wire)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignExperimental(
		f.validatorA[1], PurposeWitness,
		h.Network, h.Epoch, h.Height, 0, receiptTarget,
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := signed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wanPrecommitFixture{
		signer: signer, journal: journal, candidate: candidate,
		pin: pin, qcWire: wire, receipt: receipt, keys: f.validatorA,
	}
}

func TestWANSourcePolkaProtectedExecutedCandidatePrecommit(t *testing.T) {
	f := makeWANVerifiedPrecommitFixture(t, true)
	ctx := context.Background()
	previous, err := f.journal.Load(ctx, f.keys[0].PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.signer.SignWANPinnedVerifiedPrecommit(
		ctx, f.candidate, f.pin, f.qcWire, f.receipt,
	)
	if err != nil || out.Purpose != PurposePrecommit ||
		out.Target != f.pin.Target || out.Round != f.pin.Round ||
		out.VerifyCryptographic(f.pin.Network, f.pin.Epoch, PurposePrecommit) != nil ||
		!bytes.Equal(out.PublicKey, f.keys[0].PublicKey().Bytes()) {
		t.Fatalf("genuine WAN 3/4 polka refused by protected execution-backed signer: %v", err)
	}
	confirmed, err := f.journal.Load(ctx, f.keys[0].PublicKey().Bytes())
	if err != nil || confirmed.Revision != previous.Revision+1 ||
		confirmed.PreviousDigest != previous.Digest {
		t.Fatal("protected journal reservation/readback did not advance before PRECOMMIT")
	}
	if _, err := f.signer.SignWANPinnedVerifiedPrecommit(
		ctx, f.candidate, f.pin, f.qcWire, f.receipt,
	); err == nil {
		t.Fatal("duplicate WAN polka produced a second signed PRECOMMIT")
	}
}

func TestWANPolkaCannotForcePrecommitWithoutPreviouslyFencedPrevote(t *testing.T) {
	f := makeWANVerifiedPrecommitFixture(t, false)
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(
		f.pin, f.qcWire, f.receipt,
	); err != nil {
		t.Fatal("fixture must be a cryptographically valid 3/4 WAN polka", err)
	}
	if _, err := f.signer.SignWANPinnedVerifiedPrecommit(
		context.Background(), f.candidate, f.pin, f.qcWire, f.receipt,
	); err == nil {
		t.Fatal("valid WAN QC bypassed missing original protected PREVOTE journal state")
	}
}

func TestWANVerifiedCandidatePrecommitFailsClosedOnUntrustedTransportAndExecution(t *testing.T) {
	cases := map[string]func(*testing.T, *wanPrecommitFixture){
		"wrong source TLS exporter": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.InnerExporter = sha256.Sum256([]byte("another inner TLS channel"))
		},
		"replayed source challenge": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.Challenge = sha256.Sum256([]byte("another session's challenge"))
		},
		"tampered witness signature": func(_ *testing.T, f *wanPrecommitFixture) {
			f.receipt = append([]byte(nil), f.receipt...)
			f.receipt[len(f.receipt)-1] ^= 0x20
		},
		"missing source receipt": func(_ *testing.T, f *wanPrecommitFixture) {
			f.receipt = nil
		},
		"two-of-four underquorum QC": func(t *testing.T, f *wanPrecommitFixture) {
			qc, err := ParseExperimentalPhaseCertificate(f.qcWire)
			if err != nil {
				t.Fatal(err)
			}
			qc.Signers = qc.Signers[:2]
			f.qcWire, err = qc.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
		},
		"source admits forged committee": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.RosterRoot = sha256.Sum256([]byte("forged old roster root"))
		},
		"source signer switched to another recognized member": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.TransportSigner = f.keys[2].PublicKey().Bytes()
		},
		"source trust pin uses changed block target": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.Target = sha256.Sum256([]byte("attacker's executable block"))
		},
		"source round mismatch": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.Round++
		},
		"source height mismatch": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.Height++
		},
		"source epoch mismatch": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.Epoch++
		},
		"source reorders validator roster": func(_ *testing.T, f *wanPrecommitFixture) {
			f.pin.Roster = append([]Validator(nil), f.pin.Roster...)
			f.pin.Roster[0], f.pin.Roster[1] = f.pin.Roster[1], f.pin.Roster[0]
		},
		"executed candidate state root tampered": func(_ *testing.T, f *wanPrecommitFixture) {
			f.candidate.Header.StateRoot = sha256.Sum256([]byte("fake executed state"))
		},
		"candidate transfer body commitment tampered": func(_ *testing.T, f *wanPrecommitFixture) {
			f.candidate.Header.TransfersRoot = sha256.Sum256([]byte("unexecuted forged transfer body"))
		},
		"candidate proposer round changed": func(_ *testing.T, f *wanPrecommitFixture) {
			f.candidate.Proposal.Round++
		},
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			f := makeWANVerifiedPrecommitFixture(t, true)
			ctx := context.Background()
			before, err := f.journal.Load(ctx, f.keys[0].PublicKey().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			modify(t, &f)
			if _, err := f.signer.SignWANPinnedVerifiedPrecommit(
				ctx, f.candidate, f.pin, f.qcWire, f.receipt,
			); err == nil {
				t.Fatal("untrusted incoming WAN proof or unexecuted candidate emitted PRECOMMIT")
			}
			after, err := f.journal.Load(ctx, f.keys[0].PublicKey().Bytes())
			if err != nil || after.Revision != before.Revision || after.Digest != before.Digest {
				t.Fatal("rejected WAN PRECOMMIT attempt mutated protected journal")
			}
		})
	}
}

func TestWANVerifiedPrecommitCannotDoubleSignUnderConcurrentSamePolka(t *testing.T) {
	f := makeWANVerifiedPrecommitFixture(t, true)
	const attempts = 3
	var wg sync.WaitGroup
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.signer.SignWANPinnedVerifiedPrecommit(
				context.Background(), f.candidate, f.pin, f.qcWire, f.receipt,
			)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one source-only atomic journal PRECOMMIT under race, got %d", successes)
	}
}

func TestWANVerifiedPrecommitRejectedUnderCancelledContext(t *testing.T) {
	f := makeWANVerifiedPrecommitFixture(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.signer.SignWANPinnedVerifiedPrecommit(
		ctx, f.candidate, f.pin, f.qcWire, f.receipt,
	); err == nil {
		t.Fatal("cancelled WAN phase attempted protected signing")
	}
}
