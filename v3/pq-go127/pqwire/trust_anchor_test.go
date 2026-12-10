package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"
)

func testTrustedAnchorPins(t *testing.T, f testExecutedChainFixture) (
	ExperimentalCheckpointAnchor, ExperimentalAnchorPin,
	ExperimentalCheckpointAnchor, ExperimentalAnchorPin, *mldsa.PrivateKey,
) {
	t.Helper()
	authority, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	start, err := SignExperimentalCheckpointAnchor(
		authority, ExperimentalAnchorParent, f.parent, f.parentRoot,
	)
	if err != nil {
		t.Fatal(err)
	}
	end, err := SignExperimentalCheckpointAnchor(
		authority, ExperimentalAnchorTip, f.tip, f.tipRoot,
	)
	if err != nil {
		t.Fatal(err)
	}
	startDigest, err := start.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	endDigest, err := end.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	// In this OFFLINE fixture the independently trusted configuration
	// is provisioned out-of-band from the fixture owner. Real code must
	// NEVER source either pin from a peer-provided anchor.
	startPin := ExperimentalAnchorPin{
		Role: ExperimentalAnchorParent, Network: f.network, Height: f.parent.Height,
		Commitment: startDigest, AuthorityPublicKey: append([]byte(nil), authority.PublicKey().Bytes()...),
	}
	endPin := ExperimentalAnchorPin{
		Role: ExperimentalAnchorTip, Network: f.network, Height: f.tip.Height,
		Commitment: endDigest, AuthorityPublicKey: append([]byte(nil), authority.PublicKey().Bytes()...),
	}
	return start, startPin, end, endPin, authority
}

func testCloneCheckpointAnchor(a ExperimentalCheckpointAnchor) ExperimentalCheckpointAnchor {
	a.AuthorityPublicKey = append([]byte(nil), a.AuthorityPublicKey...)
	a.Signature = append([]byte(nil), a.Signature...)
	return a
}

func testCloneCheckpointPin(p ExperimentalAnchorPin) ExperimentalAnchorPin {
	p.AuthorityPublicKey = append([]byte(nil), p.AuthorityPublicKey...)
	return p
}

func TestV3TrustedAnchorRealMLDSAAndPhaseOnlyHandover(t *testing.T) {
	f, signed := testTwoPhaseExecutedFixture(t)
	start, startPin, end, endPin, _ := testTrustedAnchorPins(t, f)
	blocks := testPhaseOnlyBlocks(signed)
	if err := VerifyAnchoredExperimentalPhaseOnlyExecutedChain(
		start, startPin, f.accounts, f.rosterA, blocks, end, endPin,
	); err != nil {
		t.Fatalf("genuine ML-DSA signed exact authority pins and two-phase executed handover rejected: %v", err)
	}
	parent, parentRoot, err := VerifyPinnedExperimentalCheckpointAnchor(start, startPin)
	if err != nil || parent != f.parent || parentRoot != f.parentRoot {
		t.Fatalf("trusted start anchor did not reproduce exact parent state: %v", err)
	}
	tip, tipRoot, err := VerifyPinnedExperimentalCheckpointAnchor(end, endPin)
	if err != nil || tip != f.tip || tipRoot != f.tipRoot {
		t.Fatalf("trusted tip anchor did not reproduce exact executed state: %v", err)
	}
	for name, anchor := range map[string]ExperimentalCheckpointAnchor{"parent": start, "tip": end} {
		t.Run(name+" strict canonical ZTA3", func(t *testing.T) {
			raw, err := anchor.MarshalBinary()
			if err != nil || len(raw) != ExperimentalAnchorWireSize {
				t.Fatalf("invalid canonical signed ZTA3 serialization: %v", err)
			}
			recovered, err := ParseExperimentalCheckpointAnchor(raw)
			if err != nil {
				t.Fatal(err)
			}
			out, err := recovered.MarshalBinary()
			if err != nil || !bytes.Equal(raw, out) {
				t.Fatalf("ZTA3 wire is not canonical: %v", err)
			}
			digestA, _ := anchor.Commitment()
			digestB, _ := recovered.Commitment()
			if digestA != digestB {
				t.Fatal("wire round-trip changed checkpoint digest")
			}
		})
	}
}

func TestV3TrustedAnchorRefusesPeerPinAndAuthoritySubstitution(t *testing.T) {
	f, legacy := testTwoPhaseExecutedFixture(t)
	baseStart, baseStartPin, baseTip, baseTipPin, authority := testTrustedAnchorPins(t, f)
	rogue, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	reject := func(name string, edit func(
		*ExperimentalCheckpointAnchor, *ExperimentalAnchorPin,
		*ExperimentalCheckpointAnchor, *ExperimentalAnchorPin,
		*[]ExperimentalPhaseOnlyExecutedBlock,
	)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			start := testCloneCheckpointAnchor(baseStart)
			tip := testCloneCheckpointAnchor(baseTip)
			startPin := testCloneCheckpointPin(baseStartPin)
			tipPin := testCloneCheckpointPin(baseTipPin)
			blocks := testPhaseOnlyBlocks(cloneTwoPhaseExecutedBlocks(legacy))
			edit(&start, &startPin, &tip, &tipPin, &blocks)
			if err := VerifyAnchoredExperimentalPhaseOnlyExecutedChain(
				start, startPin, f.accounts, f.rosterA, blocks, tip, tipPin,
			); !errors.Is(err, ErrExperimentalTrustAnchor) {
				t.Fatalf("untrusted checkpoint/roster/state anchor unexpectedly accepted: %v", err)
			}
		})
	}
	reject("peer substitutes a valid rogue authority signature", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		*start, _ = SignExperimentalCheckpointAnchor(rogue, ExperimentalAnchorParent, f.parent, f.parentRoot)
	})
	reject("peer attempts to substitute rogue authority key and digest pin", func(start *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		*start, _ = SignExperimentalCheckpointAnchor(rogue, ExperimentalAnchorParent, f.parent, f.parentRoot)
		pin.AuthorityPublicKey = append([]byte(nil), rogue.PublicKey().Bytes()...)
		pin.Commitment, _ = start.Commitment()
	})
	reject("signed parent role replayed as tip", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, tip *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		*tip = testCloneCheckpointAnchor(baseStart)
	})
	reject("replayed previously signed older tip", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, tip *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		*tip, _ = SignExperimentalCheckpointAnchor(authority, ExperimentalAnchorTip, f.parent, f.parentRoot)
	})
	reject("signed but unpinned false final state", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, tip *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		fake := f.tipRoot
		fake[0] ^= 0x80
		*tip, _ = SignExperimentalCheckpointAnchor(authority, ExperimentalAnchorTip, f.tip, fake)
	})
	reject("signed but unpinned alternative block hash", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, tip *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		fake := f.tip
		fake.BlockHash[0] ^= 0x55
		*tip, _ = SignExperimentalCheckpointAnchor(authority, ExperimentalAnchorTip, fake, f.tipRoot)
	})
	reject("wrong externally pinned network", func(_ *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		pin.Network[0] ^= 1
	})
	reject("wrong externally pinned height", func(_ *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		pin.Height++
	})
	reject("wrong out-of-band checkpoint commitment", func(_ *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		pin.Commitment[0] ^= 1
	})
	reject("wrong out-of-band authority public key", func(_ *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		pin.AuthorityPublicKey[0] ^= 1
	})
	reject("swapped out-of-band pin roles", func(_ *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		pin.Role = ExperimentalAnchorTip
	})
	reject("tampered old checkpoint block hash", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		start.Checkpoint.BlockHash[0] ^= 1
	})
	reject("tampered old roster root", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		start.Checkpoint.ActiveRosterRoot[0] ^= 1
	})
	reject("tampered starting state root", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		start.StateRoot[0] ^= 1
	})
	reject("tampered real MLDSA authority signature", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		start.Signature[10] ^= 1
	})
	reject("classical 64-byte signature", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		start.Signature = make([]byte, 64)
	})
	reject("classical P-256 authority key", func(start *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		start.AuthorityPublicKey = make([]byte, 65)
	})
	reject("missing external pin", func(_ *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		pin.Commitment = [32]byte{}
	})
	reject("missing signature in terminal authority anchor", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, tip *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		tip.Signature = nil
	})
	reject("unauthorized tip authority rotation", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, tip *ExperimentalCheckpointAnchor, pin *ExperimentalAnchorPin, _ *[]ExperimentalPhaseOnlyExecutedBlock) {
		*tip, _ = SignExperimentalCheckpointAnchor(rogue, ExperimentalAnchorTip, f.tip, f.tipRoot)
		pin.AuthorityPublicKey = append([]byte(nil), rogue.PublicKey().Bytes()...)
		pin.Commitment, _ = tip.Commitment()
	})
	reject("valid authority but forged PRECOMMIT quorum", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, blocks *[]ExperimentalPhaseOnlyExecutedBlock) {
		(*blocks)[1].Phases.PrecommitQC.Signers[0].Signature[0] ^= 1
	})
	reject("valid authority but hidden unauthorized transfer", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, blocks *[]ExperimentalPhaseOnlyExecutedBlock) {
		(*blocks)[0].Transfers[0].Amount++
	})
	reject("truncated handover after old committee", func(_ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, _ *ExperimentalCheckpointAnchor, _ *ExperimentalAnchorPin, blocks *[]ExperimentalPhaseOnlyExecutedBlock) {
		*blocks = (*blocks)[:1]
	})
}

func TestV3CheckpointAuthorityCannotReuseValidatorOrWalletKey(t *testing.T) {
	f, signed := testTwoPhaseExecutedFixture(t)
	blocks := testPhaseOnlyBlocks(signed)
	for _, testCase := range []struct {
		name string
		key  *mldsa.PrivateKey
	}{
		{name: "OLD committee validator private key", key: f.validatorA[0]},
		{name: "NEW committee validator private key", key: f.validatorB[0]},
		{name: "wallet account private key", key: f.users[0]},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			start, err := SignExperimentalCheckpointAnchor(
				testCase.key, ExperimentalAnchorParent, f.parent, f.parentRoot,
			)
			if err != nil {
				t.Fatal(err)
			}
			tip, err := SignExperimentalCheckpointAnchor(
				testCase.key, ExperimentalAnchorTip, f.tip, f.tipRoot,
			)
			if err != nil {
				t.Fatal(err)
			}
			startDigest, err := start.Commitment()
			if err != nil {
				t.Fatal(err)
			}
			tipDigest, err := tip.Commitment()
			if err != nil {
				t.Fatal(err)
			}
			key := testCase.key.PublicKey().Bytes()
			parentPin := ExperimentalAnchorPin{
				Role: ExperimentalAnchorParent, Network: f.network, Height: f.parent.Height,
				Commitment: startDigest, AuthorityPublicKey: append([]byte(nil), key...),
			}
			tipPin := ExperimentalAnchorPin{
				Role: ExperimentalAnchorTip, Network: f.network, Height: f.tip.Height,
				Commitment: tipDigest, AuthorityPublicKey: append([]byte(nil), key...),
			}
			// Even a fully valid and independently pinned authority
			// signature must not reuse a validator or account key.
			if err := VerifyAnchoredExperimentalPhaseOnlyExecutedChain(
				start, parentPin, f.accounts, f.rosterA, blocks, tip, tipPin,
			); !errors.Is(err, ErrExperimentalTrustAnchor) {
				t.Fatalf("reused validator/account key accepted as distinct authority: %v", err)
			}
		})
	}
}

func TestV3TrustAnchorBoundsUntrustedInputBeforeSignatureWork(t *testing.T) {
	f, source := testTwoPhaseExecutedFixture(t)
	start, startPin, tip, tipPin, _ := testTrustedAnchorPins(t, f)
	valid := testPhaseOnlyBlocks(source)
	reject := func(name string, accounts []ExperimentalAccount, roster []Validator, blocks []ExperimentalPhaseOnlyExecutedBlock) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if err := VerifyAnchoredExperimentalPhaseOnlyExecutedChain(
				start, startPin, accounts, roster, blocks, tip, tipPin,
			); !errors.Is(err, ErrExperimentalTrustAnchor) {
				t.Fatalf("unbounded untrusted authority proof admission: %v", err)
			}
		})
	}
	reject("empty accounts", nil, f.rosterA, valid)
	reject("oversized accounts", make([]ExperimentalAccount, MaxExperimentalAccounts+1), f.rosterA, valid)
	reject("empty initial roster", f.accounts, nil, valid)
	reject("oversized initial roster", f.accounts, make([]Validator, MaxQuorumValidators+1), valid)
	reject("empty executed chain", f.accounts, f.rosterA, nil)
	reject("oversized executed chain", f.accounts, f.rosterA,
		make([]ExperimentalPhaseOnlyExecutedBlock, MaxExperimentalChainBlocks+1))
	bad := testPhaseOnlyBlocks(cloneTwoPhaseExecutedBlocks(source))
	bad[0].Transition.NextRoster = make([]Validator, MaxQuorumValidators+1)
	reject("oversized new committee", f.accounts, f.rosterA, bad)
}

func TestV3TrustAnchorStrictBinaryRefusals(t *testing.T) {
	f, _ := testTwoPhaseExecutedFixture(t)
	start, pin, _, _, _ := testTrustedAnchorPins(t, f)
	raw, err := start.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reject := func(name string, input []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, err := ParseExperimentalCheckpointAnchor(input); !errors.Is(err, ErrExperimentalTrustAnchor) {
				t.Fatalf("malformed ZTA3 accepted: %v", err)
			}
		})
	}
	reject("truncated signature", raw[:len(raw)-1])
	reject("extra appended bytes", append(append([]byte(nil), raw...), 0))
	magic := append([]byte(nil), raw...)
	magic[0] ^= 1
	reject("bad magic", magic)
	role := append([]byte(nil), raw...)
	role[4] = 0xff
	reject("unknown authority role", role)
	zero := append([]byte(nil), raw...)
	for i := 5; i < 37; i++ {
		zero[i] = 0
	}
	reject("zero network", zero)
	zeroRoot := append([]byte(nil), raw...)
	for i := 117; i < 149; i++ {
		zeroRoot[i] = 0
	}
	reject("zero account state", zeroRoot)
	tampered := append([]byte(nil), raw...)
	tampered[117] ^= 0x19
	parsed, err := ParseExperimentalCheckpointAnchor(tampered)
	if err != nil {
		t.Fatalf("mutated signed payload must remain parseable but UNTRUSTED: %v", err)
	}
	if _, _, err := VerifyPinnedExperimentalCheckpointAnchor(parsed, pin); !errors.Is(err, ErrExperimentalTrustAnchor) {
		t.Fatalf("valid syntax without matching authority/commitment was accepted: %v", err)
	}
}

func FuzzV3CheckpointTrustAnchorCanonicalWire(f *testing.F) {
	f.Add([]byte("ZTA3"))
	f.Add([]byte("ZQC3"))
	f.Add(make([]byte, ExperimentalAnchorWireSize))
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		f.Fatal(err)
	}
	anchor, err := SignExperimentalCheckpointAnchor(key, ExperimentalAnchorParent,
		ExperimentalCheckpoint{
			Network: [32]byte{0x33}, Height: 10, BlockHash: [32]byte{0x19},
			ActiveEpoch: 5, ActiveRosterRoot: [32]byte{0x61},
		}, [32]byte{0xb7},
	)
	if err != nil {
		f.Fatal(err)
	}
	raw, err := anchor.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Fuzz(func(t *testing.T, in []byte) {
		a, err := ParseExperimentalCheckpointAnchor(in)
		if err != nil {
			if !errors.Is(err, ErrExperimentalTrustAnchor) {
				t.Fatalf("unexpected ZTA3 parse error: %v", err)
			}
			return
		}
		again, err := a.MarshalBinary()
		if err != nil || !bytes.Equal(in, again) {
			t.Fatalf("non-canonical ZTA3 parser acceptance: %v", err)
		}
		copyBack, err := ParseExperimentalCheckpointAnchor(again)
		if err != nil {
			t.Fatalf("canonical round-trip rejected: %v", err)
		}
		want, _ := a.Commitment()
		got, _ := copyBack.Commitment()
		if want != got {
			t.Fatal("ZTA3 round-trip changed commitment")
		}
	})
}
