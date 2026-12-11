package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"
)

type testPeerPair struct {
	network [32]byte
	epoch   uint64
	roster  []Validator
	root    [32]byte
	keys    []*mldsa.PrivateKey
	request ExperimentalPeerRequest
	answer  ExperimentalPeerAnswer
}

func testMakeExperimentalPeerPair(t *testing.T) testPeerPair {
	t.Helper()
	p := testPeerPair{network: [32]byte{0x73, 0x31}, epoch: 7}
	p.roster, p.keys = testTransitionRoster(t)
	var err error
	p.root, err = RosterCommitment(p.network, p.epoch, p.roster)
	if err != nil {
		t.Fatal(err)
	}
	p.request, err = NewExperimentalPeerRequest(
		p.keys[0], p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	p.answer, err = SignExperimentalPeerAnswer(
		p.keys[1], p.request, p.network, p.epoch, p.root, p.roster,
	)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (p testPeerPair) verify() error {
	return VerifyPinnedExperimentalPeerAnswer(
		p.answer, p.request, p.network, p.epoch, p.root,
		p.roster, p.keys[1].PublicKey().Bytes(),
	)
}

func testClonePeerPair(p testPeerPair) testPeerPair {
	x := p
	// Tests modify one expected peer identity adversarially; never
	// mutate the source fixture's key-slice backing array.
	x.keys = append([]*mldsa.PrivateKey(nil), p.keys...)
	x.roster = append([]Validator(nil), p.roster...)
	for i := range x.roster {
		x.roster[i].PublicKey = append([]byte(nil), p.roster[i].PublicKey...)
	}
	x.request = p.request
	x.request.RequesterKey = append([]byte(nil), p.request.RequesterKey...)
	x.request.ResponderKey = append([]byte(nil), p.request.ResponderKey...)
	x.request.Signature = append([]byte(nil), p.request.Signature...)
	x.answer = p.answer
	x.answer.Request = p.answer.Request
	x.answer.Request.RequesterKey = append([]byte(nil), p.answer.Request.RequesterKey...)
	x.answer.Request.ResponderKey = append([]byte(nil), p.answer.Request.ResponderKey...)
	x.answer.Request.Signature = append([]byte(nil), p.answer.Request.Signature...)
	x.answer.ResponderSignature = append([]byte(nil), p.answer.ResponderSignature...)
	return x
}

func TestV3PeerIdentityTwoRealMLDSASignaturesAndExactBoundedWire(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	if err := VerifyPinnedExperimentalPeerRequest(
		p.request, p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(),
	); err != nil {
		t.Fatalf("real requester FIPS204 identity refused: %v", err)
	}
	if err := p.verify(); err != nil {
		t.Fatalf("two real ML-DSA-65 identities could not authenticate against pinned roster: %v", err)
	}
	req, err := p.request.MarshalBinary()
	if err != nil || len(req) != ExperimentalPeerRequestSize ||
		!bytes.Equal(req[:4], []byte("ZPH3")) {
		t.Fatalf("not canonical bounded signed requester wire: %v", err)
	}
	back, err := ParseExperimentalPeerRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	wireReq, err := back.MarshalBinary()
	if err != nil || !bytes.Equal(req, wireReq) {
		t.Fatalf("real request noncanonical after wire roundtrip: %v", err)
	}
	resp, err := p.answer.MarshalBinary()
	if err != nil || len(resp) != ExperimentalPeerAnswerSize ||
		!bytes.Equal(resp[:4], []byte("ZPA3")) {
		t.Fatalf("not canonical bounded signed responder wire: %v", err)
	}
	decoded, err := ParseExperimentalPeerAnswer(resp)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExperimentalPeerAnswer(
		decoded, back, p.network, p.epoch, p.root,
		p.roster, p.keys[1].PublicKey().Bytes(),
	); err != nil {
		t.Fatalf("parsed answer not cryptographically independently authenticated: %v", err)
	}
	reraw, err := decoded.MarshalBinary()
	if err != nil || !bytes.Equal(reraw, resp) {
		t.Fatal("wire parser accepted noncanonical V3 peer answer")
	}
	if bytes.Equal(p.request.Nonce[:], p.answer.ResponderNonce[:]) {
		t.Fatal("peer answer incorrectly reused initiator challenge nonce")
	}
	// The same active-roster object may be enumerated in any order;
	// it does NOT make a peer-provided root trustworthy.
	swapped := append([]Validator(nil), p.roster...)
	swapped[0], swapped[3] = swapped[3], swapped[0]
	if err := VerifyPinnedExperimentalPeerAnswer(
		p.answer, p.request, p.network, p.epoch, p.root,
		swapped, p.keys[1].PublicKey().Bytes(),
	); err != nil {
		t.Fatalf("canonical independently pinned roster changed with enumeration: %v", err)
	}
}

func TestV3PeerIdentityRejectsReplayReflectionAndClassicalDowngrade(t *testing.T) {
	prior := testMakeExperimentalPeerPair(t)
	if err := prior.verify(); err != nil {
		t.Fatal(err)
	}
	reject := func(name string, edit func(*testPeerPair)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			x := testClonePeerPair(prior)
			edit(&x)
			if err := x.verify(); !errors.Is(err, ErrExperimentalPeerAuth) {
				t.Fatalf("invalid or unpinned peer identity accepted: %v", err)
			}
		})
	}
	reject("wrong independently trusted network", func(x *testPeerPair) {
		x.network[0] ^= 0x80
	})
	reject("wrong independently trusted epoch", func(x *testPeerPair) {
		x.epoch++
	})
	reject("wrong independently trusted committee", func(x *testPeerPair) {
		x.root[0] ^= 0x80
	})
	reject("committee voting power changed", func(x *testPeerPair) {
		x.roster[0].Power++
	})
	reject("peer claims different requester", func(x *testPeerPair) {
		x.answer.Request.RequesterKey = append([]byte(nil), x.keys[2].PublicKey().Bytes()...)
	})
	reject("peer claims different responder", func(x *testPeerPair) {
		x.answer.Request.ResponderKey = append([]byte(nil), x.keys[2].PublicKey().Bytes()...)
	})
	reject("requested exact responder key mismatch", func(x *testPeerPair) {
		x.keys[1] = x.keys[2]
	})
	reject("changed requester challenge", func(x *testPeerPair) {
		x.answer.Request.Nonce[0] ^= 1
	})
	reject("stale caller challenge cannot be replaced", func(x *testPeerPair) {
		x.request.Nonce[0] ^= 0x40
	})
	reject("same peer signature reused under different signed challenge", func(x *testPeerPair) {
		x.answer.Request.Signature[0] ^= 1
	})
	reject("requester signature changed after answer", func(x *testPeerPair) {
		x.request.Signature[0] ^= 1
	})
	reject("answer nonce changed without resigning", func(x *testPeerPair) {
		x.answer.ResponderNonce[0] ^= 0xaa
	})
	reject("invalid response signature", func(x *testPeerPair) {
		x.answer.ResponderSignature[10] ^= 0x13
	})
	reject("classical ECDSA sized response", func(x *testPeerPair) {
		x.answer.ResponderSignature = make([]byte, 64)
	})
	reject("classical P-256 sized requester key", func(x *testPeerPair) {
		x.answer.Request.RequesterKey = make([]byte, 65)
	})
	reject("reflected requester evidence cannot be a responder proof", func(x *testPeerPair) {
		x.answer.ResponderSignature = append([]byte(nil), x.answer.Request.Signature...)
	})
	reject("old answer on another current request", func(x *testPeerPair) {
		next, err := NewExperimentalPeerRequest(
			x.keys[0], x.network, x.epoch, x.root, x.roster,
			x.keys[1].PublicKey().Bytes(),
		)
		if err != nil {
			t.Fatal(err)
		}
		if next.Nonce == x.request.Nonce {
			t.Fatal("random 256-bit requester nonce repeated")
		}
		x.request = next
	})
	for name, modify := range map[string]func(*testPeerPair){
		"wrong signing purpose on response": func(x *testPeerPair) {
			// A genuine ordinary V3 consensus PREVOTE signature has
			// DIFFERENT ML-DSA options/context and cannot authenticate peers.
			vote, err := SignExperimental(
				x.keys[1], PurposePrevote, x.network, x.epoch,
				1, 0, [32]byte{1},
			)
			if err != nil {
				t.Fatal(err)
			}
			x.answer.ResponderSignature = vote.Signature
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := testClonePeerPair(prior)
			modify(&x)
			if err := x.verify(); !errors.Is(err, ErrExperimentalPeerAuth) {
				t.Fatalf("cross-context signature accepted: %v", err)
			}
		})
	}
}

func TestV3PeerIdentityRefusesUnsignedUnpinnedAndUnauthorizedRequests(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	outsider, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewExperimentalPeerRequest(
		outsider, p.network, p.epoch, p.root, p.roster, p.keys[1].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("nonmember requester signed identity accepted: %v", err)
	}
	if _, err := NewExperimentalPeerRequest(
		p.keys[0], p.network, p.epoch, p.root, p.roster, outsider.PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("nonmember peer response target accepted: %v", err)
	}
	if _, err := NewExperimentalPeerRequest(
		p.keys[0], p.network, p.epoch, p.root, p.roster, p.keys[0].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("self-reflected requester accepted: %v", err)
	}
	if _, err := NewExperimentalPeerRequest(
		p.keys[0], p.network, p.epoch, [32]byte{0x99}, p.roster, p.keys[1].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("attacker-chosen committee pin accepted: %v", err)
	}
	if err := VerifyPinnedExperimentalPeerRequest(
		p.request, p.network, p.epoch, p.root, p.roster,
		p.keys[2].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("peer identity accepted for a different expected recipient: %v", err)
	}
	if _, err := SignExperimentalPeerAnswer(
		outsider, p.request, p.network, p.epoch, p.root, p.roster,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("unauthorized responder created a false peer proof: %v", err)
	}
	if _, err := SignExperimentalPeerAnswer(
		p.keys[2], p.request, p.network, p.epoch, p.root, p.roster,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("different but valid committee member forged the specified responder: %v", err)
	}
	fake := p.request
	fake.Signature = append([]byte(nil), p.request.Signature...)
	fake.Signature[0] ^= 1
	if _, err := SignExperimentalPeerAnswer(
		p.keys[1], fake, p.network, p.epoch, p.root, p.roster,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("responder signed answer to a forged requester challenge: %v", err)
	}
}

func TestV3PeerIdentityRejectsEveryNonCanonicalWireShape(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	req, err := p.request.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.answer.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"empty":                     nil,
		"request truncated":         req[:len(req)-1],
		"request trailing byte":     append(append([]byte(nil), req...), 0xff),
		"answer instead of request": resp,
		"old V2 header":             []byte("ZQC3"),
		"wrong request magic":       append([]byte("ZQC3"), req[4:]...),
		"request zero network": func() []byte {
			x := append([]byte(nil), req...)
			for i := 4; i < 36; i++ {
				x[i] = 0
			}
			return x
		}(),
		"request zero nonce": func() []byte {
			x := append([]byte(nil), req...)
			start := 4 + 32 + 8 + 32 + 2*PublicKeySize
			for i := start; i < start+32; i++ {
				x[i] = 0
			}
			return x
		}(),
		"request classical-sized data": make([]byte, 65),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseExperimentalPeerRequest(raw); !errors.Is(err, ErrExperimentalPeerAuth) {
				t.Fatalf("noncanonical ZPH3 request wire accepted: %v", err)
			}
		})
	}
	for name, raw := range map[string][]byte{
		"empty":                          nil,
		"answer truncated":               resp[:len(resp)-1],
		"answer extra bytes":             append(append([]byte(nil), resp...), 1),
		"request substituted for answer": req,
		"wrong answer magic":             append([]byte("ZPH3"), resp[4:]...),
		"answer zero responder nonce": func() []byte {
			x := append([]byte(nil), resp...)
			start := 4 + ExperimentalPeerRequestSize
			for i := start; i < start+32; i++ {
				x[i] = 0
			}
			return x
		}(),
		"embedded request wrong magic": func() []byte {
			x := append([]byte(nil), resp...)
			copy(x[4:8], []byte("ZQC3"))
			return x
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseExperimentalPeerAnswer(raw); !errors.Is(err, ErrExperimentalPeerAuth) {
				t.Fatalf("noncanonical ZPA3 answer wire accepted: %v", err)
			}
		})
	}
	// Tampering full-sized signatures can be syntactically valid, but
	// MUST fail full cryptographic verification against independent pins.
	altered := append([]byte(nil), resp...)
	altered[len(altered)-2] ^= 0x31
	parsed, err := ParseExperimentalPeerAnswer(altered)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExperimentalPeerAnswer(
		parsed, p.request, p.network, p.epoch, p.root,
		p.roster, p.keys[1].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("forged but well-shaped ML-DSA response accepted: %v", err)
	}
}

func FuzzV3PeerAuthWireCanonical(f *testing.F) {
	f.Add([]byte("ZPH3"))
	f.Add([]byte("ZPA3"))
	f.Add([]byte{0, 1, 2, 3})
	// Valid real ML-DSA-65 seeds are essential: short garbage alone
	// would only exercise the parser's fast length rejection.
	keyA, errA := mldsa.GenerateKey(mldsa.MLDSA65())
	keyB, errB := mldsa.GenerateKey(mldsa.MLDSA65())
	if errA != nil || errB != nil {
		f.Fatal("cannot seed authenticated FIPS204 peer-wire fuzz corpus")
	}
	network := [32]byte{0x73, 0x33}
	roster := []Validator{
		{PublicKey: keyA.PublicKey().Bytes(), Power: 1},
		{PublicKey: keyB.PublicKey().Bytes(), Power: 1},
	}
	root, err := RosterCommitment(network, 1, roster)
	if err != nil {
		f.Fatal(err)
	}
	request, err := NewExperimentalPeerRequest(
		keyA, network, 1, root, roster, keyB.PublicKey().Bytes(),
	)
	if err != nil {
		f.Fatal(err)
	}
	answer, err := SignExperimentalPeerAnswer(
		keyB, request, network, 1, root, roster,
	)
	if err != nil {
		f.Fatal(err)
	}
	reqWire, err := request.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	answerWire, err := answer.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(reqWire)
	f.Add(answerWire)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if req, err := ParseExperimentalPeerRequest(raw); err == nil {
			out, err := req.MarshalBinary()
			if err != nil || !bytes.Equal(out, raw) {
				t.Fatal("noncanonical signed requester wire accepted")
			}
		}
		if answer, err := ParseExperimentalPeerAnswer(raw); err == nil {
			out, err := answer.MarshalBinary()
			if err != nil || !bytes.Equal(out, raw) {
				t.Fatal("noncanonical signed responder wire accepted")
			}
		}
	})
}
