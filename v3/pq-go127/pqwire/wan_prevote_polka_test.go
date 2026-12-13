package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"
)

type wanPolkaFixture struct {
	pin     ExperimentalWANFourSignerPin
	keys    []*mldsa.PrivateKey
	qcWire  []byte
	receipt []byte
}

func makeWANPolkaFixture(t *testing.T) wanPolkaFixture {
	t.Helper()
	var f wanPolkaFixture
	f.pin.Network = sha256.Sum256([]byte("zephyr-v3-wan-polka-nonproduction-network"))
	f.pin.Epoch = 7
	f.pin.Height = 3
	f.pin.Round = 2
	f.pin.Target = sha256.Sum256([]byte("externally-pinned-executed-candidate-digest"))
	f.pin.InnerExporter = sha256.Sum256([]byte("original-inner-hybrid-tls-exporter-not-proxy"))
	f.pin.Challenge = sha256.Sum256([]byte("fresh-independent-original-run-challenge"))
	for i := 0; i < ExperimentalWANFourSignerCount; i++ {
		private, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, private)
		f.pin.Roster = append(f.pin.Roster, Validator{
			PublicKey: private.PublicKey().Bytes(), Power: 1,
		})
	}
	f.pin.TransportSigner = f.keys[0].PublicKey().Bytes()
	root, err := RosterCommitment(f.pin.Network, f.pin.Epoch, f.pin.Roster)
	if err != nil {
		t.Fatal(err)
	}
	f.pin.RosterRoot = root
	f.qcWire = fixtureWANPolka(t, f, PurposePrevote, 3)
	target, err := ExperimentalWANPrevoteReceiptTarget(f.pin, f.qcWire)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignExperimental(
		f.keys[0], PurposeWitness,
		f.pin.Network, f.pin.Epoch, f.pin.Height, 0, target,
	)
	if err != nil {
		t.Fatal(err)
	}
	f.receipt, err = signed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func fixtureWANPolka(t *testing.T, f wanPolkaFixture, purpose Purpose, n int) []byte {
	t.Helper()
	votes := make([]Evidence, 0, n)
	for i := 0; i < n; i++ {
		vote, err := SignExperimental(
			f.keys[i], purpose, f.pin.Network,
			f.pin.Epoch, f.pin.Height, f.pin.Round, f.pin.Target,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	qc, err := BuildExperimentalPhaseCertificate(
		purpose, f.pin.Network, f.pin.Epoch,
		f.pin.Height, f.pin.Round, f.pin.Target,
		f.pin.RosterRoot, f.pin.Roster, votes,
	)
	if err != nil {
		if n < 3 {
			return nil // two-of-four cannot reach an authentic certificate
		}
		t.Fatal(err)
	}
	raw, err := qc.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestWANThreeOfFourOriginalSignerPinnedSessionReceipt(t *testing.T) {
	f := makeWANPolkaFixture(t)
	got, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, f.qcWire, f.receipt)
	if err != nil || got != sha256.Sum256(f.qcWire) {
		t.Fatal("genuine original-key three-of-four WAN PREVOTE receipt rejected", err)
	}
	// The signer indices are sorted canonically and all cryptographic work
	// uses the *independently pinned* roster, not the receipt's own public key.
	qc, err := ParseExperimentalPhaseCertificate(f.qcWire)
	if err != nil || len(qc.Signers) != 3 {
		t.Fatal("expected an authentic original three-signature polka", err)
	}
	four := fixtureWANPolka(t, f, PurposePrevote, 4)
	whole, err := ExperimentalWANPrevoteReceiptTarget(f.pin, four)
	if err != nil || whole == ([32]byte{}) {
		t.Fatal("valid four-of-four PREVOTE polka refused", err)
	}
	if bytes.Equal(f.qcWire, four) {
		t.Fatal("three-of-four and four-of-four polkas share canonical wire")
	}
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, four, f.receipt); err == nil {
		t.Fatal("valid receipt for three signatures replayed onto four-signature polka")
	}
}

func TestWANPolkaRejectsTwoOfFourAndWrongCryptographicPhase(t *testing.T) {
	f := makeWANPolkaFixture(t)
	qc, err := ParseExperimentalPhaseCertificate(f.qcWire)
	if err != nil {
		t.Fatal(err)
	}
	qc.Signers = qc.Signers[:2]
	two, err := qc.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExperimentalWANPrevoteReceiptTarget(f.pin, two); err == nil {
		t.Fatal("two of four original votes met >2/3 finality gate")
	}
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, two, f.receipt); err == nil {
		t.Fatal("under-quorum original signed votes accepted over WAN")
	}
	precommit := fixtureWANPolka(t, f, PurposePrecommit, 3)
	if _, err := ExperimentalWANPrevoteReceiptTarget(f.pin, precommit); err == nil {
		t.Fatal("PRECOMMIT signatures falsely promoted to PREVOTE QC")
	}
	changed := append([]byte(nil), f.qcWire...)
	changed[0] = 'Z'
	changed[1] = 'Q' // attempt a legacy certificate downgrade
	if _, err := ExperimentalWANPrevoteReceiptTarget(f.pin, changed); err == nil {
		t.Fatal("wrong wire magic accepted as genuine V3 PREVOTE QC")
	}
	changed = append([]byte(nil), f.qcWire...)
	changed = append(changed, 0) // exact framing rejects trailing bytes
	if _, err := ExperimentalWANPrevoteReceiptTarget(f.pin, changed); err == nil {
		t.Fatal("trailing bytes in remote certificate accepted")
	}
	changed = append([]byte(nil), f.qcWire...)
	changed[len(changed)-2] ^= 0x80
	if _, err := ExperimentalWANPrevoteReceiptTarget(f.pin, changed); err == nil {
		t.Fatal("tampered original member PREVOTE signature accepted")
	}
}

func TestWANReceiptRejectsUnpinnedAndAlternativeValidMLDSAKeys(t *testing.T) {
	f := makeWANPolkaFixture(t)
	target, err := ExperimentalWANPrevoteReceiptTarget(f.pin, f.qcWire)
	if err != nil {
		t.Fatal(err)
	}
	// Member key #1 is authentic and in the trusted roster, but is NOT
	// the original authorized connection sender key #0.
	rogue, err := SignExperimental(
		f.keys[1], PurposeWitness,
		f.pin.Network, f.pin.Epoch, f.pin.Height, 0, target,
	)
	if err != nil {
		t.Fatal(err)
	}
	rogueWire, err := rogue.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, f.qcWire, rogueWire); err == nil {
		t.Fatal("valid signed proof by wrong admitted member impersonated original GH sender")
	}
	roguePrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	rogue, err = SignExperimental(
		roguePrivate, PurposeWitness, f.pin.Network,
		f.pin.Epoch, f.pin.Height, 0, target,
	)
	if err != nil {
		t.Fatal(err)
	}
	rogueWire, err = rogue.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, f.qcWire, rogueWire); err == nil {
		t.Fatal("cryptographically valid untrusted key impersonated original GH signer")
	}
	changed := append([]byte(nil), f.receipt...)
	changed[len(changed)-3] ^= 0x01
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, f.qcWire, changed); err == nil {
		t.Fatal("modified original signature accepted")
	}
	changed = append([]byte(nil), f.receipt...)
	changed[4] = byte(PurposePrevote)
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, f.qcWire, changed); err == nil {
		t.Fatal("PREVOTE phase confused with channel-bound WITNESS")
	}
}

func TestWANReceiptBoundToExactInnerTLSExporterNonceNetworkRoundAndRoster(t *testing.T) {
	f := makeWANPolkaFixture(t)
	cases := map[string]func(*ExperimentalWANFourSignerPin){
		"wrong TLS exporter": func(p *ExperimentalWANFourSignerPin) {
			p.InnerExporter = sha256.Sum256([]byte("changed-outer-fly-proxy-exporter"))
		},
		"no TLS exporter": func(p *ExperimentalWANFourSignerPin) {
			p.InnerExporter = [32]byte{}
		},
		"changed challenge": func(p *ExperimentalWANFourSignerPin) {
			p.Challenge = sha256.Sum256([]byte("another-session-unpredictable-nonce"))
		},
		"zero challenge": func(p *ExperimentalWANFourSignerPin) {
			p.Challenge = [32]byte{}
		},
		"changed network": func(p *ExperimentalWANFourSignerPin) {
			p.Network = sha256.Sum256([]byte("another-network"))
		},
		"changed height": func(p *ExperimentalWANFourSignerPin) {
			p.Height++
		},
		"changed round": func(p *ExperimentalWANFourSignerPin) {
			p.Round++
		},
		"changed epoch": func(p *ExperimentalWANFourSignerPin) {
			p.Epoch++
		},
		"changed target": func(p *ExperimentalWANFourSignerPin) {
			p.Target = sha256.Sum256([]byte("another-candidate"))
		},
		"wrong independently pinned roster": func(p *ExperimentalWANFourSignerPin) {
			p.RosterRoot = sha256.Sum256([]byte("forged-roster-root"))
		},
		"unrecognized transport sender": func(p *ExperimentalWANFourSignerPin) {
			private, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			p.TransportSigner = private.PublicKey().Bytes()
		},
		"not four independently pinned signers": func(p *ExperimentalWANFourSignerPin) {
			p.Roster = p.Roster[:3]
		},
		"weighted peer-coordinator-created committee": func(p *ExperimentalWANFourSignerPin) {
			p.Roster = append([]Validator(nil), p.Roster...)
			p.Roster[0].Power = 100
		},
		"duplicated validator public key": func(p *ExperimentalWANFourSignerPin) {
			p.Roster = append([]Validator(nil), p.Roster...)
			p.Roster[1].PublicKey = p.Roster[0].PublicKey
		},
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			testPin := f.pin
			modify(&testPin)
			if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(testPin, f.qcWire, f.receipt); err == nil {
				t.Fatal("untrusted WAN network, phase, authenticated roster or inner TLS context accepted")
			}
		})
	}
}

func TestWANPolkaRejectsOversizedUnboundedProofBeforeSignatureWork(t *testing.T) {
	f := makeWANPolkaFixture(t)
	larger := make([]byte, maxExperimentalWANPolkaBytes+1)
	copy(larger, f.qcWire)
	if _, err := ExperimentalWANPrevoteReceiptTarget(f.pin, larger); err == nil {
		t.Fatal("oversized remote WAN proof accepted")
	}
	if _, err := VerifyPinnedExperimentalWANPrevoteReceipt(f.pin, f.qcWire, f.receipt[:len(f.receipt)-1]); err == nil {
		t.Fatal("truncated original signed channel receipt accepted")
	}
}
