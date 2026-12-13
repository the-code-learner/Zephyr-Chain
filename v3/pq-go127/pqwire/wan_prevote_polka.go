package pqwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// ErrExperimentalWANPolka indicates that a remote PREVOTE polka or its
// authenticated channel-bound origin fails an independently pinned lab check.
var ErrExperimentalWANPolka = errors.New("untrusted V3 WAN PREVOTE polka or channel-bound signer")

const (
	experimentalWANPolkaReceiptDomain = "zephyr/v3/wan/prevote-qc-receipt/1"
	// Four equally weighted source-only signers are a test boundary, not a
	// production validator limit or evidence of independently operated hosts.
	ExperimentalWANFourSignerCount = 4
	maxExperimentalWANPolkaBytes   = phaseCertificateHeaderSize + ExperimentalWANFourSignerCount*certificateEntrySize
)

// ExperimentalWANFourSignerPin is a SOURCE-ONLY transport validation input.
// Its Network, RosterRoot, Roster, Target and TransportSigner MUST come
// from independent authenticated local trust state: NEVER from the inbound
// peer, signed receipt, certificate or public GitHub artifact alone.
//
// The four test signers all have equal voting power 1, so genuine three-of-
// four ML-DSA PREVOTEs are necessary. Exporter is the exact current INNER
// TLS1.3/X25519MLKEM768 channel exporter, never Fly Proxy's outer exporter.
// Challenge is an independently issued single-session unpredictable nonce.
//
// This is not a trusted genesis, a consensus runtime, signed candidate
// execution, persistent signer custody, a durable replay journal or GO.
type ExperimentalWANFourSignerPin struct {
	Network         [32]byte
	Epoch           uint64
	Height          uint64
	Round           uint64
	Target          [32]byte
	RosterRoot      [32]byte
	Roster          []Validator
	TransportSigner []byte
	InnerExporter   [32]byte
	Challenge       [32]byte
}

func (p ExperimentalWANFourSignerPin) validate() error {
	if p.Network == ([32]byte{}) || p.Height == 0 ||
		p.Target == ([32]byte{}) || p.RosterRoot == ([32]byte{}) ||
		p.InnerExporter == ([32]byte{}) || p.Challenge == ([32]byte{}) ||
		len(p.Roster) != ExperimentalWANFourSignerCount ||
		len(p.TransportSigner) != PublicKeySize {
		return ErrExperimentalWANPolka
	}
	senderIsMember := false
	for _, v := range p.Roster {
		if v.Power != 1 || len(v.PublicKey) != PublicKeySize {
			return ErrExperimentalWANPolka
		}
		if bytes.Equal(p.TransportSigner, v.PublicKey) {
			senderIsMember = true
		}
	}
	if !senderIsMember {
		return ErrExperimentalWANPolka
	}
	root, err := RosterCommitment(p.Network, p.Epoch, p.Roster)
	if err != nil || root != p.RosterRoot {
		return ErrExperimentalWANPolka
	}
	return nil
}

// verifyPolka rejects peer-invented members, two-of-four votes, a PRECOMMIT
// substituted for PREVOTE, replay in another height/round/target or noncanonical
// wire framing BEFORE any requested remote phase admission is considered.
func (p ExperimentalWANFourSignerPin) verifyPolka(raw []byte) error {
	if p.validate() != nil ||
		len(raw) < phaseCertificateHeaderSize+3*certificateEntrySize ||
		len(raw) > maxExperimentalWANPolkaBytes {
		return ErrExperimentalWANPolka
	}
	qc, err := ParseExperimentalPhaseCertificate(raw)
	if err != nil || len(qc.Signers) < 3 || len(qc.Signers) > 4 {
		return ErrExperimentalWANPolka
	}
	if VerifyPinnedExperimentalPhaseCertificate(
		qc, PurposePrevote, p.Network, p.Epoch, p.Height, p.Round,
		p.Target, p.RosterRoot, p.Roster,
	) != nil {
		return ErrExperimentalWANPolka
	}
	return nil
}

// ExperimentalWANPrevoteReceiptTarget verifies a real three-of-four signed
// PREVOTE polka and returns a domain-separated digest of the *whole canonical
// certificate* plus exact inner TLS exporter and fresh challenge. The digest
// is used as the PurposeWitness target, not as PRECOMMIT authorization.
//
// The verifier must independently authenticate its pins. This helper does
// NOT create/mint any vote and cannot authorize consensus finality.
func ExperimentalWANPrevoteReceiptTarget(
	p ExperimentalWANFourSignerPin, qcWire []byte,
) ([32]byte, error) {
	if p.verifyPolka(qcWire) != nil {
		return [32]byte{}, ErrExperimentalWANPolka
	}
	h := sha256.New()
	h.Write([]byte(experimentalWANPolkaReceiptDomain))
	h.Write([]byte{0})
	h.Write(p.Network[:])
	var number [8]byte
	for _, n := range []uint64{p.Epoch, p.Height, p.Round} {
		binary.BigEndian.PutUint64(number[:], n)
		h.Write(number[:])
	}
	h.Write(p.Target[:])
	h.Write(p.RosterRoot[:])
	h.Write(p.InnerExporter[:])
	h.Write(p.Challenge[:])
	h.Write(p.TransportSigner)
	h.Write(qcWire)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// VerifyPinnedExperimentalWANPrevoteReceipt proves two things separately:
// 1) exact independently pinned 3-of-4 ML-DSA PREVOTE QC, and
// 2) the independently enrolled GH transport signer acknowledged this exact
// QC on this exact inner hybrid TLS session and challenge.
//
// A signature verified against a self-declared key is NOT authentication.
// The signed witness may be generated only by the actual private signer;
// no coordinator, relay or verifier is authorized to impersonate it.
// The result is a strictly necessary precommit/polka handoff CHECK, not
// evidence that any actual PRECOMMIT was cast or a block finalized.
func VerifyPinnedExperimentalWANPrevoteReceipt(
	p ExperimentalWANFourSignerPin, qcWire, receiptWire []byte,
) ([32]byte, error) {
	if len(receiptWire) != WireSize {
		return [32]byte{}, ErrExperimentalWANPolka
	}
	expected, err := ExperimentalWANPrevoteReceiptTarget(p, qcWire)
	if err != nil {
		return [32]byte{}, ErrExperimentalWANPolka
	}
	witness, err := ParseBinary(receiptWire)
	if err != nil ||
		witness.Purpose != PurposeWitness ||
		witness.Network != p.Network ||
		witness.Epoch != p.Epoch ||
		witness.Height != p.Height ||
		witness.Round != 0 ||
		witness.Target != expected ||
		!bytes.Equal(witness.PublicKey, p.TransportSigner) ||
		witness.VerifyCryptographic(p.Network, p.Epoch, PurposeWitness) != nil {
		return [32]byte{}, ErrExperimentalWANPolka
	}
	return sha256.Sum256(qcWire), nil
}
