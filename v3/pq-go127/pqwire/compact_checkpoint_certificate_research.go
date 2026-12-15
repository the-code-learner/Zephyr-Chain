package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
)

// Research-only ZCT3 threshold approval. This is a separate purpose from
// genesis, validator votes and ZTA3 anchors. The caller must explicitly
// authorize the genesis council for this additional research role; no
// existing production trust policy or signed block header is changed.
const (
	compactApprovalDomain                = "zephyr/v3/research/compact-checkpoint-approval/1"
	compactCertificateHeaderSize         = 4 + 1 + 32 + 2
	MaxCompactCheckpointCertificateBytes = compactCertificateHeaderSize +
		MaxExperimentalGenesisAuthorities*(2+SignatureSize)
)

var compactCertificateMagic = [4]byte{'Z', 'C', 'T', '3'}

type ExperimentalCompactCheckpointApproval struct {
	Index     uint16
	Signature []byte
}

type ExperimentalCompactCheckpointCertificate struct {
	DescriptorCommitment [32]byte
	Approvals            []ExperimentalCompactCheckpointApproval
}

func compactApprovalDigest(commitment [32]byte, index uint16) [32]byte {
	h := sha256.New()
	h.Write([]byte(compactApprovalDomain))
	h.Write([]byte{0})
	h.Write(commitment[:])
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], index)
	h.Write(n[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignPinnedExperimentalCompactCheckpointApproval requires full verified
// history and independently authenticated original genesis and terminal
// pins for EVERY authority. The descriptor must match the executed
// accounts, not an arbitrary message or peer-provided root. The private
// key must belong to the independently pinned council at its exact index.
// This offline primitive is not a signing service or antirollback store.
func SignPinnedExperimentalCompactCheckpointApproval(
	key *mldsa.PrivateKey, index uint16,
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedLinearRoot [32]byte,
	d ExperimentalCompactCheckpoint,
) (ExperimentalCompactCheckpointApproval, error) {
	fail := func() (ExperimentalCompactCheckpointApproval, error) {
		return ExperimentalCompactCheckpointApproval{}, ErrExperimentalV3Only
	}
	if key == nil || len(council) < MinExperimentalGenesisAuthorities ||
		len(council) > MaxExperimentalGenesisAuthorities ||
		int(index) >= len(council) ||
		!bytes.Equal(key.PublicKey().Bytes(), council[index]) ||
		d.GenesisPin != pin || d.Tip != expectedTip ||
		d.LinearStateRoot != expectedLinearRoot {
		return fail()
	}
	digest, err := d.Commitment()
	if err != nil {
		return fail()
	}
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedLinearRoot,
	)
	if err != nil || len(accounts) != int(d.AccountCount) {
		return fail()
	}
	root, err := ExperimentalCompactAccountsRoot(pin.Network, accounts)
	if err != nil || root != d.CompactRoot {
		return fail()
	}
	target := compactApprovalDigest(digest, index)
	sig, err := key.Sign(nil, target[:], &mldsa.Options{Context: compactApprovalDomain})
	if err != nil || len(sig) != SignatureSize {
		return fail()
	}
	return ExperimentalCompactCheckpointApproval{Index: index, Signature: sig}, nil
}

func (c ExperimentalCompactCheckpointCertificate) validShape() bool {
	if c.DescriptorCommitment == ([32]byte{}) || len(c.Approvals) == 0 ||
		len(c.Approvals) > MaxExperimentalGenesisAuthorities {
		return false
	}
	for i, a := range c.Approvals {
		if a.Index >= MaxExperimentalGenesisAuthorities || len(a.Signature) != SignatureSize ||
			(i > 0 && a.Index <= c.Approvals[i-1].Index) {
			return false
		}
	}
	return true
}

// ZCT3 is canonical and bounded. No authority keys or trust pins are
// embedded; verification requires a separately authenticated council.
// Parsing alone does not establish a threshold or signature validity.
func (c ExperimentalCompactCheckpointCertificate) MarshalBinary() ([]byte, error) {
	if !c.validShape() {
		return nil, ErrExperimentalV3Only
	}
	out := make([]byte, 0, compactCertificateHeaderSize+len(c.Approvals)*(2+SignatureSize))
	out = append(out, compactCertificateMagic[:]...)
	out = append(out, 1)
	out = append(out, c.DescriptorCommitment[:]...)
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(c.Approvals)))
	out = append(out, n[:]...)
	for _, approval := range c.Approvals {
		binary.BigEndian.PutUint16(n[:], approval.Index)
		out = append(out, n[:]...)
		out = append(out, approval.Signature...)
	}
	return out, nil
}

func ParseExperimentalCompactCheckpointCertificate(raw []byte) (ExperimentalCompactCheckpointCertificate, error) {
	fail := func() (ExperimentalCompactCheckpointCertificate, error) {
		return ExperimentalCompactCheckpointCertificate{}, ErrExperimentalV3Only
	}
	if len(raw) < compactCertificateHeaderSize ||
		len(raw) > MaxCompactCheckpointCertificateBytes ||
		!bytes.Equal(raw[:4], compactCertificateMagic[:]) || raw[4] != 1 {
		return fail()
	}
	count := int(binary.BigEndian.Uint16(raw[37:39]))
	if count == 0 || count > MaxExperimentalGenesisAuthorities ||
		len(raw) != compactCertificateHeaderSize+count*(2+SignatureSize) {
		return fail()
	}
	var c ExperimentalCompactCheckpointCertificate
	copy(c.DescriptorCommitment[:], raw[5:37])
	c.Approvals = make([]ExperimentalCompactCheckpointApproval, count)
	offset := compactCertificateHeaderSize
	for i := range c.Approvals {
		c.Approvals[i].Index = binary.BigEndian.Uint16(raw[offset : offset+2])
		c.Approvals[i].Signature = append([]byte(nil), raw[offset+2:offset+2+SignatureSize]...)
		offset += 2 + SignatureSize
	}
	if !c.validShape() {
		return fail()
	}
	return c, nil
}

// VerifyPinnedExperimentalCompactCheckpointCertificate requires the
// exact independently authenticated genesis policy, current checkpoint,
// linear state root AND descriptor commitment, with >2/3 distinct
// approvals from its exact pinned council. There is no self-pin or
// alternative authority fallback. Pin freshness and revocation remain
// external obligations; approval does not prove live BFT finality.
func VerifyPinnedExperimentalCompactCheckpointCertificate(
	expectedPin ExperimentalGenesisPin,
	expectedTip ExperimentalCheckpoint,
	expectedLinearRoot, expectedDescriptorCommitment [32]byte,
	council [][]byte,
	d ExperimentalCompactCheckpoint,
	c ExperimentalCompactCheckpointCertificate,
) error {
	if !c.validShape() || expectedDescriptorCommitment == ([32]byte{}) ||
		c.DescriptorCommitment != expectedDescriptorCommitment ||
		d.GenesisPin != expectedPin || d.Tip != expectedTip ||
		d.LinearStateRoot != expectedLinearRoot {
		return ErrExperimentalV3Only
	}
	digest, err := d.Commitment()
	if err != nil || digest != expectedDescriptorCommitment {
		return ErrExperimentalV3Only
	}
	root, err := ExperimentalGenesisCouncilRoot(expectedPin.Network, council)
	if err != nil || root != expectedPin.AuthorityCouncilRoot ||
		len(c.Approvals) < len(council)-(len(council)-1)/3 {
		return ErrExperimentalV3Only
	}
	for _, a := range c.Approvals {
		if int(a.Index) >= len(council) {
			return ErrExperimentalV3Only
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), council[a.Index])
		if err != nil {
			return ErrExperimentalV3Only
		}
		target := compactApprovalDigest(digest, a.Index)
		if mldsa.Verify(pub, target[:], a.Signature, &mldsa.Options{Context: compactApprovalDomain}) != nil {
			return ErrExperimentalV3Only
		}
	}
	return nil
}

// VerifyPinnedExperimentalV3OnlyCertifiedCompactAccount verifies the
// threshold certificate before any balance is returned. The compact
// client does not need the historical blocks but MUST hold independent
// exact pins and explicitly authorize this new council role.
func VerifyPinnedExperimentalV3OnlyCertifiedCompactAccount(
	expectedPin ExperimentalGenesisPin,
	expectedTip ExperimentalCheckpoint,
	expectedLinearRoot, expectedDescriptorCommitment [32]byte,
	council [][]byte,
	d ExperimentalCompactCheckpoint,
	c ExperimentalCompactCheckpointCertificate,
	key []byte,
	proof ExperimentalCompactAccountProof,
) (ExperimentalVerifiedAccount, error) {
	if err := VerifyPinnedExperimentalCompactCheckpointCertificate(
		expectedPin, expectedTip, expectedLinearRoot, expectedDescriptorCommitment, council, d, c,
	); err != nil {
		return ExperimentalVerifiedAccount{}, err
	}
	return VerifyPinnedExperimentalV3OnlyCompactAccount(
		expectedPin, expectedTip, expectedLinearRoot, expectedDescriptorCommitment, d, key, proof,
	)
}
