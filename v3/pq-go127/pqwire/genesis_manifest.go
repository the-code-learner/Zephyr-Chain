package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sort"
)

var ErrExperimentalGenesis = errors.New("invalid or unpinned experimental post-quantum genesis authority")

const (
	// A four-person minimum prevents a single or two-key fixture from being
	// mistaken for an independently authorized production genesis.
	MinExperimentalGenesisAuthorities        = 4
	MaxExperimentalGenesisAuthorities        = 16
	ExperimentalGenesisManifestWireSize      = 4 + 1 + 7*32
	experimentalGenesisCertificateHeaderSize = 4 + ExperimentalGenesisManifestWireSize + 2
	MaxExperimentalGenesisCertificateBytes   = experimentalGenesisCertificateHeaderSize +
		MaxExperimentalGenesisAuthorities*(2+SignatureSize)
	experimentalGenesisManifestDomain = "zephyr/v3/experimental/genesis-manifest/1"
	experimentalGenesisCouncilDomain  = "zephyr/v3/experimental/genesis-council/1"
	experimentalGenesisApprovalDomain = "zephyr/v3/experimental/genesis-approval/1"
	experimentalGenesisBlockDomain    = "zephyr/v3/experimental/genesis-block/1"
)

var (
	experimentalGenesisManifestMagic    = [4]byte{'Z', 'G', 'M', '3'}
	experimentalGenesisCertificateMagic = [4]byte{'Z', 'G', 'C', '3'}
)

// ExperimentalGenesisManifest commits to the ENTIRE effective genesis state
// through independently recomputed canonical account and validator roots.
// Height=0, epoch=0, version=3 and ML-DSA-65 suite=1 are fixed; there is
// NO classical-signature compatibility or automatic algorithm downgrade.
// A release digest is an assertion, not a reproducible build attestation.
type ExperimentalGenesisManifest struct {
	ChainID              [32]byte
	Network              [32]byte
	AccountRoot          [32]byte
	ValidatorRoot        [32]byte
	AuthorityCouncilRoot [32]byte
	ReleaseDigest        [32]byte
	ProtocolPolicyDigest [32]byte
}

func (m ExperimentalGenesisManifest) valid() bool {
	return m.ChainID != ([32]byte{}) && m.Network != ([32]byte{}) &&
		m.ChainID != m.Network && m.AccountRoot != ([32]byte{}) &&
		m.ValidatorRoot != ([32]byte{}) && m.AuthorityCouncilRoot != ([32]byte{}) &&
		m.ReleaseDigest != ([32]byte{}) && m.ProtocolPolicyDigest != ([32]byte{})
}

// MarshalBinary produces a fixed 229-byte manifest; empty/unknown values
// are rejected, and the suite/version are not peer-negotiable.
func (m ExperimentalGenesisManifest) MarshalBinary() ([]byte, error) {
	if !m.valid() {
		return nil, ErrExperimentalGenesis
	}
	out := make([]byte, 0, ExperimentalGenesisManifestWireSize)
	out = append(out, experimentalGenesisManifestMagic[:]...)
	out = append(out, 1) // Only explicitly approved experimental ML-DSA-65 suite.
	for _, field := range [][32]byte{
		m.ChainID, m.Network, m.AccountRoot, m.ValidatorRoot,
		m.AuthorityCouncilRoot, m.ReleaseDigest, m.ProtocolPolicyDigest,
	} {
		out = append(out, field[:]...)
	}
	return out, nil
}

func ParseExperimentalGenesisManifest(raw []byte) (ExperimentalGenesisManifest, error) {
	if len(raw) != ExperimentalGenesisManifestWireSize ||
		!bytes.Equal(raw[:4], experimentalGenesisManifestMagic[:]) ||
		raw[4] != 1 {
		return ExperimentalGenesisManifest{}, ErrExperimentalGenesis
	}
	m := ExperimentalGenesisManifest{}
	fields := []*[32]byte{
		&m.ChainID, &m.Network, &m.AccountRoot, &m.ValidatorRoot,
		&m.AuthorityCouncilRoot, &m.ReleaseDigest, &m.ProtocolPolicyDigest,
	}
	for i, field := range fields {
		copy(field[:], raw[5+i*32:5+(i+1)*32])
	}
	if !m.valid() {
		return ExperimentalGenesisManifest{}, ErrExperimentalGenesis
	}
	return m, nil
}

func (m ExperimentalGenesisManifest) Commitment() ([32]byte, error) {
	raw, err := m.MarshalBinary()
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(experimentalGenesisManifestDomain))
	h.Write([]byte{0})
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ExperimentalGenesisCouncilRoot accepts only a strictly sorted,
// duplicate-free, bounded, FIPS204 ML-DSA-65 public-key council.
// Different signers must be genuine different KEY BYTES; this does NOT
// establish separately controlled people, devices or HSM custody.
func ExperimentalGenesisCouncilRoot(network [32]byte, council [][]byte) ([32]byte, error) {
	if network == ([32]byte{}) || len(council) < MinExperimentalGenesisAuthorities ||
		len(council) > MaxExperimentalGenesisAuthorities {
		return [32]byte{}, ErrExperimentalGenesis
	}
	h := sha256.New()
	h.Write([]byte(experimentalGenesisCouncilDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var count [2]byte
	binary.BigEndian.PutUint16(count[:], uint16(len(council)))
	h.Write(count[:])
	for i, key := range council {
		if len(key) != PublicKeySize || (i > 0 && bytes.Compare(council[i-1], key) >= 0) {
			return [32]byte{}, ErrExperimentalGenesis
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key); err != nil {
			return [32]byte{}, ErrExperimentalGenesis
		}
		h.Write(key)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// NewExperimentalGenesisManifest creates a source-level candidate from a
// complete pre-provisioned account state, signed-validator roster and
// canonical council. It does NOT provision a real public genesis.
func NewExperimentalGenesisManifest(
	chainID, network, releaseDigest, protocolPolicyDigest [32]byte,
	accounts []ExperimentalAccount, validators []Validator, council [][]byte,
) (ExperimentalGenesisManifest, error) {
	accountRoot, e1 := ExperimentalAccountsRoot(network, accounts)
	validatorRoot, e2 := RosterCommitment(network, 0, validators)
	councilRoot, e3 := ExperimentalGenesisCouncilRoot(network, council)
	if e1 != nil || e2 != nil || e3 != nil {
		return ExperimentalGenesisManifest{}, ErrExperimentalGenesis
	}
	m := ExperimentalGenesisManifest{
		ChainID: chainID, Network: network, AccountRoot: accountRoot,
		ValidatorRoot: validatorRoot, AuthorityCouncilRoot: councilRoot,
		ReleaseDigest: releaseDigest, ProtocolPolicyDigest: protocolPolicyDigest,
	}
	if !m.valid() {
		return ExperimentalGenesisManifest{}, ErrExperimentalGenesis
	}
	return m, nil
}

// Each authorization signs the WHOLE manifest commitment and its canonical
// authority-index position under a separate FIPS204 context.
type ExperimentalGenesisApproval struct {
	Index     uint16
	Signature []byte
}

type ExperimentalGenesisCertificate struct {
	Manifest  ExperimentalGenesisManifest
	Approvals []ExperimentalGenesisApproval
}

func experimentalGenesisApprovalDigest(manifestHash [32]byte, index uint16) [32]byte {
	h := sha256.New()
	h.Write([]byte(experimentalGenesisApprovalDomain))
	h.Write([]byte{0})
	h.Write(manifestHash[:])
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], index)
	h.Write(n[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func SignExperimentalGenesisApproval(
	key *mldsa.PrivateKey, manifest ExperimentalGenesisManifest, index uint16,
) (ExperimentalGenesisApproval, error) {
	if key == nil || index >= MaxExperimentalGenesisAuthorities {
		return ExperimentalGenesisApproval{}, ErrExperimentalGenesis
	}
	commitment, err := manifest.Commitment()
	if err != nil {
		return ExperimentalGenesisApproval{}, ErrExperimentalGenesis
	}
	message := experimentalGenesisApprovalDigest(commitment, index)
	sig, err := key.Sign(nil, message[:], &mldsa.Options{Context: experimentalGenesisApprovalDomain})
	if err != nil || len(sig) != SignatureSize {
		return ExperimentalGenesisApproval{}, ErrExperimentalGenesis
	}
	return ExperimentalGenesisApproval{Index: index, Signature: sig}, nil
}

func (c ExperimentalGenesisCertificate) validShape() bool {
	if !c.Manifest.valid() || len(c.Approvals) == 0 ||
		len(c.Approvals) > MaxExperimentalGenesisAuthorities {
		return false
	}
	for i, a := range c.Approvals {
		if a.Index >= MaxExperimentalGenesisAuthorities ||
			len(a.Signature) != SignatureSize ||
			(i > 0 && a.Index <= c.Approvals[i-1].Index) {
			return false
		}
	}
	return true
}

// ZGC3 is strictly bounded and indexed: parsing does not verify signature
// authenticity or authorization, and no authority keys are self-advertised.
func (c ExperimentalGenesisCertificate) MarshalBinary() ([]byte, error) {
	if !c.validShape() {
		return nil, ErrExperimentalGenesis
	}
	manifest, err := c.Manifest.MarshalBinary()
	if err != nil {
		return nil, ErrExperimentalGenesis
	}
	out := make([]byte, 0, experimentalGenesisCertificateHeaderSize+len(c.Approvals)*(2+SignatureSize))
	out = append(out, experimentalGenesisCertificateMagic[:]...)
	out = append(out, manifest...)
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

func ParseExperimentalGenesisCertificate(raw []byte) (ExperimentalGenesisCertificate, error) {
	if len(raw) < experimentalGenesisCertificateHeaderSize ||
		len(raw) > MaxExperimentalGenesisCertificateBytes ||
		!bytes.Equal(raw[:4], experimentalGenesisCertificateMagic[:]) {
		return ExperimentalGenesisCertificate{}, ErrExperimentalGenesis
	}
	manifest, err := ParseExperimentalGenesisManifest(raw[4 : 4+ExperimentalGenesisManifestWireSize])
	if err != nil {
		return ExperimentalGenesisCertificate{}, ErrExperimentalGenesis
	}
	count := int(binary.BigEndian.Uint16(raw[4+ExperimentalGenesisManifestWireSize : experimentalGenesisCertificateHeaderSize]))
	if count == 0 || count > MaxExperimentalGenesisAuthorities ||
		len(raw) != experimentalGenesisCertificateHeaderSize+count*(2+SignatureSize) {
		return ExperimentalGenesisCertificate{}, ErrExperimentalGenesis
	}
	c := ExperimentalGenesisCertificate{Manifest: manifest, Approvals: make([]ExperimentalGenesisApproval, count)}
	offset := experimentalGenesisCertificateHeaderSize
	for i := range c.Approvals {
		c.Approvals[i].Index = binary.BigEndian.Uint16(raw[offset : offset+2])
		c.Approvals[i].Signature = append([]byte(nil), raw[offset+2:offset+2+SignatureSize]...)
		offset += 2 + SignatureSize
	}
	if !c.validShape() {
		return ExperimentalGenesisCertificate{}, ErrExperimentalGenesis
	}
	return c, nil
}

// ExperimentalGenesisPin MUST be supplied from an independent, authenticated
// and rollback-resistant source. A pin copied from an untrusted peer's
// manifest/council IS NOT an independent trust root.
type ExperimentalGenesisPin struct {
	ChainID              [32]byte
	Network              [32]byte
	ManifestCommitment   [32]byte
	AuthorityCouncilRoot [32]byte
	ReleaseDigest        [32]byte
	ProtocolPolicyDigest [32]byte
}

// VerifyPinnedExperimentalGenesis requires >2/3 DISTINCT, real ML-DSA
// authority signatures over the same exactly pinned genesis manifest.
// It never mistakes a QC from the validator committee for a genesis
// authority, nor accepts council keys from the untrusted proof itself.
//
// Returned height-zero checkpoint is merely an authenticated genesis
// TRUST PRECONDITION. It does not prove network BFT finality or operator
// independence, prove source/binary reproducibility, or enforce an
// external monotonic checkpoint floor.
func VerifyPinnedExperimentalGenesis(
	cert ExperimentalGenesisCertificate, pin ExperimentalGenesisPin,
	council [][]byte, validators []Validator, accounts []ExperimentalAccount,
) (ExperimentalCheckpoint, [32]byte, error) {
	fail := func() (ExperimentalCheckpoint, [32]byte, error) {
		return ExperimentalCheckpoint{}, [32]byte{}, ErrExperimentalGenesis
	}
	m := cert.Manifest
	if !cert.validShape() ||
		pin.ChainID == ([32]byte{}) || pin.Network == ([32]byte{}) ||
		pin.ManifestCommitment == ([32]byte{}) ||
		pin.AuthorityCouncilRoot == ([32]byte{}) ||
		pin.ChainID != m.ChainID || pin.Network != m.Network ||
		pin.AuthorityCouncilRoot != m.AuthorityCouncilRoot ||
		pin.ReleaseDigest != m.ReleaseDigest ||
		pin.ProtocolPolicyDigest != m.ProtocolPolicyDigest ||
		len(council) < MinExperimentalGenesisAuthorities ||
		len(council) > MaxExperimentalGenesisAuthorities ||
		len(validators) == 0 || len(validators) > MaxQuorumValidators ||
		len(accounts) == 0 || len(accounts) > MaxExperimentalAccounts {
		return fail()
	}
	digest, err := m.Commitment()
	if err != nil || subtle.ConstantTimeCompare(digest[:], pin.ManifestCommitment[:]) != 1 {
		return fail()
	}
	councilRoot, err := ExperimentalGenesisCouncilRoot(m.Network, council)
	if err != nil || councilRoot != m.AuthorityCouncilRoot {
		return fail()
	}
	accountRoot, err := ExperimentalAccountsRoot(m.Network, accounts)
	if err != nil || accountRoot != m.AccountRoot {
		return fail()
	}
	validatorRoot, err := RosterCommitment(m.Network, 0, validators)
	if err != nil || validatorRoot != m.ValidatorRoot {
		return fail()
	}
	// Authority keys must never be reused as signing keys for wallets or
	// consensus. Byte-level separation is NOT independently owned custody.
	for _, key := range council {
		for _, v := range validators {
			if bytes.Equal(key, v.PublicKey) {
				return fail()
			}
		}
		for _, a := range accounts {
			if bytes.Equal(key, a.PublicKey) {
				return fail()
			}
		}
	}
	// Exactly floor(2N/3)+1 approvals from the configured 4..16-person
	// authority roster, no weights or untrusted threshold negotiation.
	needed := len(council) - (len(council)-1)/3
	if len(cert.Approvals) < needed {
		return fail()
	}
	for _, approval := range cert.Approvals {
		if int(approval.Index) >= len(council) {
			return fail()
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), council[approval.Index])
		if err != nil {
			return fail()
		}
		target := experimentalGenesisApprovalDigest(digest, approval.Index)
		if mldsa.Verify(pub, target[:], approval.Signature, &mldsa.Options{Context: experimentalGenesisApprovalDomain}) != nil {
			return fail()
		}
	}
	// A genesis hash is domain-separated from the manifest digest and all
	// ordinary candidate-block/header hashes. Epoch and height are zero.
	h := sha256.New()
	h.Write([]byte(experimentalGenesisBlockDomain))
	h.Write([]byte{0})
	h.Write(digest[:])
	var genesisHash [32]byte
	copy(genesisHash[:], h.Sum(nil))
	return ExperimentalCheckpoint{
		Network: m.Network, Height: 0, BlockHash: genesisHash,
		ActiveEpoch: 0, ActiveRosterRoot: m.ValidatorRoot,
	}, m.AccountRoot, nil
}

// SortExperimentalGenesisApprovals sorts offline source fixtures only;
// real verification still rejects duplicate indices and bad signatures.
func SortExperimentalGenesisApprovals(a []ExperimentalGenesisApproval) {
	sort.Slice(a, func(i, j int) bool { return a[i].Index < a[j].Index })
}
