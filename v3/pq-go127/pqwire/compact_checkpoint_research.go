package pqwire

import (
	"crypto/sha256"
	"encoding/binary"
)

// ExperimentalCompactCheckpoint is a research-only descriptor of a
// DERIVED compact snapshot at an exact independently pinned V3 checkpoint.
// It does not replace the StateRoot in any signed header. Its commitment
// must be authenticated separately before a compact client can use it.
type ExperimentalCompactCheckpoint struct {
	GenesisPin      ExperimentalGenesisPin
	Tip             ExperimentalCheckpoint
	LinearStateRoot [32]byte
	CompactRoot     [32]byte
	AccountCount    uint16
}

const compactCheckpointDomain = "zephyr/v3/research/derived-compact-checkpoint/1"

// Commitment binds the complete genesis trust policy, exact active
// committee/checkpoint, existing executed linear root and derived root.
// No JSON encoding, implicit version or peer-selected trust is involved.
func (d ExperimentalCompactCheckpoint) Commitment() ([32]byte, error) {
	p, tip := d.GenesisPin, d.Tip
	if p.ChainID == ([32]byte{}) || p.Network == ([32]byte{}) ||
		p.ManifestCommitment == ([32]byte{}) || p.AuthorityCouncilRoot == ([32]byte{}) ||
		p.ReleaseDigest == ([32]byte{}) || p.ProtocolPolicyDigest == ([32]byte{}) ||
		tip.Network != p.Network || tip.Height == 0 ||
		tip.BlockHash == ([32]byte{}) || tip.ActiveRosterRoot == ([32]byte{}) ||
		d.LinearStateRoot == ([32]byte{}) || d.CompactRoot == ([32]byte{}) ||
		d.LinearStateRoot == d.CompactRoot ||
		d.AccountCount == 0 || int(d.AccountCount) > MaxExperimentalAccounts {
		return [32]byte{}, ErrExperimentalV3Only
	}
	h := sha256.New()
	h.Write([]byte(compactCheckpointDomain))
	h.Write([]byte{0})
	for _, digest := range [][32]byte{
		p.ChainID, p.Network, p.ManifestCommitment, p.AuthorityCouncilRoot,
		p.ReleaseDigest, p.ProtocolPolicyDigest, tip.Network, tip.BlockHash,
		tip.ActiveRosterRoot, d.LinearStateRoot, d.CompactRoot,
	} {
		h.Write(digest[:])
	}
	var frame [18]byte
	binary.BigEndian.PutUint64(frame[:8], tip.Height)
	binary.BigEndian.PutUint64(frame[8:16], tip.ActiveEpoch)
	binary.BigEndian.PutUint16(frame[16:], d.AccountCount)
	h.Write(frame[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// DerivePinnedExperimentalV3OnlyCompactAccount runs the full existing
// genesis-to-tip verifier first, then derives a compact root and inclusion
// path from the verified terminal accounts, never from a peer's alternate
// snapshot. Unknown accounts are refused (no absence proof).
// This is an offline exporter, NOT an independent authority signature.
func DerivePinnedExperimentalV3OnlyCompactAccount(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedTip ExperimentalCheckpoint,
	expectedTipStateRoot [32]byte,
	key []byte,
) (ExperimentalCompactCheckpoint, ExperimentalCompactAccountProof, error) {
	fail := func() (ExperimentalCompactCheckpoint, ExperimentalCompactAccountProof, error) {
		return ExperimentalCompactCheckpoint{}, ExperimentalCompactAccountProof{}, ErrExperimentalV3Only
	}
	if len(key) != PublicKeySize {
		return fail()
	}
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedTip, expectedTipStateRoot,
	)
	if err != nil {
		return fail()
	}
	root, err := ExperimentalCompactAccountsRoot(pin.Network, accounts)
	if err != nil {
		return fail()
	}
	proof, err := BuildExperimentalCompactAccountProof(pin.Network, accounts, key)
	if err != nil {
		return fail()
	}
	d := ExperimentalCompactCheckpoint{
		GenesisPin:      pin,
		Tip:             expectedTip,
		LinearStateRoot: expectedTipStateRoot,
		CompactRoot:     root,
		AccountCount:    uint16(len(accounts)),
	}
	if _, err := d.Commitment(); err != nil {
		return fail()
	}
	if _, err := VerifyPinnedExperimentalCompactAccountProof(pin.Network, root, key, proof); err != nil {
		return fail()
	}
	return d, proof, nil
}

// VerifyPinnedExperimentalV3OnlyCompactAccount is the bounded compact
// reader. ALL expected inputs must be independently authenticated,
// including the derived descriptor commitment; the original V3 linear
// root alone cannot establish the new root. This API cannot authenticate
// its own pin, establish freshness or authorize a different checkpoint.
func VerifyPinnedExperimentalV3OnlyCompactAccount(
	expectedPin ExperimentalGenesisPin,
	expectedTip ExperimentalCheckpoint,
	expectedLinearRoot, expectedDescriptorCommitment [32]byte,
	d ExperimentalCompactCheckpoint,
	key []byte,
	proof ExperimentalCompactAccountProof,
) (ExperimentalVerifiedAccount, error) {
	fail := func() (ExperimentalVerifiedAccount, error) {
		return ExperimentalVerifiedAccount{}, ErrExperimentalV3Only
	}
	if expectedDescriptorCommitment == ([32]byte{}) ||
		d.GenesisPin != expectedPin || d.Tip != expectedTip ||
		d.LinearStateRoot != expectedLinearRoot || proof.Count != d.AccountCount {
		return fail()
	}
	digest, err := d.Commitment()
	if err != nil || digest != expectedDescriptorCommitment {
		return fail()
	}
	account, err := VerifyPinnedExperimentalCompactAccountProof(
		expectedTip.Network, d.CompactRoot, key, proof,
	)
	if err != nil {
		return fail()
	}
	return account, nil
}
