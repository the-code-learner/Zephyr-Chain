package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
)

// Research-only continuity authorization is a DIFFERENT signature purpose
// from ZCT3 snapshot approval. A greater height alone is not ancestry.
// Both checkpoints must be independently pinned by the caller, including
// the previous locally retained descriptor. No production trust policy
// or signed V3 header is changed.
const compactContinuityDomain = "zephyr/v3/research/compact-checkpoint-continuity/1"

type ExperimentalCompactContinuityCertificate struct {
	PreviousCommitment [32]byte
	NextCommitment     [32]byte
	Approvals          []ExperimentalCompactCheckpointApproval
}

func compactContinuityDigest(previous, next [32]byte, index uint16) [32]byte {
	h := sha256.New()
	h.Write([]byte(compactContinuityDomain))
	h.Write([]byte{0})
	h.Write(previous[:])
	h.Write(next[:])
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], index)
	h.Write(n[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func compactContinuityShape(previous, next ExperimentalCompactCheckpoint) bool {
	return previous.GenesisPin == next.GenesisPin &&
		previous.Tip.Height < next.Tip.Height &&
		previous.Tip.ActiveEpoch <= next.Tip.ActiveEpoch &&
		previous.Tip.BlockHash != next.Tip.BlockHash &&
		previous.AccountCount == next.AccountCount &&
		next.Tip.Height <= MaxExperimentalChainBlocks
}

// SignPinnedExperimentalCompactContinuityApproval independently verifies
// the COMPLETE old and new bounded genesis-to-tip histories. The old
// history must be an exact prefix of the new one by committed block hash;
// both derived compact roots must match executed accounts. Separate old
// and new descriptor commitment pins and exact council identity are
// mandatory. No digest-only signing API or mutable signer state exists.
// The existing verifier deliberately refuses a terminal roster transition
// without the following height, so such checkpoints cannot be exported.
func SignPinnedExperimentalCompactContinuityApproval(
	key *mldsa.PrivateKey, index uint16,
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	previous, next ExperimentalCompactCheckpoint,
	expectedPrevious, expectedNext [32]byte,
) (ExperimentalCompactCheckpointApproval, error) {
	fail := func() (ExperimentalCompactCheckpointApproval, error) {
		return ExperimentalCompactCheckpointApproval{}, ErrExperimentalV3Only
	}
	if key == nil || len(council) < MinExperimentalGenesisAuthorities ||
		len(council) > MaxExperimentalGenesisAuthorities ||
		int(index) >= len(council) || !bytes.Equal(key.PublicKey().Bytes(), council[index]) ||
		previous.GenesisPin != pin || !compactContinuityShape(previous, next) ||
		len(blocks) == 0 || len(blocks) > MaxExperimentalChainBlocks ||
		next.Tip.Height != uint64(len(blocks)) || previous.Tip.Height == 0 ||
		expectedPrevious == ([32]byte{}) || expectedNext == ([32]byte{}) {
		return fail()
	}
	p, err := previous.Commitment()
	if err != nil || p != expectedPrevious {
		return fail()
	}
	n, err := next.Commitment()
	if err != nil || n != expectedNext {
		return fail()
	}
	// The same immutable block slice supplies both proofs; verify the
	// previous terminal hash and state against its precise prefix before
	// checking the full new history. No arbitrary signed higher fork.
	oldAccounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks[:int(previous.Tip.Height)], previous.Tip, previous.LinearStateRoot,
	)
	if err != nil || len(oldAccounts) != int(previous.AccountCount) {
		return fail()
	}
	oldRoot, err := ExperimentalCompactAccountsRoot(pin.Network, oldAccounts)
	if err != nil || oldRoot != previous.CompactRoot {
		return fail()
	}
	newAccounts, err := verifiedExperimentalV3OnlyAccounts(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, next.Tip, next.LinearStateRoot,
	)
	if err != nil || len(newAccounts) != int(next.AccountCount) {
		return fail()
	}
	newRoot, err := ExperimentalCompactAccountsRoot(pin.Network, newAccounts)
	if err != nil || newRoot != next.CompactRoot {
		return fail()
	}
	target := compactContinuityDigest(p, n, index)
	sig, err := key.Sign(nil, target[:], &mldsa.Options{Context: compactContinuityDomain})
	if err != nil || len(sig) != SignatureSize {
		return fail()
	}
	return ExperimentalCompactCheckpointApproval{Index: index, Signature: sig}, nil
}

// VerifyPinnedExperimentalCompactContinuity checks a separately authorized
// threshold of exact old-to-new attestations. It does NOT prove ancestry
// from headers on this compact reader: the independently configured
// council attests to having verified that ancestry. The caller must
// independently authenticate both descriptor pins and the genesis policy.
func VerifyPinnedExperimentalCompactContinuity(
	pin ExperimentalGenesisPin,
	council [][]byte,
	previous, next ExperimentalCompactCheckpoint,
	expectedPrevious, expectedNext [32]byte,
	c ExperimentalCompactContinuityCertificate,
) error {
	if previous.GenesisPin != pin || !compactContinuityShape(previous, next) ||
		expectedPrevious == ([32]byte{}) || expectedNext == ([32]byte{}) ||
		c.PreviousCommitment != expectedPrevious || c.NextCommitment != expectedNext {
		return ErrExperimentalV3Only
	}
	p, err := previous.Commitment()
	if err != nil || p != expectedPrevious {
		return ErrExperimentalV3Only
	}
	n, err := next.Commitment()
	if err != nil || n != expectedNext {
		return ErrExperimentalV3Only
	}
	// Reuse strict indexed signature shape, NOT snapshot signature
	// verification: the transition has its own FIPS204 context.
	shape := ExperimentalCompactCheckpointCertificate{
		DescriptorCommitment: n, Approvals: c.Approvals,
	}
	if !shape.validShape() {
		return ErrExperimentalV3Only
	}
	root, err := ExperimentalGenesisCouncilRoot(pin.Network, council)
	if err != nil || root != pin.AuthorityCouncilRoot ||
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
		target := compactContinuityDigest(p, n, a.Index)
		if mldsa.Verify(pub, target[:], a.Signature, &mldsa.Options{Context: compactContinuityDomain}) != nil {
			return ErrExperimentalV3Only
		}
	}
	return nil
}

// AdvancePinnedExperimentalCompactAccount verifies the prior and next
// ZCT3 certificates, continuity certificate and next account path before
// returning a new descriptor and balance. All expected values originate
// from external authenticated pins, never the received proofs. The caller
// MUST atomically persist the returned descriptor in a rollback-resistant
// store BEFORE exposing or relying on this result. This pure function
// neither provides that store nor serializes concurrent callers.
func AdvancePinnedExperimentalCompactAccount(
	pin ExperimentalGenesisPin,
	council [][]byte,
	previous, next ExperimentalCompactCheckpoint,
	expectedPrevious, expectedNext [32]byte,
	previousCertificate, nextCertificate ExperimentalCompactCheckpointCertificate,
	continuity ExperimentalCompactContinuityCertificate,
	key []byte,
	path ExperimentalCompactAccountProof,
) (ExperimentalCompactCheckpoint, ExperimentalVerifiedAccount, error) {
	fail := func() (ExperimentalCompactCheckpoint, ExperimentalVerifiedAccount, error) {
		return ExperimentalCompactCheckpoint{}, ExperimentalVerifiedAccount{}, ErrExperimentalV3Only
	}
	if err := VerifyPinnedExperimentalCompactCheckpointCertificate(
		pin, previous.Tip, previous.LinearStateRoot, expectedPrevious, council, previous, previousCertificate,
	); err != nil {
		return fail()
	}
	if err := VerifyPinnedExperimentalCompactContinuity(
		pin, council, previous, next, expectedPrevious, expectedNext, continuity,
	); err != nil {
		return fail()
	}
	account, err := VerifyPinnedExperimentalV3OnlyCertifiedCompactAccount(
		pin, next.Tip, next.LinearStateRoot, expectedNext, council, next, nextCertificate, key, path,
	)
	if err != nil {
		return fail()
	}
	return next, account, nil
}
