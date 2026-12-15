//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"syscall"
)

const anchoredValidatorState = "validator.zsa3"
const anchoredValidatorDomain = "zephyr/v3/research/anchored-validator-journal/2"
const anchoredValidatorWireSize = 4 + ExperimentalSigningJournalWireSize + 6*32 + 3*32 + 24 + 32 + 32 + 32

// ExperimentalAnchoredValidatorRecord is a distinct, experimental local
// format. It atomically binds the existing ZSJ3 lock and revision to the
// exact verified parent and genesis policy. No automatic legacy migration.
type ExperimentalAnchoredValidatorRecord struct {
	Journal        ExperimentalSigningJournalEntry
	GenesisPin     ExperimentalGenesisPin
	Parent         ExperimentalCheckpoint
	ParentRoot     [32]byte
	RoundFloor     uint64
	PreviousDigest [32]byte
	Digest         [32]byte
}

func (r ExperimentalAnchoredValidatorRecord) payload() ([]byte, error) {
	j, err := r.Journal.MarshalBinary()
	if err != nil {
		return nil, ErrExperimentalFencing
	}
	out := append([]byte("ZAR3"), j...)
	p := r.GenesisPin
	for _, v := range [][32]byte{p.ChainID, p.Network, p.ManifestCommitment, p.AuthorityCouncilRoot, p.ReleaseDigest, p.ProtocolPolicyDigest,
		r.Parent.Network, r.Parent.BlockHash, r.Parent.ActiveRosterRoot, r.ParentRoot, r.PreviousDigest} {
		out = append(out, v[:]...)
	}
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], r.Parent.Height)
	out = append(out, n[:]...)
	binary.BigEndian.PutUint64(n[:], r.Parent.ActiveEpoch)
	out = append(out, n[:]...)
	binary.BigEndian.PutUint64(n[:], r.RoundFloor)
	return append(out, n[:]...), nil
}

func (r ExperimentalAnchoredValidatorRecord) commitment() ([32]byte, error) {
	raw, err := r.payload()
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(anchoredValidatorDomain))
	h.Write([]byte{0})
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func (r ExperimentalAnchoredValidatorRecord) validate() error {
	p, j := r.Parent, r.Journal
	if j.Validate() != nil || r.RoundFloor > MaxExperimentalCertifiedRound ||
		(j.Revision == 1 && r.RoundFloor != 0) || p.Height == math.MaxUint64 || p.Height+1 != j.State.Height ||
		p.ActiveEpoch != j.State.Epoch || p.Network != j.State.Network || p.Network != r.GenesisPin.Network ||
		(j.Revision == 1) != (r.PreviousDigest == ([32]byte{})) {
		return ErrExperimentalFencing
	}
	for _, v := range [][32]byte{r.GenesisPin.ChainID, r.GenesisPin.Network, r.GenesisPin.ManifestCommitment,
		r.GenesisPin.AuthorityCouncilRoot, r.GenesisPin.ReleaseDigest, r.GenesisPin.ProtocolPolicyDigest,
		p.BlockHash, p.ActiveRosterRoot, r.ParentRoot} {
		if v == ([32]byte{}) {
			return ErrExperimentalFencing
		}
	}
	d, err := r.commitment()
	if err != nil || d != r.Digest {
		return ErrExperimentalFencing
	}
	return nil
}

func (r ExperimentalAnchoredValidatorRecord) MarshalBinary() ([]byte, error) {
	if r.validate() != nil {
		return nil, ErrExperimentalFencing
	}
	raw, err := r.payload()
	if err != nil {
		return nil, err
	}
	return append(raw, r.Digest[:]...), nil
}

func ParseExperimentalAnchoredValidatorRecord(raw []byte) (ExperimentalAnchoredValidatorRecord, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, error) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	if len(raw) != anchoredValidatorWireSize || !bytes.Equal(raw[:4], []byte("ZAR3")) {
		return fail()
	}
	j, err := ParseExperimentalSigningJournal(raw[4 : 4+ExperimentalSigningJournalWireSize])
	if err != nil {
		return fail()
	}
	r := ExperimentalAnchoredValidatorRecord{Journal: j}
	at := 4 + ExperimentalSigningJournalWireSize
	for _, dst := range []*[32]byte{&r.GenesisPin.ChainID, &r.GenesisPin.Network, &r.GenesisPin.ManifestCommitment,
		&r.GenesisPin.AuthorityCouncilRoot, &r.GenesisPin.ReleaseDigest, &r.GenesisPin.ProtocolPolicyDigest,
		&r.Parent.Network, &r.Parent.BlockHash, &r.Parent.ActiveRosterRoot, &r.ParentRoot, &r.PreviousDigest} {
		copy(dst[:], raw[at:at+32])
		at += 32
	}
	r.Parent.Height = binary.BigEndian.Uint64(raw[at : at+8])
	r.Parent.ActiveEpoch = binary.BigEndian.Uint64(raw[at+8 : at+16])
	r.RoundFloor = binary.BigEndian.Uint64(raw[at+16 : at+24])
	copy(r.Digest[:], raw[at+24:])
	if r.validate() != nil {
		return fail()
	}
	return r, nil
}

func equalAnchoredValidator(a, b ExperimentalAnchoredValidatorRecord) bool {
	return a.GenesisPin == b.GenesisPin && a.Parent == b.Parent && a.ParentRoot == b.ParentRoot &&
		a.RoundFloor == b.RoundFloor && a.PreviousDigest == b.PreviousDigest && a.Digest == b.Digest && equalLocalValidatorJournal(a.Journal, b.Journal)
}

func absentValidatorRecord(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(dir, name))
	return os.IsNotExist(err)
}

func readAnchoredValidator(dir string) (ExperimentalAnchoredValidatorRecord, error) {
	if !absentValidatorRecord(dir, localValidatorState) || !absentValidatorRecord(dir, anchoredFloorState) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	return readAnchoredRecordFile(dir, anchoredValidatorState)
}

func readAnchoredRecordFile(dir, name string) (ExperimentalAnchoredValidatorRecord, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, error) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fail()
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0o600 || stat.Size() != anchoredValidatorWireSize {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(f, anchoredValidatorWireSize+1))
	if err != nil {
		return fail()
	}
	return ParseExperimentalAnchoredValidatorRecord(raw)
}

// Must hold the same stable lock used by legacy ZSJ3. No fallback to
// either format when the other file exists. Acknowledgement failure
// after rename may already have consumed the revision.
func writeAnchoredValidator(dir string, r ExperimentalAnchoredValidatorRecord) error {
	if !absentValidatorRecord(dir, localValidatorState) || !absentValidatorRecord(dir, anchoredFloorState) {
		return ErrExperimentalFencing
	}
	return writeAnchoredRecordFile(dir, anchoredValidatorState, r)
}

// Caller holds the stable lock and enforces the file's exclusive role.
func writeAnchoredRecordFile(dir, name string, r ExperimentalAnchoredValidatorRecord) error {
	raw, err := r.MarshalBinary()
	if err != nil {
		return ErrExperimentalFencing
	}
	f, err := os.CreateTemp(dir, ".anchored-validator-*")
	if err != nil {
		return ErrExperimentalFencing
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if n, err := f.Write(raw); err != nil || n != len(raw) || f.Sync() != nil || f.Close() != nil {
		return ErrExperimentalFencing
	}
	if os.Rename(f.Name(), filepath.Join(dir, name)) != nil {
		return ErrExperimentalFencing
	}
	parent, err := os.Open(dir)
	if err != nil {
		return ErrExperimentalFencing
	}
	defer parent.Close()
	if parent.Sync() != nil {
		return ErrExperimentalFencing
	}
	got, err := readAnchoredRecordFile(dir, name)
	if err != nil || !equalAnchoredValidator(got, r) {
		return ErrExperimentalFencing
	}
	return nil
}

// NewExperimentalAnchoredValidatorRecord builds a candidate initial
// record, not authorization to provision a used key. Initial parent
// pins must be independently authenticated; no automatic adoption.
func NewExperimentalAnchoredValidatorRecord(key []byte, pin ExperimentalGenesisPin, parent ExperimentalCheckpoint, root [32]byte) (ExperimentalAnchoredValidatorRecord, error) {
	if parent.Height == math.MaxUint64 {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	j, err := NewExperimentalSigningJournalGenesis(key, parent.Network, parent.ActiveEpoch, parent.Height+1)
	if err != nil {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	r := ExperimentalAnchoredValidatorRecord{Journal: j, GenesisPin: pin, Parent: parent, ParentRoot: root}
	r.Digest, err = r.commitment()
	if err != nil || r.validate() != nil {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	return r, nil
}

// ExperimentalValidatorHistory contains public evidence only. The
// independently retained record, not this proof, defines expected pins.
type ExperimentalValidatorHistory struct {
	Genesis    ExperimentalGenesisCertificate
	Council    [][]byte
	Validators []Validator
	Accounts   []ExperimentalAccount
	Blocks     []ExperimentalV3OnlyProposedBlock
}

func verifyAnchoredValidatorParent(r ExperimentalAnchoredValidatorRecord, h ExperimentalValidatorHistory, pending bool) error {
	if r.validate() != nil || r.Parent.Height != uint64(len(h.Blocks)) || len(h.Blocks) >= MaxExperimentalChainBlocks {
		return ErrExperimentalFencing
	}
	if pending {
		if _, err := VerifyPinnedExperimentalPendingRosterActivation(h.Genesis, r.GenesisPin, h.Council, h.Validators, h.Accounts, h.Blocks, r.Parent, r.ParentRoot); err != nil {
			return ErrExperimentalFencing
		}
	}
	roster := h.Validators
	if len(h.Blocks) == 0 {
		p, root, err := VerifyPinnedExperimentalGenesis(h.Genesis, r.GenesisPin, h.Council, h.Validators, h.Accounts)
		if err != nil || p != r.Parent || root != r.ParentRoot {
			return ErrExperimentalFencing
		}
	} else {
		if _, err := verifiedExperimentalV3OnlyAccountsWithTerminalMode(h.Genesis, r.GenesisPin, h.Council, h.Validators, h.Accounts, h.Blocks, r.Parent, r.ParentRoot, pending); err != nil {
			return ErrExperimentalFencing
		}
		for _, b := range h.Blocks {
			if b.Executed.Transition != nil {
				roster = b.Executed.Transition.NextRoster
			}
		}
	}
	for _, v := range roster {
		if bytes.Equal(v.PublicKey, r.Journal.ValidatorPublicKey) {
			return nil
		}
	}
	return ErrExperimentalFencing
}

// Ordinary provisioning is restricted to the authenticated genesis.
// A validator entering later must use fresh pending-roster admission;
// a retained identity must advance its existing journal. A trusted operator
// must still ensure genesis provisioning occurs only once globally.
// Both formats must be absent; no in-place conversion or recovery reset.
func ProvisionExperimentalAnchoredValidator(dir string, r ExperimentalAnchoredValidatorRecord, h ExperimentalValidatorHistory) error {
	return provisionAnchoredValidator(dir, r, h, false)
}

// ProvisionExperimentalPendingAnchoredValidator is only for a fresh,
// independently authorized next-roster identity. Never reprovision an
// existing key, including an overlapping old/new member.
func ProvisionExperimentalPendingAnchoredValidator(dir string, r ExperimentalAnchoredValidatorRecord, h ExperimentalValidatorHistory) error {
	return provisionAnchoredValidator(dir, r, h, true)
}

// New-key provisioning must not reset a validator identity that ever
// appeared in an earlier roster of this authenticated lineage. This
// is an additional local restriction, not proof of global key custody.
func freshActivationKey(key []byte, h ExperimentalValidatorHistory) bool {
	if len(h.Blocks) == 0 || len(h.Blocks) >= MaxExperimentalChainBlocks ||
		len(h.Validators) > MaxQuorumValidators {
		return false
	}
	for _, member := range h.Validators {
		if bytes.Equal(member.PublicKey, key) {
			return false
		}
	}
	for _, block := range h.Blocks[:len(h.Blocks)-1] {
		if block.Executed.Transition == nil {
			continue
		}
		roster := block.Executed.Transition.NextRoster
		if len(roster) > MaxQuorumValidators {
			return false
		}
		for _, member := range roster {
			if bytes.Equal(member.PublicKey, key) {
				return false
			}
		}
	}
	return true
}

func provisionAnchoredValidator(dir string, r ExperimentalAnchoredValidatorRecord, h ExperimentalValidatorHistory, pending bool) error {
	return withLocalValidatorLock(dir, func() error {
		if r.Journal.Revision != 1 || (!pending && r.Parent.Height != 0) ||
			!absentValidatorRecord(dir, anchoredValidatorState) ||
			!absentValidatorRecord(dir, localValidatorState) || verifyAnchoredValidatorParent(r, h, pending) != nil ||
			(pending && !freshActivationKey(r.Journal.ValidatorPublicKey, h)) {
			return ErrExperimentalFencing
		}
		return writeAnchoredValidator(dir, r)
	})
}

// ExperimentalAnchoredValidator exposes only verified votes. A single
// revision handle must not be copied; raw key custody remains external.
type ExperimentalAnchoredValidator struct {
	dir      string
	expected ExperimentalAnchoredValidatorRecord
	consumed atomic.Bool
	floor    ExperimentalAnchoredFloorStore
}

func OpenExperimentalAnchoredValidator(dir string, expected ExperimentalAnchoredValidatorRecord) (*ExperimentalAnchoredValidator, error) {
	if expected.validate() != nil {
		return nil, ErrExperimentalFencing
	}
	v := &ExperimentalAnchoredValidator{dir: dir, expected: expected}
	v.expected.Journal.ValidatorPublicKey = append([]byte(nil), expected.Journal.ValidatorPublicKey...)
	err := withLocalValidatorLock(dir, func() error {
		r, err := readAnchoredValidator(dir)
		if err != nil || !equalAnchoredValidator(r, v.expected) {
			return ErrExperimentalFencing
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// Only deterministic public-evidence refusal BEFORE any reservation can
// produce this internal error. All other failures remain fencing errors.
var errAnchoredVoteAdmission = errors.New("unverified experimental vote request")

func (v *ExperimentalAnchoredValidator) sign(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, pending, handover bool) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	next, e, err := v.signClassified(ctx, key, h, c, phase, qc, pending, handover)
	if err != nil {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalFencing
	}
	return next, e, nil
}

func (v *ExperimentalAnchoredValidator) signClassified(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, phase Purpose, qc *ExperimentalPhaseCertificate, pending, handover bool) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, Evidence, error) {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, ErrExperimentalFencing
	}
	if v == nil || v.consumed.Load() || ctx == nil || ctx.Err() != nil || key == nil ||
		!bytes.Equal(key.PublicKey().Bytes(), v.expected.Journal.ValidatorPublicKey) {
		return fail()
	}
	var out ExperimentalAnchoredValidatorRecord
	var vote Evidence
	err := withLocalValidatorLock(v.dir, func() error {
		r, err := readAnchoredValidator(v.dir)
		if err != nil || !equalAnchoredValidator(r, v.expected) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		a := ExperimentalLocalValidatorProposalAnchor{JournalDigest: r.Journal.Digest, GenesisPin: r.GenesisPin, Parent: r.Parent, ParentStateRoot: r.ParentRoot}
		if c.Proposal.Round < r.RoundFloor {
			return errAnchoredVoteAdmission
		}
		target, roster, err := verifyLocalValidatorProposalMode(r.Journal, a, h.Genesis, h.Council, h.Validators, h.Accounts, h.Blocks, c, pending, handover)
		if err != nil {
			return errAnchoredVoteAdmission
		}
		var state ExperimentalConservativeLock
		switch phase {
		case PurposePrevote:
			if qc != nil {
				return errAnchoredVoteAdmission
			}
			state, err = AuthorizeExperimentalPrevoteIntent(r.Journal.State, c.Proposal.Round, target)
		case PurposePrecommit:
			if qc == nil || qc.Phase != PurposePrevote || qc.Target != target || qc.Round != c.Proposal.Round {
				return errAnchoredVoteAdmission
			}
			state, err = AuthorizeExperimentalPrecommitIntent(r.Journal.State, *qc, r.Parent.ActiveRosterRoot, roster)
		default:
			return errAnchoredVoteAdmission
		}
		if err != nil {
			return errAnchoredVoteAdmission
		}
		next := r
		next.Journal, err = experimentalNextJournal(r.Journal, state)
		if err != nil {
			return ErrExperimentalFencing
		}
		next.PreviousDigest = r.Digest
		next.Digest, err = next.commitment()
		if err != nil || ctx.Err() != nil || !v.consumed.CompareAndSwap(false, true) ||
			writeAnchoredValidator(v.dir, next) != nil || ctx.Err() != nil ||
			v.retainSuccessor(ctx, r, next) != nil {
			return ErrExperimentalFencing
		}
		e, err := SignExperimental(key, phase, state.Network, state.Epoch, state.Height, c.Proposal.Round, target)
		if err != nil || e.VerifyCryptographic(state.Network, state.Epoch, phase) != nil ||
			!bytes.Equal(e.PublicKey, r.Journal.ValidatorPublicKey) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		out, vote = next, e
		return nil
	})
	if err == errAnchoredVoteAdmission && ctx.Err() == nil {
		return ExperimentalAnchoredValidatorRecord{}, Evidence{}, errAnchoredVoteAdmission
	}
	if err != nil {
		return fail()
	}
	return out, vote, nil
}

func (v *ExperimentalAnchoredValidator) SignPrevote(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.sign(ctx, key, h, c, PurposePrevote, nil, false, false)
}

func (v *ExperimentalAnchoredValidator) SignPrecommit(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, qc ExperimentalPhaseCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.sign(ctx, key, h, c, PurposePrecommit, &qc, false, false)
}

// SignActivationPrevote and SignActivationPrecommit require the exact
// persisted terminal handover parent and the authenticated NEW roster.
// There is no implicit fallback from the ordinary verified vote API.
func (v *ExperimentalAnchoredValidator) SignActivationPrevote(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.sign(ctx, key, h, c, PurposePrevote, nil, true, false)
}

func (v *ExperimentalAnchoredValidator) SignActivationPrecommit(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, qc ExperimentalPhaseCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.sign(ctx, key, h, c, PurposePrecommit, &qc, true, false)
}

// Handover votes require the old roster and a separately authenticated
// transition approval quorum. A pending activation cannot skip its first
// ordinary block by chaining a second transition.
func (v *ExperimentalAnchoredValidator) SignHandoverPrevote(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.sign(ctx, key, h, c, PurposePrevote, nil, false, true)
}

func (v *ExperimentalAnchoredValidator) SignHandoverPrecommit(ctx context.Context, key *mldsa.PrivateKey, h ExperimentalValidatorHistory, c ExperimentalUncommittedV3Proposal, qc ExperimentalPhaseCertificate) (ExperimentalAnchoredValidatorRecord, Evidence, error) {
	return v.sign(ctx, key, h, c, PurposePrecommit, &qc, false, true)
}

// Advance uses the stored parent rather than a new caller-selected
// parent. The exact locked block must extend that parent and have both
// genuine QCs. New parent and reset per-height state commit together.
// No terminal handover or live BFT unlock is implemented.
func (v *ExperimentalAnchoredValidator) Advance(ctx context.Context, h ExperimentalValidatorHistory, tip ExperimentalCheckpoint, root [32]byte) (ExperimentalAnchoredValidatorRecord, error) {
	return v.advance(ctx, h, tip, root, false, false)
}

// CompleteActivation advances only once the strict full history,
// INCLUDING the new committee's actual first two-phase quorum, passes.
// The pending mode applies solely to the previous parent prefix.
func (v *ExperimentalAnchoredValidator) CompleteActivation(ctx context.Context, h ExperimentalValidatorHistory, tip ExperimentalCheckpoint, root [32]byte) (ExperimentalAnchoredValidatorRecord, error) {
	return v.advance(ctx, h, tip, root, true, false)
}

func (v *ExperimentalAnchoredValidator) advance(ctx context.Context, h ExperimentalValidatorHistory, tip ExperimentalCheckpoint, root [32]byte, pending, catchup bool) (ExperimentalAnchoredValidatorRecord, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, error) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	if v == nil || v.consumed.Load() || ctx == nil || ctx.Err() != nil ||
		len(h.Blocks) == 0 || len(h.Blocks) >= MaxExperimentalChainBlocks {
		return fail()
	}
	var out ExperimentalAnchoredValidatorRecord
	err := withLocalValidatorLock(v.dir, func() error {
		r, err := readAnchoredValidator(v.dir)
		if err != nil || !equalAnchoredValidator(r, v.expected) || ctx.Err() != nil {
			return ErrExperimentalFencing
		}
		j := r.Journal
		s := j.State
		if j.Revision == math.MaxUint64 || s.Height == math.MaxUint64 ||
			tip.Height != s.Height || tip.Height != uint64(len(h.Blocks)) || tip.Network != s.Network ||
			tip.ActiveEpoch != s.Epoch || tip.ActiveRosterRoot != r.Parent.ActiveRosterRoot {
			return ErrExperimentalFencing
		}
		last := h.Blocks[len(h.Blocks)-1]
		if catchup {
			// A separate ordinary-only path for an observer that has
			// NEVER reserved any signing intent at this exact height.
			// In particular, a proposer reservation is not pristine.
			pristine, err := NewExperimentalConservativeLock(s.Network, s.Epoch, s.Height)
			if pending || v.floor == nil || r.RoundFloor != 0 || err != nil || s != pristine {
				return ErrExperimentalFencing
			}
		} else if !s.Locked || !s.HasPrecommit || tip.BlockHash != s.LockedTarget ||
			tip.BlockHash != s.LastPrecommitTarget || last.Executed.Phases.PrecommitQC.Round < s.LastPrecommitRound {
			return ErrExperimentalFencing
		}
		if last.Executed.Transition != nil {
			return ErrExperimentalFencing
		}
		a := ExperimentalLocalValidatorProposalAnchor{JournalDigest: j.Digest, GenesisPin: r.GenesisPin, Parent: r.Parent, ParentStateRoot: r.ParentRoot}
		c := ExperimentalUncommittedV3Proposal{Header: last.Executed.Header, Transfers: last.Executed.Transfers, Proposal: last.Proposal}
		target, roster, err := verifyLocalValidatorProposalWithActivation(j, a, h.Genesis, h.Council, h.Validators, h.Accounts, h.Blocks[:len(h.Blocks)-1], c, pending)
		if err != nil || target != tip.BlockHash || VerifyPinnedExperimentalV3OnlyChain(
			h.Genesis, r.GenesisPin, h.Council, h.Validators, h.Accounts, h.Blocks, tip, root,
		) != nil {
			return ErrExperimentalFencing
		}
		if catchup {
			// A genuine signature by this supposedly pristine key is
			// positive evidence of inconsistent custody. Refuse even
			// when the rest of the certificate is fully valid.
			if bytes.Equal(last.Proposal.PublicKey, j.ValidatorPublicKey) {
				return ErrExperimentalFencing
			}
			ordered := append([]Validator(nil), roster...)
			sort.Slice(ordered, func(i, k int) bool {
				return bytes.Compare(ordered[i].PublicKey, ordered[k].PublicKey) < 0
			})
			for _, qc := range []ExperimentalPhaseCertificate{last.Executed.Phases.PrevoteQC, last.Executed.Phases.PrecommitQC} {
				for _, signer := range qc.Signers {
					if int(signer.Index) >= len(ordered) || bytes.Equal(ordered[signer.Index].PublicKey, j.ValidatorPublicKey) {
						return ErrExperimentalFencing
					}
				}
			}
		}
		state, err := NewExperimentalConservativeLock(s.Network, s.Epoch, s.Height+1)
		if err != nil {
			return ErrExperimentalFencing
		}
		next := r
		next.Journal = ExperimentalSigningJournalEntry{
			ValidatorPublicKey: append([]byte(nil), j.ValidatorPublicKey...), Revision: j.Revision + 1,
			PreviousDigest: j.Digest, State: state,
		}
		next.Journal.Digest = experimentalJournalDigest(next.Journal)
		next.Parent, next.ParentRoot, next.PreviousDigest = tip, root, r.Digest
		next.RoundFloor = 0
		next.Digest, err = next.commitment()
		if err != nil || ctx.Err() != nil || !v.consumed.CompareAndSwap(false, true) ||
			writeAnchoredValidator(v.dir, next) != nil || ctx.Err() != nil ||
			v.retainSuccessor(ctx, r, next) != nil {
			return ErrExperimentalFencing
		}
		out = next
		return nil
	})
	if err != nil {
		return fail()
	}
	return out, nil
}
