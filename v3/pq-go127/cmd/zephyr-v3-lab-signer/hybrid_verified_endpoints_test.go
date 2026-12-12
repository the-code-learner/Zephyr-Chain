package main

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http"
	"sync"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// This server exists ONLY inside the disposable Go test binary. It does
// NOT implement production key custody, remotely antirollback storage,
// independently provisioned genesis or a live Byzantine pacemaker.
// All remote requests first pass the existing real hybrid TLS1.3 and
// mutual exporter-bound FIPS204 controller admission barrier.
var errHybridVerified = errors.New("unverified local multi-process V3 lab candidate")

type hybridVerifiedConfig struct {
	Parent   pqwire.ExperimentalCheckpoint `json:"parent"`
	Accounts []pqwire.ExperimentalAccount  `json:"accounts"`
	Roster   []pqwire.Validator            `json:"roster"`
}

type hybridVerifiedProposalRequest struct {
	Parent          pqwire.ExperimentalCheckpoint  `json:"parent"`
	ParentStateRoot [32]byte                       `json:"parent_state_root"`
	Header          pqwire.ExperimentalBlockHeader `json:"header"`
	Transfers       []pqwire.ExperimentalTransfer  `json:"transfers"`
	Round           uint64                         `json:"round"`
}

type hybridVerifiedPhaseRequest struct {
	Candidate pqwire.ExperimentalProposedCandidate `json:"candidate"`
	PrevoteQC []byte                               `json:"prevote_qc,omitempty"`
}

type hybridVerifiedAdvanceRequest struct {
	Proof pqwire.ExperimentalFencedHeightEvidence `json:"proof"`
}

type hybridVerifiedTimeoutRequest struct {
	Round uint64 `json:"round"`
}

type hybridVerifiedEnterRoundRequest struct {
	TimeoutQC []byte `json:"timeout_qc"`
}

// Only the one-host V3 test harness accepts a bounded, authenticated
// consecutive ZTC3 timeout batch. It never grants BFT lock release.
type hybridVerifiedEnterRoundBatchRequest struct {
	FromRound  uint64   `json:"from_round"`
	ToRound    uint64   `json:"to_round"`
	TimeoutQCs [][]byte `json:"timeout_qcs"`
}

type hybridVerifiedStatus struct {
	Height           uint64   `json:"height"`
	Round            uint64   `json:"round"`
	Revision         uint64   `json:"revision"`
	ParentBlockHash  [32]byte `json:"parent_block_hash"`
	ParentStateRoot  [32]byte `json:"parent_state_root"`
	ActiveRosterRoot [32]byte `json:"active_roster_root"`
	Production       bool     `json:"production"`
}

// Each child owns its own immutable-at-H genesis/parent pins and a
// serialized memory journal. After a real 3/4 executed two-phase
// certificate, H+1 is installed by CAS, not by /configure replay.
type hybridVerifiedJournal struct {
	mu            sync.Mutex
	configured    bool
	signerKey     []byte
	entry         pqwire.ExperimentalSigningJournalEntry
	parent        pqwire.ExperimentalCheckpoint
	parentRoot    [32]byte
	accounts      []pqwire.ExperimentalAccount
	roster        []pqwire.Validator
	proposals     map[[2]uint64][32]byte
	currentRound  uint64 // test-only, volatile highwater; never durable custody
	timeoutSigned bool   // no wall-clock/pacemaker enforcement
}

func cloneHybridAccounts(src []pqwire.ExperimentalAccount) []pqwire.ExperimentalAccount {
	out := make([]pqwire.ExperimentalAccount, len(src))
	for i, a := range src {
		out[i] = a
		out[i].PublicKey = append([]byte(nil), a.PublicKey...)
	}
	return out
}

func cloneHybridRoster(src []pqwire.Validator) []pqwire.Validator {
	out := make([]pqwire.Validator, len(src))
	for i, v := range src {
		out[i] = v
		out[i].PublicKey = append([]byte(nil), v.PublicKey...)
	}
	return out
}

func (j *hybridVerifiedJournal) Load(
	ctx context.Context, key []byte,
) (pqwire.ExperimentalSigningJournalEntry, error) {
	if ctx == nil || ctx.Err() != nil {
		return pqwire.ExperimentalSigningJournalEntry{}, errHybridVerified
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.configured || !bytes.Equal(key, j.signerKey) {
		return pqwire.ExperimentalSigningJournalEntry{}, errHybridVerified
	}
	entry := j.entry
	entry.ValidatorPublicKey = append([]byte(nil), j.entry.ValidatorPublicKey...)
	return entry, nil
}

// Deliberately refuse the raw-target/old generic CAS path.
func (*hybridVerifiedJournal) CompareAndSwap(
	context.Context, []byte, uint64, [32]byte,
	pqwire.ExperimentalSigningJournalEntry,
) error {
	return errHybridVerified
}

func (j *hybridVerifiedJournal) independentCandidateLocked(
	p pqwire.ExperimentalProposedCandidate,
) ([32]byte, error) {
	if !j.configured || p.Parent != j.parent ||
		p.ParentStateRoot != j.parentRoot ||
		p.Header.RosterRoot != j.parent.ActiveRosterRoot ||
		len(p.ActiveRoster) != len(j.roster) ||
		len(p.ParentAccounts) != len(j.accounts) {
		return [32]byte{}, errHybridVerified
	}
	root, err := pqwire.RosterCommitment(j.parent.Network, j.parent.ActiveEpoch, p.ActiveRoster)
	if err != nil || root != j.parent.ActiveRosterRoot {
		return [32]byte{}, errHybridVerified
	}
	stateRoot, err := pqwire.ExperimentalAccountsRoot(j.parent.Network, p.ParentAccounts)
	if err != nil || stateRoot != j.parentRoot {
		return [32]byte{}, errHybridVerified
	}
	return pqwire.VerifyPinnedExperimentalCandidateForPrevote(p)
}

func (j *hybridVerifiedJournal) CompareAndSwapVerifiedCandidatePhase(
	ctx context.Context, key []byte, revision uint64, digest [32]byte,
	next pqwire.ExperimentalSigningJournalEntry,
	phase pqwire.Purpose,
	candidate pqwire.ExperimentalProposedCandidate,
	prevoteQC *pqwire.ExperimentalPhaseCertificate,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errHybridVerified
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	target, err := j.independentCandidateLocked(candidate)
	if err != nil {
		return errHybridVerified
	}
	current := j.entry
	if candidate.Proposal.Round != j.currentRound ||
		!bytes.Equal(key, j.signerKey) ||
		current.Validate() != nil || next.Validate() != nil ||
		!bytes.Equal(next.ValidatorPublicKey, j.signerKey) ||
		current.Revision != revision || current.Digest != digest ||
		revision == math.MaxUint64 || next.Revision != revision+1 ||
		next.PreviousDigest != digest ||
		current.State.Height != candidate.Header.Height ||
		current.State.Epoch != candidate.Header.Epoch ||
		current.State.Network != candidate.Header.Network {
		return errHybridVerified
	}
	var expected pqwire.ExperimentalConservativeLock
	switch phase {
	case pqwire.PurposePrevote:
		if prevoteQC != nil {
			return errHybridVerified
		}
		expected, err = pqwire.AuthorizeExperimentalPrevoteIntent(
			current.State, candidate.Proposal.Round, target,
		)
	case pqwire.PurposePrecommit:
		if prevoteQC == nil {
			return errHybridVerified
		}
		expected, err = pqwire.AuthorizeExperimentalPrecommitIntent(
			current.State, *prevoteQC, j.parent.ActiveRosterRoot, j.roster,
		)
	default:
		return errHybridVerified
	}
	if err != nil || next.State != expected || ctx.Err() != nil {
		return errHybridVerified
	}
	j.entry = next
	j.entry.ValidatorPublicKey = append([]byte(nil), next.ValidatorPublicKey...)
	return nil
}

func (j *hybridVerifiedJournal) CompareAndSwapVerifiedHeight(
	ctx context.Context, key []byte,
	revision uint64, digest [32]byte,
	next pqwire.ExperimentalSigningJournalEntry,
	proof pqwire.ExperimentalFencedHeightEvidence,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errHybridVerified
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	current := j.entry
	if !j.configured || !bytes.Equal(key, j.signerKey) ||
		current.Validate() != nil || next.Validate() != nil ||
		!bytes.Equal(next.ValidatorPublicKey, j.signerKey) ||
		current.Revision != revision || current.Digest != digest ||
		revision == math.MaxUint64 || next.Revision != revision+1 ||
		next.PreviousDigest != digest ||
		proof.Parent != j.parent || proof.ParentStateRoot != j.parentRoot ||
		proof.Tip.Network != j.parent.Network ||
		proof.Tip.Height != current.State.Height ||
		proof.Tip.ActiveEpoch != j.parent.ActiveEpoch ||
		proof.Tip.ActiveRosterRoot != j.parent.ActiveRosterRoot ||
		proof.Block.Transition != nil ||
		proof.Block.Header.TransitionDigest != ([32]byte{}) ||
		!current.State.Locked || !current.State.HasPrecommit {
		return errHybridVerified
	}
	wantTarget, err := proof.Block.Header.Commitment()
	if err != nil || current.State.LockedTarget != wantTarget ||
		proof.Tip.BlockHash != wantTarget ||
		proof.Block.Header.StateRoot != proof.TipStateRoot {
		return errHybridVerified
	}
	// The signer uses its *own* current parent pin, own ledger and own
	// roster, NOT a peer-supplied snapshot/roster to authorize a jump.
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		j.parent, j.parentRoot, j.accounts, j.roster,
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{proof.Block},
		proof.Tip, proof.TipStateRoot,
	); err != nil {
		return errHybridVerified
	}
	wantState, err := pqwire.AdvanceExperimentalConservativeHeight(
		current.State, proof.Tip, current.State.Height+1,
	)
	if err != nil || next.State != wantState || ctx.Err() != nil {
		return errHybridVerified
	}
	accounts, root, err := pqwire.ExecuteExperimentalTransfers(
		j.parent.Network, j.parent.ActiveEpoch, proof.Tip.Height,
		j.accounts, proof.Block.Transfers,
	)
	if err != nil || root != proof.TipStateRoot {
		return errHybridVerified
	}
	// One mutex transaction is a TEST approximation of atomic CAS
	// across parent/state/journal. It is not crash-durable nor
	// antirollback, and never qualifies as real key custody.
	j.entry = next
	j.entry.ValidatorPublicKey = append([]byte(nil), next.ValidatorPublicKey...)
	j.parent, j.parentRoot = proof.Tip, root
	j.accounts = cloneHybridAccounts(accounts)
	j.proposals = make(map[[2]uint64][32]byte)
	j.currentRound = 0
	j.timeoutSigned = false
	return nil
}

func (j *hybridVerifiedJournal) signProposed(
	s *signer, req hybridVerifiedProposalRequest,
) (pqwire.Evidence, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	h := req.Header
	if !j.configured || req.Round != j.currentRound ||
		req.Parent != j.parent ||
		req.ParentStateRoot != j.parentRoot ||
		h.Network != j.parent.Network ||
		h.Epoch != j.parent.ActiveEpoch ||
		j.parent.Height == math.MaxUint64 ||
		h.Height != j.parent.Height+1 ||
		h.ParentHash != j.parent.BlockHash ||
		h.RosterRoot != j.parent.ActiveRosterRoot ||
		h.TransitionDigest != ([32]byte{}) ||
		h.Height != j.entry.State.Height {
		return pqwire.Evidence{}, errHybridVerified
	}
	bodyRoot, err := pqwire.ExperimentalTransfersRoot(
		h.Network, h.Epoch, h.Height, req.Transfers,
	)
	if err != nil || h.TransfersRoot != bodyRoot {
		return pqwire.Evidence{}, errHybridVerified
	}
	_, stateRoot, err := pqwire.ExecuteExperimentalTransfers(
		h.Network, h.Epoch, h.Height, j.accounts, req.Transfers,
	)
	if err != nil || h.StateRoot != stateRoot {
		return pqwire.Evidence{}, errHybridVerified
	}
	proposer, err := pqwire.ExperimentalScheduledProposer(
		h.Network, h.Epoch, h.Height, req.Round, h.RosterRoot, j.roster,
	)
	if err != nil || !bytes.Equal(proposer, s.key.PublicKey().Bytes()) {
		return pqwire.Evidence{}, errHybridVerified
	}
	target, err := h.Commitment()
	if err != nil {
		return pqwire.Evidence{}, errHybridVerified
	}
	roundKey := [2]uint64{h.Height, req.Round}
	if old, exists := j.proposals[roundKey]; exists && old != target {
		return pqwire.Evidence{}, errHybridVerified
	}
	// Reserve the local same-round proposal identity before ML-DSA.
	// This is ephemeral in-memory and NOT a production proposal WAL.
	j.proposals[roundKey] = target
	return pqwire.SignExperimental(
		s.key, pqwire.PurposeProposal, h.Network, h.Epoch,
		h.Height, req.Round, target,
	)
}

// signTimeout allows a local disposable validator to attest its
// currently active round WITHOUT pretending to prove a real timer,
// a safe unlock or an actual Byzantine pacemaker. All requests
// already passed mutual session-bound ML-DSA authorization.
func (j *hybridVerifiedJournal) signTimeout(s *signer, round uint64) (pqwire.Evidence, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.configured || j.currentRound != round ||
		round == math.MaxUint64 || j.entry.State.Height != j.parent.Height+1 ||
		j.parent.Height == math.MaxUint64 {
		return pqwire.Evidence{}, errHybridVerified
	}
	target, err := pqwire.ExperimentalRoundTimeoutTarget(
		j.parent, j.parentRoot, round,
	)
	if err != nil {
		return pqwire.Evidence{}, errHybridVerified
	}
	// Mark the one local timeout intent before any signature.
	j.timeoutSigned = true
	return pqwire.SignExperimental(
		s.key, pqwire.PurposeRoundTimeout, j.parent.Network,
		j.parent.ActiveEpoch, j.parent.Height+1, round, target,
	)
}

func (j *hybridVerifiedJournal) enterRound(qc pqwire.ExperimentalRoundTimeoutCertificate) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.configured || j.currentRound == math.MaxUint64 ||
		qc.Round != j.currentRound || qc.Height != j.entry.State.Height {
		return errHybridVerified
	}
	// The signer checks its OWN parent, account root and roster, not
	// any peer supplied trust pins, before adopting next round.
	if pqwire.VerifyPinnedExperimentalRoundTimeoutCertificate(
		qc, j.parent, j.parentRoot, j.roster,
	) != nil {
		return errHybridVerified
	}
	j.currentRound++
	j.timeoutSigned = false
	return nil
}

// enterRounds independently re-verifies every original ML-DSA-65 timeout
// signature against the child's own immutable parent, account root and roster.
// Under this lab-only mutex the volatile round highwater changes ONCE, only
// after ALL certificates verify. No partial acceptance on a malformed batch.
// The journal is NOT persistent, remote, globally fenced or a production PACEMAKER.
func (j *hybridVerifiedJournal) enterRounds(
	from, to uint64, certs []pqwire.ExperimentalRoundTimeoutCertificate,
) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.configured || j.currentRound != from ||
		j.parent.Height == math.MaxUint64 ||
		j.entry.Validate() != nil ||
		!bytes.Equal(j.entry.ValidatorPublicKey, j.signerKey) ||
		j.entry.State.Network != j.parent.Network ||
		j.entry.State.Epoch != j.parent.ActiveEpoch ||
		j.entry.State.Height != j.parent.Height+1 ||
		(j.entry.State.HasPrevote && j.entry.State.LastPrevoteRound > from) ||
		(j.entry.State.HasPrecommit && j.entry.State.LastPrecommitRound > from) {
		return errHybridVerified
	}
	if pqwire.VerifyPinnedExperimentalRoundTimeoutSequence(
		j.parent, j.parentRoot, j.roster, from, to, certs,
	) != nil {
		return errHybridVerified
	}
	j.currentRound = to
	j.timeoutSigned = false
	return nil
}

func (j *hybridVerifiedJournal) snapshot() hybridVerifiedStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return hybridVerifiedStatus{
		Height: j.entry.State.Height, Revision: j.entry.Revision,
		Round:           j.currentRound,
		ParentBlockHash: j.parent.BlockHash, ParentStateRoot: j.parentRoot,
		ActiveRosterRoot: j.parent.ActiveRosterRoot, Production: false,
	}
}

func newHybridVerifiedHandler(s *signer) http.Handler {
	j := &hybridVerifiedJournal{
		signerKey: append([]byte(nil), s.key.PublicKey().Bytes()...),
		proposals: make(map[[2]uint64][32]byte),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/verified/configure", func(w http.ResponseWriter, r *http.Request) {
		var req hybridVerifiedConfig
		if decodeLabRequest(w, r, &req) != nil ||
			req.Parent.Height == math.MaxUint64 ||
			req.Parent.Network == ([32]byte{}) ||
			req.Parent.BlockHash == ([32]byte{}) {
			labFail(w)
			return
		}
		root, err := pqwire.RosterCommitment(
			req.Parent.Network, req.Parent.ActiveEpoch, req.Roster,
		)
		if err != nil || root != req.Parent.ActiveRosterRoot {
			labFail(w)
			return
		}
		member := false
		for _, v := range req.Roster {
			if bytes.Equal(v.PublicKey, s.key.PublicKey().Bytes()) {
				member = true
			}
		}
		stateRoot, err := pqwire.ExperimentalAccountsRoot(
			req.Parent.Network, req.Accounts,
		)
		if err != nil || !member {
			labFail(w)
			return
		}
		genesis, err := pqwire.NewExperimentalSigningJournalGenesis(
			s.key.PublicKey().Bytes(), req.Parent.Network,
			req.Parent.ActiveEpoch, req.Parent.Height+1,
		)
		if err != nil {
			labFail(w)
			return
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.configured {
			labFail(w)
			return
		}
		// Startup-only provisioning through the mutually authenticated
		// test controller. No later request may reset H, keys or roots.
		j.parent, j.parentRoot = req.Parent, stateRoot
		j.accounts, j.roster = cloneHybridAccounts(req.Accounts), cloneHybridRoster(req.Roster)
		j.entry = genesis
		j.configured = true
		labJSON(w, hybridVerifiedStatus{
			Height: genesis.State.Height, Revision: genesis.Revision,
			Round:           0,
			ParentBlockHash: req.Parent.BlockHash, ParentStateRoot: stateRoot,
			ActiveRosterRoot: root, Production: false,
		})
	})
	mux.HandleFunc("/verified/timeout", func(w http.ResponseWriter, r *http.Request) {
		var req hybridVerifiedTimeoutRequest
		if decodeLabRequest(w, r, &req) != nil {
			labFail(w)
			return
		}
		e, err := j.signTimeout(s, req.Round)
		if err != nil {
			labFail(w)
			return
		}
		raw, err := e.MarshalBinary()
		if err != nil {
			labFail(w)
			return
		}
		labJSON(w, signedReply{Evidence: raw})
	})
	mux.HandleFunc("/verified/enter-round", func(w http.ResponseWriter, r *http.Request) {
		var req hybridVerifiedEnterRoundRequest
		if decodeLabRequest(w, r, &req) != nil {
			labFail(w)
			return
		}
		qc, err := pqwire.ParseExperimentalRoundTimeoutCertificate(req.TimeoutQC)
		if err != nil || j.enterRound(qc) != nil {
			labFail(w)
			return
		}
		labJSON(w, j.snapshot())
	})
	mux.HandleFunc("/verified/enter-round-batch", func(w http.ResponseWriter, r *http.Request) {
		var req hybridVerifiedEnterRoundBatchRequest
		if decodeLabRequest(w, r, &req) != nil ||
			req.ToRound <= req.FromRound ||
			req.ToRound-req.FromRound > pqwire.MaxExperimentalTimeoutSequenceRounds ||
			len(req.TimeoutQCs) != int(req.ToRound-req.FromRound) {
			labFail(w)
			return
		}
		certs := make([]pqwire.ExperimentalRoundTimeoutCertificate, 0, len(req.TimeoutQCs))
		for _, raw := range req.TimeoutQCs {
			qc, err := pqwire.ParseExperimentalRoundTimeoutCertificate(raw)
			if err != nil {
				labFail(w)
				return
			}
			certs = append(certs, qc)
		}
		if j.enterRounds(req.FromRound, req.ToRound, certs) != nil {
			labFail(w)
			return
		}
		labJSON(w, j.snapshot())
	})
	mux.HandleFunc("/verified/propose", func(w http.ResponseWriter, r *http.Request) {
		var req hybridVerifiedProposalRequest
		if decodeLabRequest(w, r, &req) != nil {
			labFail(w)
			return
		}
		e, err := j.signProposed(s, req)
		if err != nil {
			labFail(w)
			return
		}
		raw, err := e.MarshalBinary()
		if err != nil {
			labFail(w)
			return
		}
		labJSON(w, signedReply{Evidence: raw})
	})
	for _, phase := range []pqwire.Purpose{pqwire.PurposePrevote, pqwire.PurposePrecommit} {
		phase := phase
		path := "/verified/prevote"
		if phase == pqwire.PurposePrecommit {
			path = "/verified/precommit"
		}
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			var req hybridVerifiedPhaseRequest
			if decodeLabRequest(w, r, &req) != nil {
				labFail(w)
				return
			}
			j.mu.Lock()
			ready := j.configured
			j.mu.Unlock()
			if !ready {
				labFail(w)
				return
			}
			voter, err := pqwire.NewExperimentalVerifiedCandidateSigner(
				s.key, j, req.Candidate.Header.Network,
				req.Candidate.Header.Epoch, req.Candidate.Header.Height,
			)
			if err != nil {
				labFail(w)
				return
			}
			var e pqwire.Evidence
			if phase == pqwire.PurposePrevote {
				if len(req.PrevoteQC) != 0 {
					labFail(w)
					return
				}
				e, err = voter.SignVerifiedPrevote(r.Context(), req.Candidate)
			} else {
				qc, parseErr := pqwire.ParseExperimentalPhaseCertificate(req.PrevoteQC)
				if parseErr != nil {
					labFail(w)
					return
				}
				e, err = voter.SignVerifiedPrecommit(r.Context(), req.Candidate, qc)
			}
			if err != nil {
				labFail(w)
				return
			}
			raw, err := e.MarshalBinary()
			if err != nil {
				labFail(w)
				return
			}
			labJSON(w, signedReply{Evidence: raw})
		})
	}
	mux.HandleFunc("/verified/advance", func(w http.ResponseWriter, r *http.Request) {
		var req hybridVerifiedAdvanceRequest
		if decodeLabRequest(w, r, &req) != nil {
			labFail(w)
			return
		}
		j.mu.Lock()
		ready := j.configured
		j.mu.Unlock()
		if !ready {
			labFail(w)
			return
		}
		locked, err := pqwire.NewExperimentalVerifiedCandidateSigner(
			s.key, j, req.Proof.Block.Header.Network,
			req.Proof.Block.Header.Epoch, req.Proof.Block.Header.Height,
		)
		if err != nil {
			labFail(w)
			return
		}
		if _, err := locked.AdvanceOnVerifiedExecutedPhaseCandidate(r.Context(), req.Proof); err != nil {
			labFail(w)
			return
		}
		labJSON(w, j.snapshot())
	})
	mux.HandleFunc("/verified/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			labFail(w)
			return
		}
		j.mu.Lock()
		ready := j.configured
		j.mu.Unlock()
		if !ready {
			labFail(w)
			return
		}
		labJSON(w, j.snapshot())
	})
	return mux
}

// Compile-time confirmation: no ordinary CAS/sign bypass on this
// protected-by-proof test journal. Real providers must not use it.
var _ pqwire.ExperimentalVerifiedCandidateJournal = (*hybridVerifiedJournal)(nil)
var _ pqwire.ExperimentalHeightAdvanceJournal = (*hybridVerifiedJournal)(nil)
