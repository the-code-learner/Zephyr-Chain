//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"sync"
	"time"
)

const testStrictRoundDuration = 50 * time.Millisecond

type testStrictTimeoutEntry struct {
	done  chan struct{}
	reply testStrictProcessResponse
}

type testStrictTimeoutTimers struct {
	mu      sync.Mutex
	entries map[[32]byte]*testStrictTimeoutEntry
	ready   map[[32]byte]bool
}

func newTestStrictTimeoutTimers() *testStrictTimeoutTimers {
	return &testStrictTimeoutTimers{entries: make(map[[32]byte]*testStrictTimeoutEntry), ready: make(map[[32]byte]bool)}
}

// Operator-only arming in this lab. The timer belongs to the child;
// peer ingress never calls this function. One entry per canonical
// target and a hard total bound. No retry after an uncertain write.
// Evidence is published only after execute's strict CAS/readback.
func (m *testStrictTimeoutTimers) arm(ctx context.Context, r ExperimentalAnchoredValidatorRecord, req testStrictProcessRequest, execute func(testStrictProcessRequest) testStrictProcessResponse) bool {
	if ctx.Err() != nil || !req.Timeout || req.ReadTimeout || req.ReadReady || req.ReadAdvance || req.ReadFinal || req.RecoverFinal || req.CollectTimeout || req.Progress ||
		req.Propose || req.Advance || req.Deliver || req.Collect || req.Certify || req.QC != nil || req.Phase != 0 ||
		len(req.Relay) != 0 || req.Round < r.RoundFloor || req.Round >= MaxExperimentalCertifiedRound ||
		uint64(len(req.History.Blocks)) != r.Parent.Height || uint64(len(req.Timeouts)) != req.Round {
		return false
	}
	target, err := ExperimentalRoundTimeoutTarget(r.Parent, r.ParentRoot, req.Round)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries[target] != nil || len(m.entries) >= 2*MaxExperimentalCertifiedRound {
		return false
	}
	entry := &testStrictTimeoutEntry{done: make(chan struct{})}
	m.entries[target] = entry
	timer := time.NewTimer(testStrictRoundDuration)
	go func() {
		defer close(entry.done)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			entry.reply.Status = "fenced"
		case <-timer.C:
			if ctx.Err() != nil {
				entry.reply.Status = "fenced"
				return
			}
			entry.reply = execute(req)
		}
	}()
	return true
}

// Read-only bounded fetch. Reading the same completed entry cannot
// cause another journal mutation or new signature. Cache is volatile,
// and a restart cannot recreate lost evidence from a closed round.
func (m *testStrictTimeoutTimers) read(ctx context.Context, target [32]byte) testStrictProcessResponse {
	m.mu.Lock()
	entry := m.entries[target]
	m.mu.Unlock()
	if entry == nil {
		return testStrictProcessResponse{Status: "timeout-unavailable"}
	}
	select {
	case <-ctx.Done():
		return testStrictProcessResponse{Status: "timeout-unavailable"}
	case <-entry.done:
		return entry.reply
	}
}

// A validator, not the coordinator, pulls already-signed timeout
// receipts over the existing authenticated peer transport and builds
// a ZTC3 against its own current parent and genesis-installed roster.
// This remains a bounded test driver, not a general gossip protocol.
func (p *testStrictPeer) collectTimeout(ctx context.Context, roster []Validator, current ExperimentalAnchoredValidatorRecord, round uint64, timers *testStrictTimeoutTimers) testStrictProcessResponse {
	fail := testStrictProcessResponse{Status: "timeout-collection-failed"}
	target, err := ExperimentalRoundTimeoutTarget(current.Parent, current.ParentRoot, round)
	if err != nil || ctx.Err() != nil || current.GenesisPin != p.pin ||
		round >= MaxExperimentalCertifiedRound || len(roster) != 4 {
		return fail
	}
	var votes []Evidence
	var receipts []testStrictPhaseReceipt
	for _, member := range p.peers {
		var reply testStrictProcessResponse
		if bytes.Equal(member.Key, p.ready.Key) {
			reply = timers.read(ctx, target)
		} else {
			reply = p.send(ctx, member.Key, testStrictProcessRequest{ReadTimeout: true, TimeoutTarget: target})
		}
		if reply.Status == "transport-failed" || reply.Status == "timeout-unavailable" {
			continue
		}
		if reply.Status != "timeout" || reply.TimeoutQC != nil || reply.Phases != nil || len(reply.Receipts) != 0 {
			return fail
		}
		e, err := ParseBinary(reply.Vote)
		if err != nil || !bytes.Equal(e.PublicKey, member.Key) || e.Height != current.Parent.Height+1 ||
			e.Round != round || e.Target != target ||
			e.VerifyCryptographic(current.Parent.Network, current.Parent.ActiveEpoch, PurposeRoundTimeout) != nil {
			return fail
		}
		r, err := ParseExperimentalAnchoredValidatorRecord(reply.Record)
		if err != nil || r.GenesisPin != p.pin || r.Parent != current.Parent ||
			r.ParentRoot != current.ParentRoot || r.RoundFloor != round+1 ||
			!bytes.Equal(r.Journal.ValidatorPublicKey, member.Key) {
			return fail
		}
		votes = append(votes, e)
		receipts = append(receipts, testStrictPhaseReceipt{Record: reply.Record, Vote: reply.Vote})
	}
	if ctx.Err() != nil {
		return fail
	}
	q, err := BuildExperimentalRoundTimeoutCertificate(current.Parent, current.ParentRoot, round, roster, votes)
	if err != nil {
		if len(votes) < 3 {
			return testStrictProcessResponse{Status: "timeout-insufficient", Receipts: receipts}
		}
		return fail
	}
	if VerifyPinnedExperimentalRoundTimeoutCertificate(q, current.Parent, current.ParentRoot, roster) != nil {
		return fail
	}
	return testStrictProcessResponse{Status: "timeout-certified", TimeoutQC: &q, Receipts: receipts}
}
