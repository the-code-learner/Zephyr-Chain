//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"sort"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Private inherited pipes are a LAB control channel, not a network
// consensus protocol. The coordinator never receives a voting key.
type testStrictProcessInit struct {
	Pin     ExperimentalGenesisPin
	History ExperimentalValidatorHistory
	Parent  ExperimentalCheckpoint
	Root    [32]byte
	Peers   []testStrictProcessReady
}

type testStrictProcessRequest struct {
	History        ExperimentalValidatorHistory
	Proposal       ExperimentalUncommittedV3Proposal
	Phase          Purpose
	QC             *ExperimentalPhaseCertificate
	Advance        bool
	Deliver        bool
	Timeout        bool
	ReadTimeout    bool
	ReadReady      bool
	ReadAdvance    bool
	ReadFinal      bool
	RecoverFinal   bool
	CollectTimeout bool
	Progress       bool
	Collect        bool
	Certify        bool
	Propose        bool
	Round          uint64
	Tip            ExperimentalCheckpoint
	Root           [32]byte
	Relay          []byte
	Timeouts       []ExperimentalRoundTimeoutCertificate
	TimeoutTarget  [32]byte
	AdvanceFrom    [32]byte
}

type testStrictPhaseReceipt struct {
	Record []byte
	Vote   []byte
}

type testStrictProcessResponse struct {
	Record    []byte
	Vote      []byte
	Status    string
	Phases    *ExperimentalTwoPhaseCommit
	Receipts  []testStrictPhaseReceipt
	Advances  []testStrictPhaseReceipt
	Recovered int
	Final     *testStrictProcessRequest
	TimeoutQC *ExperimentalRoundTimeoutCertificate
	Prefix    []ExperimentalRoundTimeoutCertificate
}

type testStrictProcessReady struct {
	Key       []byte
	PID       int
	Transport []byte
	Addr      string
	Cert      []byte
}

func TestV3StrictProcessOwnedValidatorChild(t *testing.T) {
	if os.Getenv("ZEPHYR_STRICT_PROCESS_CHILD") != "1" {
		t.Skip("subprocess only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	out := json.NewEncoder(os.Stdout)
	in := json.NewDecoder(os.Stdin)
	peer, err := newTestStrictPeer(t, key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.listener.Close()
	if out.Encode(peer.ready) != nil {
		t.Fatal("public identity")
	}
	var init testStrictProcessInit
	if err := in.Decode(&init); err != nil {
		t.Fatal(err)
	}
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), init.Pin, init.Parent, init.Root)
	if err != nil {
		t.Fatal(err)
	}
	node := startTestHybridQuorumFloor(t, ctx, key, r, init.History, false)
	// All signing paths in this child require certified round admission.
	node.runtime, err = OpenExperimentalRoundCertifiedValidatorRuntime(ctx, node.runtime.dir, key, r, node.store)
	if err != nil {
		t.Fatal(err)
	}
	if peer.configure(init) != nil {
		t.Fatal("peer pins")
	}
	var operation sync.Mutex
	timers := newTestStrictTimeoutTimers()
	execute := func(req testStrictProcessRequest) testStrictProcessResponse {
		operation.Lock()
		defer operation.Unlock()
		if req.ReadAdvance {
			if !validTestStrictAdvanceRead(req) {
				return testStrictProcessResponse{Status: "rejected"}
			}
			current, stopped := node.runtime.Snapshot()
			if stopped || current.Parent != req.Tip || current.ParentRoot != req.Root ||
				current.PreviousDigest != req.AdvanceFrom || current.RoundFloor != 0 ||
				current.Journal.State.HasPrevote || current.Journal.State.HasPrecommit || current.Journal.State.Locked {
				return testStrictProcessResponse{Status: "advance-unavailable"}
			}
			// Exact read-only reopening checks local disk and external
			// floor. Never adopt an uncertain record or reserve again.
			if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, node.runtime.dir, current, node.store); err != nil ||
				verifyAnchoredFloor(ctx, node.disk, current) != nil {
				return testStrictProcessResponse{Status: "advance-unavailable"}
			}
			raw, err := current.MarshalBinary()
			if err != nil {
				return testStrictProcessResponse{Status: "advance-unavailable"}
			}
			return testStrictProcessResponse{Status: "advance-observed", Record: raw}
		}
		var rec ExperimentalAnchoredValidatorRecord
		var vote Evidence
		var err error
		if req.Timeout {
			if req.Propose || req.Advance || req.Collect || req.QC != nil || req.Phase != 0 || len(req.Relay) != 0 ||
				len(req.Proposal.Proposal.Signature) != 0 || req.Proposal.Header != (ExperimentalBlockHeader{}) ||
				len(req.Proposal.Transfers) != 0 || req.Proposal.Transition != nil {
				err = ErrExperimentalVoteAdmission
			} else {
				rec, vote, err = node.runtime.TimeoutRoundAdmitted(ctx, req.History, req.Round, ExperimentalAnchoredOrdinary, req.Timeouts)
			}
		} else if req.Propose {
			if req.Advance || req.QC != nil || req.Phase != 0 {
				err = ErrExperimentalVoteAdmission
			} else {
				rec, vote, err = node.runtime.ProposeRoundAdmitted(ctx, req.History, req.Proposal, req.Round, ExperimentalAnchoredOrdinary, req.Timeouts)
			}
		} else if req.Deliver {
			current, stopped := node.runtime.Snapshot()
			if stopped || !admitTestStrictCertifiedDelivery(current, req) {
				err = ErrExperimentalVoteAdmission
			} else if !peer.retainFinal(req) {
				// Public proof persistence failed; do not mutate the
				// signing journal or retry a potentially uncertain write.
				err = ErrExperimentalFencing
			} else {
				rec, err = node.runtime.Advance(ctx, req.History, req.Tip, req.Root, ExperimentalAnchoredOrdinary)
			}
		} else if req.Advance {
			rec, err = node.runtime.Advance(ctx, req.History, req.Tip, req.Root, ExperimentalAnchoredOrdinary)
		} else {
			rec, vote, err = node.runtime.VoteRoundAdmitted(ctx, req.History, req.Proposal, req.Phase, req.QC, ExperimentalAnchoredOrdinary, req.Timeouts)
		}
		resp := testStrictProcessResponse{Status: "ok"}
		switch err {
		case ErrExperimentalVoteAdmission:
			resp.Status = "rejected"
		case nil:
			if req.Propose {
				resp.Status = "proposal"
			} else if req.Timeout {
				resp.Status = "timeout"
			} else if req.Deliver {
				resp.Status = "advanced"
			}
			if verifyAnchoredFloor(ctx, node.store, rec) != nil || verifyAnchoredFloor(ctx, node.disk, rec) != nil {
				t.Fatal("missing durable exact readback")
			}
			resp.Record, err = rec.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !req.Advance && !req.Deliver {
				resp.Vote, err = vote.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			}
		default:
			resp.Status = "fenced"
		}
		return resp
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		peer.serve(ctx, execute, timers)
	}()
	defer func() {
		cancel()
		_ = peer.listener.Close()
		<-finished
	}()
	if out.Encode(node.pid) != nil {
		t.Fatal("floor and peer readiness")
	}
	var certifiedPrefix []ExperimentalRoundTimeoutCertificate
	var certifiedParent ExperimentalCheckpoint
	var certifiedRoot [32]byte
	for {
		var req testStrictProcessRequest
		if err := in.Decode(&req); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		var resp testStrictProcessResponse
		if len(req.Relay) != 0 {
			dst := bytes.Clone(req.Relay)
			req.Relay = nil
			resp = peer.send(ctx, dst, req)
		} else if req.RecoverFinal {
			resp = peer.recoverFinal(ctx, init.History.Validators, node.runtime, req, execute)
		} else if req.Progress {
			certifiedPrefix = nil
			resp = peer.progressRounds(ctx, init.History.Validators, node.runtime, timers, req, execute)
			if resp.Status == "rounds-ready" {
				current, stopped := node.runtime.Snapshot()
				if !stopped && current.RoundFloor == uint64(len(resp.Prefix)) {
					certifiedPrefix = resp.Prefix
					certifiedParent, certifiedRoot = current.Parent, current.ParentRoot
				}
			}
		} else if req.Certify {
			resp = peer.certifyCandidate(ctx, init.History.Validators, node.runtime, timers, req,
				certifiedParent, certifiedRoot, certifiedPrefix, execute)
		} else if req.ReadTimeout {
			resp = timers.read(ctx, req.TimeoutTarget)
		} else if req.CollectTimeout {
			current, stopped := node.runtime.Snapshot()
			resp = testStrictProcessResponse{Status: "timeout-collection-failed"}
			if !stopped {
				resp = peer.collectTimeout(ctx, init.History.Validators, current, req.Round, timers)
			}
		} else if req.Timeout {
			current, stopped := node.runtime.Snapshot()
			resp = testStrictProcessResponse{Status: "rejected"}
			if !stopped && timers.arm(ctx, current, req, execute) {
				resp.Status = "armed"
			}
		} else if req.Collect {
			resp = peer.collectTwoPhases(ctx, init.History.Validators, req, execute)
		} else {
			resp = execute(req)
		}
		if out.Encode(resp) != nil {
			t.Fatal("response pipe")
		}
	}
}

type testStrictProcessNode struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	in    *json.Decoder
	out   *json.Encoder
	ready testStrictProcessReady
}

func startTestStrictProcess(t *testing.T, ctx context.Context) *testStrictProcessNode {
	t.Helper()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3StrictProcessOwnedValidatorChild$")
	// The separate process group also contains the floor-service child.
	// Cleanup terminates the whole group if the test fails mid-protocol.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(os.Environ(), "ZEPHYR_STRICT_PROCESS_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.ProcessState == nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
		}
	})
	n := &testStrictProcessNode{cmd: cmd, stdin: stdin, in: json.NewDecoder(stdout), out: json.NewEncoder(stdin)}
	if err := n.in.Decode(&n.ready); err != nil || n.ready.PID != cmd.Process.Pid ||
		n.ready.PID == os.Getpid() || len(n.ready.Key) != PublicKeySize {
		t.Fatal("validator readiness", err)
	}
	return n
}

func TestV3ProcessOwnedValidatorStrictTwoHeights(t *testing.T) {
	for _, scenario := range []struct {
		name string
		dead int
	}{
		{"all-online", 0},
		{"one-validator-SIGKILL", 1},
		{"two-validators-SIGKILL", 2},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			testStrictProcessQuorumScenario(t, scenario.dead)
		})
	}
}

func testStrictProcessQuorumScenario(t *testing.T, dead int) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := testV3OnlyChain(t)
	g := f.genesis
	var nodes [4]*testStrictProcessNode
	roster := make([]Validator, 0, 4)
	pids := map[int]bool{os.Getpid(): true}
	for i := range nodes {
		nodes[i] = startTestStrictProcess(t, ctx)
		n := nodes[i]
		if pids[n.ready.PID] {
			t.Fatal("duplicate validator PID")
		}
		pids[n.ready.PID] = true
		roster = append(roster, Validator{PublicKey: n.ready.Key, Power: 1})
	}
	// Every active committee key is generated in a distinct child.
	// The coordinator owns only the research council/wallet fixture keys.
	var err error
	g.manifest, err = NewExperimentalGenesisManifest(g.manifest.ChainID, g.network, g.manifest.ReleaseDigest,
		g.manifest.ProtocolPolicyDigest, f.accounts, roster, g.council)
	if err != nil {
		t.Fatal(err)
	}
	g.pin.ManifestCommitment, err = g.manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	g.cert.Manifest = g.manifest
	g.cert.Approvals = nil
	for i := 0; i < 3; i++ {
		a, err := SignExperimentalGenesisApproval(g.authorities[i], g.manifest, uint16(i))
		if err != nil {
			t.Fatal(err)
		}
		g.cert.Approvals = append(g.cert.Approvals, a)
	}
	parent, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, roster, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: roster, Accounts: f.accounts}
	// In the one-outage scenario, deliberately kill the scheduled
	// H1 round-two proposer. Peer ordering is not roster ordering.
	// No child receives the fault choice or a destination round.
	if dead == 1 {
		missing, err := ExperimentalScheduledProposer(g.network, 0, 1, 2, parent.ActiveRosterRoot, roster)
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range nodes {
			if bytes.Equal(n.ready.Key, missing) {
				nodes[i], nodes[3] = nodes[3], nodes[i]
				break
			}
		}
	}
	peers := make([]testStrictProcessReady, 0, len(nodes))
	for _, n := range nodes {
		peers = append(peers, n.ready)
	}
	for _, n := range nodes {
		if n.out.Encode(testStrictProcessInit{Pin: g.pin, History: h, Parent: parent, Root: root, Peers: peers}) != nil {
			t.Fatal("initial public proof")
		}
		var pid int
		if err := n.in.Decode(&pid); err != nil || pid <= 0 || pids[pid] {
			t.Fatal("distinct floor PID", err)
		}
		pids[pid] = true
	}
	// The initial roster and public pins stay unchanged. Kill complete
	// process groups after bootstrap; their TCP endpoints really vanish.
	live := len(nodes) - dead
	for i := live; i < len(nodes); i++ {
		n := nodes[i]
		if err := syscall.Kill(-n.cmd.Process.Pid, syscall.SIGKILL); err != nil {
			t.Fatal("fault injection", err)
		}
		_ = n.stdin.Close()
		err := n.cmd.Wait()
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal("expected SIGKILL", err)
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			t.Fatal("unexpected exit status", status)
		}
	}
	var floors [4]ExperimentalAnchoredValidatorRecord
	exchange := func(i int, req testStrictProcessRequest, status string) testStrictProcessResponse {
		t.Helper()
		n := nodes[i]
		if n.out.Encode(req) != nil {
			t.Fatal("request")
		}
		var resp testStrictProcessResponse
		if err := n.in.Decode(&resp); err != nil || resp.Status != status {
			t.Fatal("validator response", i, resp.Status, err)
		}
		return resp
	}
	acceptRecord := func(i int, raw []byte) {
		t.Helper()
		rec, err := ParseExperimentalAnchoredValidatorRecord(raw)
		if err != nil || !bytes.Equal(rec.Journal.ValidatorPublicKey, nodes[i].ready.Key) {
			t.Fatal("wrong validator journal", err)
		}
		if floors[i].Journal.Revision != 0 &&
			(rec.Journal.Revision != floors[i].Journal.Revision+1 || rec.PreviousDigest != floors[i].Digest ||
				rec.Journal.PreviousDigest != floors[i].Journal.Digest) {
			t.Fatal("noncontiguous record")
		}
		floors[i] = rec
	}
	callFrom := func(source, i int, req testStrictProcessRequest, status string) testStrictProcessResponse {
		t.Helper()
		if source != i {
			req.Relay = nodes[i].ready.Key
		}
		resp := exchange(source, req, status)
		if status != "ok" && status != "proposal" && status != "timeout" {
			if len(resp.Record) != 0 || len(resp.Vote) != 0 {
				t.Fatal("refusal returned evidence")
			}
			return resp
		}
		acceptRecord(i, resp.Record)
		return resp
	}

	call := func(i int, req testStrictProcessRequest, status string) testStrictProcessResponse {
		t.Helper()
		return callFrom(i, i, req, status)
	}
	accounts := f.accounts
	var proposalCount [4]uint64
	var timeoutCount [4]uint64
	var certifiedTimeouts int
	for height := uint64(1); height <= 2; height++ {
		tx, err := SignExperimentalTransfer(f.walletKeys[0], g.network, 0, height, height, 1, f.walletKeys[1].PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		transfers := []ExperimentalTransfer{tx}
		body, err := ExperimentalTransfersRoot(g.network, 0, height, transfers)
		if err != nil {
			t.Fatal(err)
		}
		nextAccounts, nextRoot, err := ExecuteExperimentalTransfers(g.network, 0, height, accounts, transfers)
		if err != nil {
			t.Fatal(err)
		}
		header := ExperimentalBlockHeader{Network: g.network, Epoch: 0, Height: height,
			ParentHash: parent.BlockHash, StateRoot: nextRoot, TransfersRoot: body, RosterRoot: parent.ActiveRosterRoot}
		target, err := header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		// All children receive the same start command, with no round
		// choice, availability set or selected proposer.
		var round uint64
		leader := -1
		var pk []byte
		progress := testStrictProcessRequest{History: h, Progress: true}
		_ = callFrom(0, 1, progress, "rejected")
		_ = callFrom(0, 1, testStrictProcessRequest{History: h, Timeout: true}, "rejected")
		for i := 0; i < live; i++ {
			if nodes[i].out.Encode(progress) != nil {
				t.Fatal("start independent round loop")
			}
		}
		var timeouts []ExperimentalRoundTimeoutCertificate
		var firstReceipt testStrictPhaseReceipt
		for i := 0; i < live; i++ {
			var resp testStrictProcessResponse
			if err := nodes[i].in.Decode(&resp); err != nil {
				t.Fatal("independent round loop reply", i, err)
			}
			if i == 0 && live > 2 {
				round = uint64(len(resp.Prefix))
				if round < testStrictMinProbeRound || round >= MaxExperimentalCertifiedRound ||
					(dead == 1 && height == 1 && round <= testStrictMinProbeRound) {
					t.Fatal("invalid independently selected round", round)
				}
				pk, err = ExperimentalScheduledProposer(g.network, 0, height, round, parent.ActiveRosterRoot, roster)
				if err != nil {
					t.Fatal(err)
				}
				for k, n := range nodes[:live] {
					if bytes.Equal(n.ready.Key, pk) {
						leader = k
					}
				}
				if leader == -1 {
					t.Fatal("selected proposer is unavailable")
				}
			}
			want, count := "rounds-ready", int(round)
			if live == 2 {
				want, count = "rounds-insufficient", 1
			}
			if resp.Status != want || len(resp.Receipts) != count ||
				len(resp.Record) != 0 || len(resp.Vote) != 0 || resp.TimeoutQC != nil || resp.Phases != nil {
				t.Fatal("round loop result", i, resp.Status)
			}
			for r, receipt := range resp.Receipts {
				acceptRecord(i, receipt.Record)
				vote, err := ParseBinary(receipt.Vote)
				timeoutTarget, targetErr := ExperimentalRoundTimeoutTarget(parent, root, uint64(r))
				if err != nil || targetErr != nil || !bytes.Equal(vote.PublicKey, nodes[i].ready.Key) ||
					vote.Height != height || vote.Round != uint64(r) || vote.Target != timeoutTarget ||
					vote.VerifyCryptographic(g.network, 0, PurposeRoundTimeout) != nil ||
					floors[i].RoundFloor != uint64(r+1) || floors[i].Journal.State.HasPrevote ||
					floors[i].Journal.State.HasPrecommit || floors[i].Journal.State.Locked {
					t.Fatal("invalid independent timeout receipt", i, r, err)
				}
				timeoutCount[i]++
				if i == 1 && r == 0 {
					firstReceipt = receipt
				}
			}
			if live == 2 {
				if len(resp.Prefix) != 0 {
					t.Fatal("two live voters certified a round")
				}
			} else {
				if len(resp.Prefix) != int(round) {
					t.Fatal("incomplete independent prefix")
				}
				for r, q := range resp.Prefix {
					if q.Round != uint64(r) || VerifyPinnedExperimentalRoundTimeoutCertificate(q, parent, root, roster) != nil {
						t.Fatal("invalid independent timeout certificate", i, r)
					}
				}
				if i == leader {
					timeouts = resp.Prefix
				}
			}
		}
		// Cached reads are idempotent and do not cause another signature.
		timeoutTarget, err := ExperimentalRoundTimeoutTarget(parent, root, 0)
		if err != nil {
			t.Fatal(err)
		}
		cached := exchange(0, testStrictProcessRequest{ReadTimeout: true, TimeoutTarget: timeoutTarget, Relay: nodes[1].ready.Key}, "timeout")
		if !bytes.Equal(cached.Record, firstReceipt.Record) || !bytes.Equal(cached.Vote, firstReceipt.Vote) {
			t.Fatal("cached timeout changed")
		}
		_ = exchange(0, testStrictProcessRequest{History: h, Timeout: true}, "rejected")
		if live == 2 {
			if len(h.Blocks) != 0 || parent.Height != 0 {
				t.Fatal("insufficient timeout quorum advanced history")
			}
			_ = call(0, testStrictProcessRequest{History: h, Propose: true, Round: 1,
				Proposal: ExperimentalUncommittedV3Proposal{Header: header, Transfers: transfers}}, "rejected")
			_ = call(0, testStrictProcessRequest{History: h, Certify: true,
				Proposal: ExperimentalUncommittedV3Proposal{Header: header, Transfers: transfers}}, "rejected")
			break
		}
		if len(timeouts) != int(round) {
			t.Fatal("missing scheduled leader prefix")
		}
		certifiedTimeouts += len(timeouts)
		readyTarget, err := ExperimentalRoundTimeoutTarget(parent, root, round)
		if err != nil {
			t.Fatal(err)
		}
		followerIndex := (leader + 1) % live
		_ = callFrom(followerIndex, leader, testStrictProcessRequest{ReadReady: true, TimeoutTarget: readyTarget}, "leader-ready")
		_ = callFrom(leader, followerIndex, testStrictProcessRequest{ReadReady: true, TimeoutTarget: readyTarget}, "leader-not-ready")
		c := ExperimentalUncommittedV3Proposal{Header: header, Transfers: transfers}
		req := testStrictProcessRequest{History: h, Proposal: c, Propose: true, Round: round, Timeouts: timeouts}
		refuse := func(i int, r testStrictProcessRequest) {
			t.Helper()
			resp := exchange(i, r, "rejected")
			if len(resp.Record) != 0 || len(resp.Vote) != 0 {
				t.Fatal("rejected proposer released evidence")
			}
		}
		refuse((leader+1)%live, req)
		missing := req
		missing.Timeouts = nil
		refuse(leader, missing)
		broken := req
		broken.Proposal.Header.StateRoot[0] ^= 1
		refuse(leader, broken)
		// A single unsigned candidate command. The proposer uses
		// its own previously verified prefix, not one supplied by us.
		certify := testStrictProcessRequest{History: h, Proposal: c, Certify: true}
		refuse((leader+1)%live, certify)
		remote := certify
		_ = callFrom(followerIndex, leader, remote, "rejected")
		badCandidate := certify
		badCandidate.Proposal.Header.StateRoot[0] ^= 1
		refuse(leader, badCandidate)
		injected := certify
		injected.Timeouts = timeouts
		refuse(leader, injected)
		wantDelivery, wantAdvances := "candidate-delivered", live
		missed := -1
		if height == 2 {
			wantDelivery, wantAdvances = "candidate-partial", live-1
			for i := 0; i < live; i++ {
				if i != leader {
					missed = i
					break
				}
			}
		}
		collected := exchange(leader, certify, wantDelivery)
		if collected.Phases == nil || len(collected.Receipts) != 2*live || len(collected.Advances) != wantAdvances ||
			len(collected.Record) == 0 || len(collected.Vote) == 0 ||
			VerifyPinnedExperimentalTwoPhaseCommit(*collected.Phases, header, header.RosterRoot, roster) != nil {
			t.Fatal("leader returned invalid candidate certification")
		}
		acceptRecord(leader, collected.Record)
		proposalCount[leader]++
		proof, err := ParseBinary(collected.Vote)
		if err != nil || !floors[leader].Journal.State.HasPrevote ||
			floors[leader].Journal.State.LastPrevoteTarget != target || floors[leader].Journal.State.LastPrevoteRound != round ||
			proof.Round != round || proof.Height != height ||
			!bytes.Equal(proof.PublicKey, pk) || proof.Target != target ||
			proof.VerifyCryptographic(g.network, 0, PurposeProposal) != nil {
			t.Fatal("invalid process-owned scheduled proposal", err)
		}
		refuse(leader, certify)
		c.Proposal = proof
		bad := c
		bad.Header.StateRoot[0] ^= 1
		// Negative requests after certification must not change any
		// journal or release a second signature.
		_ = callFrom((leader+2)%live, followerIndex, testStrictProcessRequest{History: h, Proposal: c, Phase: PurposePrevote, Timeouts: timeouts}, "rejected")
		_ = callFrom(leader, followerIndex, testStrictProcessRequest{History: h, Proposal: bad, Phase: PurposePrevote, Timeouts: timeouts}, "rejected")
		pv, pc := collected.Phases.PrevoteQC, collected.Phases.PrecommitQC
		ordered := append([]Validator(nil), roster...)
		sort.Slice(ordered, func(i, j int) bool {
			return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
		})
		for phaseIndex, cert := range []ExperimentalPhaseCertificate{pv, pc} {
			purpose := []Purpose{PurposePrevote, PurposePrecommit}[phaseIndex]
			if cert.Round != round || len(cert.Signers) != 3 {
				t.Fatal("incorrect leader quorum")
			}
			for i := 0; i < live; i++ {
				receipt := collected.Receipts[phaseIndex*live+i]
				acceptRecord(i, receipt.Record)
				vote, err := ParseBinary(receipt.Vote)
				if err != nil || !bytes.Equal(vote.PublicKey, nodes[i].ready.Key) ||
					vote.Height != height || vote.Round != round || vote.Target != target ||
					vote.VerifyCryptographic(g.network, 0, purpose) != nil {
					t.Fatal("incorrect collected vote", err)
				}
				included := false
				for _, signer := range cert.Signers {
					if bytes.Equal(ordered[signer.Index].PublicKey, vote.PublicKey) {
						included = bytes.Equal(signer.Signature, vote.Signature)
					}
				}
				if included != (dead != 0 || i != int(height)%len(nodes)) {
					t.Fatal("leader QC did not use expected actual receipt subset")
				}
			}
		}
		h.Blocks = append(h.Blocks, ExperimentalV3OnlyProposedBlock{
			Executed: ExperimentalPhaseOnlyExecutedBlock{Header: header, Transfers: transfers,
				Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv, PrecommitQC: pc}},
			Proposal: proof,
		})
		parent.Height, parent.BlockHash = height, target
		if VerifyPinnedExperimentalV3OnlyChain(g.cert, g.pin, g.council, roster, f.accounts, h.Blocks, parent, nextRoot) != nil {
			t.Fatal("executed proof from independent process votes")
		}
		// Every remote H1 delivery ACK is intentionally discarded
		// after durable advancement, while H2 uses normal delivery.
		wantRecovered := 0
		if height == 1 {
			wantRecovered = live - 1
		}
		if collected.Recovered != wantRecovered {
			t.Fatal("wrong number of read-only ACK reconciliations", collected.Recovered, wantRecovered)
		}
		// All advances were delivered directly. Read-only reconciliation
		// must not generate an extra revision or another vote.
		seenAdvance := make(map[int]bool)
		for _, receipt := range collected.Advances {
			record, err := ParseExperimentalAnchoredValidatorRecord(receipt.Record)
			i := -1
			for k, n := range nodes[:live] {
				if bytes.Equal(record.Journal.ValidatorPublicKey, n.ready.Key) {
					i = k
				}
			}
			if err != nil || i < 0 || i == missed || seenAdvance[i] {
				t.Fatal("unexpected advance identity", i, err)
			}
			seenAdvance[i] = true
			acceptRecord(i, receipt.Record)
			if len(receipt.Vote) != 0 || floors[i].Journal.Revision != 1+3*height+proposalCount[i]+timeoutCount[i] ||
				floors[i].Journal.State.Height != height+1 || floors[i].RoundFloor != 0 ||
				floors[i].Parent != parent || floors[i].ParentRoot != nextRoot {
				t.Fatal("direct delivery did not preserve journal lineage")
			}
		}
		if missed >= 0 {
			// A genuinely missing block is NOT a lost delivery ACK.
			// The leader must have retained its valid QC and reported
			// partial delivery. The receiver pulls the proof itself.
			prior := floors[missed]
			if !prior.Journal.State.Locked || prior.Parent.Height+1 != height {
				t.Fatal("missing recipient was not locked at predecessor")
			}
			observe := testStrictProcessRequest{ReadAdvance: true, Tip: parent, Root: nextRoot,
				AdvanceFrom: prior.Digest, Relay: nodes[missed].ready.Key}
			_ = exchange(leader, observe, "advance-unavailable")
			_ = callFrom(leader, missed, testStrictProcessRequest{RecoverFinal: true}, "rejected")
			unknown := parent
			unknown.BlockHash[0] ^= 1
			_ = callFrom(missed, leader, testStrictProcessRequest{ReadFinal: true, Tip: unknown}, "final-unavailable")
			_ = callFrom(missed, leader, testStrictProcessRequest{ReadFinal: true, Tip: parent, Deliver: true}, "rejected")
			_ = callFrom(missed, leader, testStrictProcessRequest{ReadFinal: true, Tip: parent}, "final-unavailable")
			replica := -1
			for i := 0; i < live; i++ {
				if i != leader && i != missed && seenAdvance[i] {
					replica = i
					break
				}
			}
			if replica < 0 {
				t.Fatal("no surviving proof replica")
			}
			replicated := callFrom(missed, replica, testStrictProcessRequest{ReadFinal: true, Tip: parent}, "final-proof")
			if replicated.Final == nil || replicated.Final.Tip != parent || replicated.Final.Root != nextRoot ||
				VerifyPinnedExperimentalV3OnlyChain(g.cert, g.pin, g.council, roster, f.accounts,
					replicated.Final.History.Blocks, parent, nextRoot) != nil {
				t.Fatal("replica returned invalid proof")
			}
			recovered := exchange(missed, testStrictProcessRequest{RecoverFinal: true}, "advanced")
			acceptRecord(missed, recovered.Record)
			if len(recovered.Vote) != 0 || floors[missed].Parent != parent || floors[missed].ParentRoot != nextRoot ||
				floors[missed].RoundFloor != 0 || floors[missed].Journal.Revision != 1+3*height+proposalCount[missed]+timeoutCount[missed] {
				t.Fatal("pulled proof did not advance exact lineage")
			}
			_ = exchange(missed, testStrictProcessRequest{RecoverFinal: true}, "rejected")
			t.Log("ZAR3_MISSED_BLOCK_REPLICA_PULL_EXACT_ADVANCE_PASS")
		}
		replay := testStrictProcessRequest{History: h, Deliver: true, Tip: parent, Root: nextRoot}
		_ = callFrom(followerIndex, (leader+2)%live, replay, "rejected")
		_ = callFrom(leader, followerIndex, replay, "rejected")
		read := testStrictProcessRequest{ReadAdvance: true, Tip: parent, Root: nextRoot,
			AdvanceFrom: floors[followerIndex].PreviousDigest, Relay: nodes[followerIndex].ready.Key}
		for attempt := 0; attempt < 2; attempt++ {
			observed := exchange(leader, read, "advance-observed")
			record, err := ParseExperimentalAnchoredValidatorRecord(observed.Record)
			if err != nil || len(observed.Vote) != 0 || !equalAnchoredValidator(record, floors[followerIndex]) {
				t.Fatal("read-only reconciliation changed record", err)
			}
		}
		wrong := read
		wrong.AdvanceFrom[0] ^= 1
		_ = exchange(leader, wrong, "advance-unavailable")
		wrong = read
		wrong.Root[0] ^= 1
		_ = exchange(leader, wrong, "advance-unavailable")
		wrong = read
		wrong.Deliver = true
		_ = exchange(leader, wrong, "rejected")
		accounts, root = nextAccounts, nextRoot
	}
	if len(pids) != 9 {
		t.Fatal("expected coordinator, four validators, four floor services")
	}
	for _, n := range nodes[:live] {
		if n.stdin.Close() != nil {
			t.Fatal("close request stream")
		}
		if err := n.cmd.Wait(); err != nil {
			t.Fatal("validator process cleanup", err)
		}
	}
	if dead == 2 {
		t.Log("ZAR3_TWO_UNAVAILABLE_NO_TIMEOUT_QUORUM_PASS")
	} else if dead == 1 {
		if parent.Height != 2 || certifiedTimeouts < 2 {
			t.Fatal("surviving quorum did not execute both heights")
		}
		t.Log("ZAR3_ONE_UNAVAILABLE_CERTIFIED_ROUND_TWO_HEIGHT_QUORUM_PASS")
	} else {
		if certifiedTimeouts < 2 {
			t.Fatal("missing certified round changes")
		}
		t.Log("ZAR3_LOST_ACK_AND_MISSED_BLOCK_PULL_H1_H2_PASS")
	}
}
