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
}

type testStrictProcessRequest struct {
	History  ExperimentalValidatorHistory
	Proposal ExperimentalUncommittedV3Proposal
	Phase    Purpose
	QC       *ExperimentalPhaseCertificate
	Advance  bool
	Propose  bool
	Round    uint64
	Tip      ExperimentalCheckpoint
	Root     [32]byte
}

type testStrictProcessResponse struct {
	Record []byte
	Vote   []byte
	Status string
}

type testStrictProcessReady struct {
	Key []byte
	PID int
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
	if out.Encode(testStrictProcessReady{Key: key.PublicKey().Bytes(), PID: os.Getpid()}) != nil {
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
	if out.Encode(node.pid) != nil {
		t.Fatal("floor readiness")
	}
	// Test-only, volatile proposal reservation. This is intentionally
	// NOT a production proposal journal or a crash-safe proposer API.
	proposed := make(map[[2]uint64]bool)
	for {
		var req testStrictProcessRequest
		if err := in.Decode(&req); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		if req.Propose {
			resp := testStrictProcessResponse{Status: "rejected"}
			current, stopped := node.runtime.Snapshot()
			c := req.Proposal
			slot := [2]uint64{c.Header.Height, req.Round}
			if !stopped && !req.Advance && req.QC == nil && !proposed[slot] &&
				c.Transition == nil && verifyAnchoredFloor(ctx, node.store, current) == nil &&
				verifyAnchoredFloor(ctx, node.disk, current) == nil {
				pk, err := ExperimentalScheduledProposer(c.Header.Network, c.Header.Epoch, c.Header.Height,
					req.Round, current.Parent.ActiveRosterRoot, init.History.Validators)
				target, hashErr := c.Header.Commitment()
				if err == nil && hashErr == nil && bytes.Equal(pk, key.PublicKey().Bytes()) {
					// Sign internally to use the existing complete verifier.
					// No proof is released until execution and ancestry pass.
					c.Proposal, err = SignExperimental(key, PurposeProposal, c.Header.Network,
						c.Header.Epoch, c.Header.Height, req.Round, target)
					anchor := ExperimentalLocalValidatorProposalAnchor{JournalDigest: current.Journal.Digest,
						GenesisPin: current.GenesisPin, Parent: current.Parent, ParentStateRoot: current.ParentRoot}
					h := req.History
					if err == nil {
						_, _, err = verifyLocalValidatorProposal(current.Journal, anchor, h.Genesis, h.Council,
							h.Validators, h.Accounts, h.Blocks, c)
					}
					if err == nil {
						resp.Vote, err = c.Proposal.MarshalBinary()
						if err != nil {
							t.Fatal(err)
						}
						proposed[slot] = true
						resp.Status = "proposal"
					}
				}
			}
			if out.Encode(resp) != nil {
				t.Fatal("proposal response")
			}
			continue
		}
		var rec ExperimentalAnchoredValidatorRecord
		var vote Evidence
		var err error
		if req.Advance {
			rec, err = node.runtime.Advance(ctx, req.History, req.Tip, req.Root, ExperimentalAnchoredOrdinary)
		} else {
			rec, vote, err = node.runtime.VoteAdmitted(ctx, req.History, req.Proposal, req.Phase, req.QC, ExperimentalAnchoredOrdinary)
		}
		resp := testStrictProcessResponse{Status: "ok"}
		switch err {
		case ErrExperimentalVoteAdmission:
			resp.Status = "rejected"
		case nil:
			if verifyAnchoredFloor(ctx, node.store, rec) != nil || verifyAnchoredFloor(ctx, node.disk, rec) != nil {
				t.Fatal("missing durable exact readback")
			}
			resp.Record, err = rec.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !req.Advance {
				resp.Vote, err = vote.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			}
		default:
			resp.Status = "fenced"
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
	for _, n := range nodes {
		if n.out.Encode(testStrictProcessInit{Pin: g.pin, History: h, Parent: parent, Root: root}) != nil {
			t.Fatal("initial public proof")
		}
		var pid int
		if err := n.in.Decode(&pid); err != nil || pid <= 0 || pids[pid] {
			t.Fatal("distinct floor PID", err)
		}
		pids[pid] = true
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
	call := func(i int, req testStrictProcessRequest, status string) testStrictProcessResponse {
		t.Helper()
		resp := exchange(i, req, status)
		n := nodes[i]
		if status != "ok" {
			if len(resp.Record) != 0 || len(resp.Vote) != 0 {
				t.Fatal("refusal returned evidence")
			}
			return resp
		}
		rec, err := ParseExperimentalAnchoredValidatorRecord(resp.Record)
		if err != nil || !bytes.Equal(rec.Journal.ValidatorPublicKey, n.ready.Key) {
			t.Fatal("wrong validator journal", err)
		}
		if floors[i].Journal.Revision != 0 &&
			(rec.Journal.Revision != floors[i].Journal.Revision+1 || rec.PreviousDigest != floors[i].Digest ||
				rec.Journal.PreviousDigest != floors[i].Journal.Digest) {
			t.Fatal("noncontiguous record")
		}
		floors[i] = rec
		return resp
	}
	accounts := f.accounts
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
		round := uint64(2)
		pk, err := ExperimentalScheduledProposer(g.network, 0, height, round, parent.ActiveRosterRoot, roster)
		if err != nil {
			t.Fatal(err)
		}
		leader := -1
		for i, n := range nodes {
			if bytes.Equal(n.ready.Key, pk) {
				leader = i
			}
		}
		if leader == -1 {
			t.Fatal("scheduled child absent")
		}
		c := ExperimentalUncommittedV3Proposal{Header: header, Transfers: transfers}
		req := testStrictProcessRequest{History: h, Proposal: c, Propose: true, Round: round}
		refuse := func(i int, r testStrictProcessRequest) {
			t.Helper()
			resp := exchange(i, r, "rejected")
			if len(resp.Record) != 0 || len(resp.Vote) != 0 {
				t.Fatal("rejected proposer released evidence")
			}
		}
		refuse((leader+1)%len(nodes), req)
		broken := req
		broken.Proposal.Header.StateRoot[0] ^= 1
		refuse(leader, broken)
		resp := exchange(leader, req, "proposal")
		proof, err := ParseBinary(resp.Vote)
		if err != nil || len(resp.Record) != 0 || proof.Round != round || proof.Height != height ||
			!bytes.Equal(proof.PublicKey, pk) || proof.Target != target ||
			proof.VerifyCryptographic(g.network, 0, PurposeProposal) != nil {
			t.Fatal("invalid process-owned scheduled proposal", err)
		}
		refuse(leader, req)
		c.Proposal = proof
		bad := c
		bad.Header.StateRoot[0] ^= 1
		_ = call(0, testStrictProcessRequest{History: h, Proposal: bad, Phase: PurposePrevote}, "rejected")
		phase := func(p Purpose, qc *ExperimentalPhaseCertificate) ExperimentalPhaseCertificate {
			t.Helper()
			var votes []Evidence
			for i := range nodes {
				resp := call(i, testStrictProcessRequest{History: h, Proposal: c, Phase: p, QC: qc}, "ok")
				e, err := ParseBinary(resp.Vote)
				if err != nil || !bytes.Equal(e.PublicKey, nodes[i].ready.Key) || e.Target != target ||
					e.VerifyCryptographic(g.network, 0, p) != nil {
					t.Fatal("invalid process-owned vote", err)
				}
				votes = append(votes, e)
			}
			if _, err := BuildExperimentalPhaseCertificate(p, g.network, 0, height, round, target, header.RosterRoot, roster, votes[:2]); err == nil {
				t.Fatal("two of four accepted")
			}
			// A different three-member subset certifies each height.
			// All four have reserved their own vote, so all can advance.
			omit := int(height) % len(nodes)
			quorum := append([]Evidence(nil), votes[:omit]...)
			quorum = append(quorum, votes[omit+1:]...)
			q, err := BuildExperimentalPhaseCertificate(p, g.network, 0, height, round, target, header.RosterRoot, roster, quorum)
			if err != nil {
				t.Fatal(err)
			}
			return q
		}
		pv := phase(PurposePrevote, nil)
		pc := phase(PurposePrecommit, &pv)
		h.Blocks = append(h.Blocks, ExperimentalV3OnlyProposedBlock{
			Executed: ExperimentalPhaseOnlyExecutedBlock{Header: header, Transfers: transfers,
				Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv, PrecommitQC: pc}},
			Proposal: proof,
		})
		parent.Height, parent.BlockHash = height, target
		if VerifyPinnedExperimentalV3OnlyChain(g.cert, g.pin, g.council, roster, f.accounts, h.Blocks, parent, nextRoot) != nil {
			t.Fatal("executed proof from independent process votes")
		}
		for i := range nodes {
			resp := call(i, testStrictProcessRequest{History: h, Advance: true, Tip: parent, Root: nextRoot}, "ok")
			if len(resp.Vote) != 0 || floors[i].Journal.Revision != 1+3*height || floors[i].Journal.State.Height != height+1 {
				t.Fatal("advance did not preserve journal lineage")
			}
		}
		accounts = nextAccounts
	}
	if len(pids) != 9 {
		t.Fatal("expected coordinator, four validators, four floor services")
	}
	for _, n := range nodes {
		if n.stdin.Close() != nil {
			t.Fatal("close request stream")
		}
		if err := n.cmd.Wait(); err != nil {
			t.Fatal("validator process cleanup", err)
		}
	}
	t.Log("ZSA3_ALL_PROCESS_OWNED_FOUR_VOTERS_EIGHT_CHILD_PIDS_H1_H2_PASS")
}
