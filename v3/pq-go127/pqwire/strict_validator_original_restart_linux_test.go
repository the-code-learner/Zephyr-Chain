//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type testRestartIdentity struct {
	Voter  []byte
	Client []byte
	PID    int
}

type testRestartConfig struct {
	Expected []byte
	History  ExperimentalValidatorHistory
	Floor    testHybridFloorProcessReady
}

// Disposable test-only seed storage. No production key-file format,
// encryption, HSM or protection from another process with the same UID.
func testRestartKey(t *testing.T, path string, fresh bool) *mldsa.PrivateKey {
	t.Helper()
	if fresh {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		seed := key.Bytes()
		n, err := f.Write(seed)
		clear(seed)
		if err != nil || n != mldsa.PrivateKeySize || f.Sync() != nil || f.Close() != nil {
			t.Fatal("seed persistence")
		}
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if dir.Sync() != nil || dir.Close() != nil {
			t.Fatal("seed directory persistence")
		}
		return key
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 || st.Size() != mldsa.PrivateKeySize {
		t.Fatal("invalid seed file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, mldsa.PrivateKeySize+1))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestV3OriginalValidatorRestartChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_RESTART_TEST_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	fresh := os.Getenv("ZEPHYR_RESTART_TEST_FRESH") == "1"
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	key := testRestartKey(t, filepath.Join(dir, "vote.seed"), fresh)
	client := testRestartKey(t, filepath.Join(dir, "client.seed"), fresh)
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	if out.Encode(testRestartIdentity{Voter: key.PublicKey().Bytes(), Client: client.PublicKey().Bytes(), PID: os.Getpid()}) != nil {
		t.Fatal("public identity")
	}
	var cfg testRestartConfig
	if err := in.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	r, err := ParseExperimentalAnchoredValidatorRecord(cfg.Expected)
	if err != nil || !bytes.Equal(r.Journal.ValidatorPublicKey, key.PublicKey().Bytes()) {
		t.Fatal("independent opening record")
	}
	journalDir := filepath.Join(dir, "journal")
	if fresh {
		if os.Mkdir(journalDir, 0o700) != nil || ProvisionExperimentalAnchoredValidator(journalDir, r, cfg.History) != nil {
			t.Fatal("one-time enrollment")
		}
	}
	cert, err := x509.ParseCertificate(cfg.Floor.Cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	store, err := NewExperimentalHybridAnchoredFloorStore(cfg.Floor.Addr, "localhost", roots, r.GenesisPin, r.Journal.ValidatorPublicKey, client, cfg.Floor.Key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, journalDir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	if out.Encode("OPEN_EXACT") != nil {
		t.Fatal("opening response")
	}
	for {
		var req testStrictProcessRequest
		if err := in.Decode(&req); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		var next ExperimentalAnchoredValidatorRecord
		var vote Evidence
		if req.Advance {
			records, err := v.CatchUpOrdinaryFromArchive(ctx, filepath.Join(dir, "public-archive"), req.Tip, req.Root)
			resp := testStrictProcessResponse{Status: "fenced"}
			if err == nil && len(records) > 0 {
				if verifyAnchoredFloor(ctx, store, records[len(records)-1]) != nil {
					t.Fatal("missing external confirmation")
				}
				resp.Status = "ok"
			}
			for _, record := range records {
				raw, err := record.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				resp.Advances = append(resp.Advances, testStrictPhaseReceipt{Record: raw})
			}
			if out.Encode(resp) != nil {
				t.Fatal("archive catchup reply")
			}
			continue
		} else {
			next, vote, err = v.VoteAdmitted(ctx, req.History, req.Proposal, req.Phase, req.QC, ExperimentalAnchoredOrdinary)
		}
		resp := testStrictProcessResponse{Status: "fenced"}
		if err == nil {
			if verifyAnchoredFloor(ctx, store, next) != nil {
				t.Fatal("missing external confirmation")
			}
			resp.Status = "ok"
			resp.Record, err = next.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !req.Advance {
				resp.Vote, err = vote.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		if out.Encode(resp) != nil {
			t.Fatal("reply")
		}
	}
}

func TestV3OriginalValidatorProcessRestartCatchup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil {
		t.Fatal("private lab directory")
	}
	archive := filepath.Join(dir, "public-archive")
	if os.Mkdir(archive, 0o700) != nil {
		t.Fatal("public archive directory")
	}
	var child *exec.Cmd
	var stdin io.WriteCloser
	var in *json.Decoder
	var out *json.Encoder
	defer func() {
		if child != nil && child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	launch := func(fresh string) testRestartIdentity {
		t.Helper()
		child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3OriginalValidatorRestartChild$")
		child.Env = append(os.Environ(), "ZEPHYR_RESTART_TEST_DIR="+dir, "ZEPHYR_RESTART_TEST_FRESH="+fresh)
		var err error
		stdin, err = child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		in, out = json.NewDecoder(stdout), json.NewEncoder(stdin)
		var identity testRestartIdentity
		if err := in.Decode(&identity); err != nil || identity.PID != child.Process.Pid ||
			len(identity.Voter) != PublicKeySize || len(identity.Client) != PublicKeySize {
			t.Fatal("public readiness", err)
		}
		return identity
	}
	identity := launch("1")
	f := testV3OnlyChain(t)
	g := f.genesis
	roster := append([]Validator(nil), f.rosterA...)
	roster[3].PublicKey = identity.Voter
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
	g.cert.Manifest, g.cert.Approvals = g.manifest, nil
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
	initial, err := NewExperimentalAnchoredValidatorRecord(identity.Voter, g.pin, parent, root)
	if err != nil {
		t.Fatal(err)
	}
	floorDir := t.TempDir()
	if os.Chmod(floorDir, 0o700) != nil || ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, initial, h, false) != nil {
		t.Fatal("one-time external enrollment")
	}
	raw, err := initial.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(t.TempDir(), "public-pin")
	if os.WriteFile(pinPath, raw, 0o600) != nil {
		t.Fatal("public pin")
	}
	floor := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3HybridFloorLostAckChild$")
	floor.Env = append(os.Environ(), "ZEPHYR_HYBRID_FLOOR_DIR="+floorDir, "ZEPHYR_HYBRID_FLOOR_PIN="+pinPath,
		"ZEPHYR_HYBRID_FLOOR_CLIENT="+base64.StdEncoding.EncodeToString(identity.Client), "ZEPHYR_HYBRID_FLOOR_NORMAL=1")
	stdout, err := floor.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := floor.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = floor.Process.Kill()
		_ = floor.Wait()
	}()
	var ready testHybridFloorProcessReady
	if err := json.NewDecoder(stdout).Decode(&ready); err != nil || ready.PID != floor.Process.Pid {
		t.Fatal("floor readiness", err)
	}
	cfg := testRestartConfig{Expected: raw, History: h, Floor: ready}
	open := func() {
		t.Helper()
		if out.Encode(cfg) != nil {
			t.Fatal("opening config")
		}
		var ack string
		if err := in.Decode(&ack); err != nil || ack != "OPEN_EXACT" {
			t.Fatal("opening acknowledgement", err)
		}
	}
	open()
	if child.Process.Kill() != nil {
		t.Fatal("SIGKILL")
	}
	exit, ok := child.Wait().(*exec.ExitError)
	if !ok {
		t.Fatal("expected SIGKILL")
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("wrong termination", status)
	}
	_ = stdin.Close()
	local := NewExperimentalLocalAnchoredFloorStore(floorDir)
	if verifyAnchoredFloor(ctx, local, initial) != nil {
		t.Fatal("offline identity floor altered")
	}
	// Three surviving strict runtimes form actual phase certificates.
	var survivors [3]testHybridQuorumFloor
	for i := range survivors {
		r, err := NewExperimentalAnchoredValidatorRecord(f.validatorA[i].PublicKey().Bytes(), g.pin, parent, root)
		if err != nil {
			t.Fatal(err)
		}
		survivors[i] = startTestHybridQuorumFloor(t, ctx, f.validatorA[i], r, h, false)
	}
	accounts := f.accounts
	var tips [2]ExperimentalCheckpoint
	var rootsAt [2][32]byte
	var candidate ExperimentalUncommittedV3Proposal
	for height := uint64(1); height <= 3; height++ {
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
		round := uint64(2)
		for ; round < 256; round++ {
			pk, err := ExperimentalScheduledProposer(g.network, 0, height, round, header.RosterRoot, roster)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pk, identity.Voter) {
				break
			}
		}
		if round == 256 {
			t.Fatal("no surviving scheduled proposer")
		}
		candidate = ExperimentalUncommittedV3Proposal{Header: header, Transfers: transfers,
			Proposal: testSignScheduledV3Proposal(t, header, roster, f.validatorA[:3], round)}
		if height == 3 {
			break
		}
		target, err := header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		phase := func(p Purpose, qc *ExperimentalPhaseCertificate) ExperimentalPhaseCertificate {
			t.Helper()
			var votes []Evidence
			for _, node := range survivors {
				r, e, err := node.runtime.VoteAdmitted(ctx, h, candidate, p, qc, ExperimentalAnchoredOrdinary)
				if err != nil || verifyAnchoredFloor(ctx, node.store, r) != nil {
					t.Fatal("survivor vote", err)
				}
				votes = append(votes, e)
			}
			q, err := BuildExperimentalPhaseCertificate(p, g.network, 0, height, round, target, header.RosterRoot, roster, votes)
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
			Proposal: candidate.Proposal,
		})
		parent.Height, parent.BlockHash = height, target
		for _, node := range survivors {
			if _, err := node.runtime.Advance(ctx, h, parent, nextRoot, ExperimentalAnchoredOrdinary); err != nil {
				t.Fatal(err)
			}
		}
		tips[height-1], rootsAt[height-1] = parent, nextRoot
		if RetainExperimentalLocalFinalityProof(archive, g.pin, ExperimentalFinalityProof{History: h, Tip: parent, Root: nextRoot}) != nil {
			t.Fatal("retain surviving quorum proof")
		}
		accounts = nextAccounts
	}
	restarted := launch("0")
	if restarted.PID == identity.PID || !bytes.Equal(restarted.Voter, identity.Voter) || !bytes.Equal(restarted.Client, identity.Client) {
		t.Fatal("restart did not preserve both private identities")
	}
	open()
	prior := initial
	call := func(req testStrictProcessRequest) testStrictProcessResponse {
		t.Helper()
		if out.Encode(req) != nil {
			t.Fatal("restart request")
		}
		var resp testStrictProcessResponse
		if err := in.Decode(&resp); err != nil || resp.Status != "ok" {
			t.Fatal("restart response", resp.Status, err)
		}
		next, err := ParseExperimentalAnchoredValidatorRecord(resp.Record)
		if err != nil || next.PreviousDigest != prior.Digest || next.Journal.PreviousDigest != prior.Journal.Digest ||
			next.Journal.Revision != prior.Journal.Revision+1 || verifyAnchoredFloor(ctx, local, next) != nil {
			t.Fatal("restart journal lineage", err)
		}
		prior = next
		return resp
	}
	// One independently pinned destination, no per-height history
	// supplied through the control pipe. The restarted child loads
	// the public archive and confirms each CAS in ascending order.
	if out.Encode(testStrictProcessRequest{Tip: tips[1], Root: rootsAt[1], Advance: true}) != nil {
		t.Fatal("archive catchup command")
	}
	var learned testStrictProcessResponse
	if err := in.Decode(&learned); err != nil || learned.Status != "ok" || len(learned.Advances) != 2 ||
		len(learned.Vote) != 0 || len(learned.Record) != 0 {
		t.Fatal("archive catchup response", learned.Status, err)
	}
	for i, receipt := range learned.Advances {
		next, err := ParseExperimentalAnchoredValidatorRecord(receipt.Record)
		if err != nil || len(receipt.Vote) != 0 || next.PreviousDigest != prior.Digest ||
			next.Journal.PreviousDigest != prior.Journal.Digest || next.Journal.Revision != prior.Journal.Revision+1 ||
			next.Parent != tips[i] || next.ParentRoot != rootsAt[i] || next.RoundFloor != 0 ||
			next.Journal.State.Height != uint64(i+2) {
			t.Fatal("archive catchup skipped or changed lineage", err)
		}
		prior = next
	}
	if verifyAnchoredFloor(ctx, local, prior) != nil {
		t.Fatal("archive catchup final floor")
	}
	resp := call(testStrictProcessRequest{History: h, Proposal: candidate, Phase: PurposePrevote})
	vote, err := ParseBinary(resp.Vote)
	if err != nil || prior.Journal.Revision != 4 || vote.Height != 3 ||
		!bytes.Equal(vote.PublicKey, identity.Voter) || vote.VerifyCryptographic(g.network, 0, PurposePrevote) != nil {
		t.Fatal("original identity H3 vote", err)
	}
	if stdin.Close() != nil || child.Wait() != nil {
		t.Fatal("restart child cleanup")
	}
	t.Log("ZAR3_SIGKILL_ORIGINAL_IDENTITY_ARCHIVE_CATCHUP_H3_PASS")
}
