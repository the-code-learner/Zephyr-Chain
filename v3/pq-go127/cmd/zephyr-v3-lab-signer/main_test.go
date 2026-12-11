package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// TestV3LabSignerChild is intentionally executed inside a DISTINCT OS
// process by TestV3FourRealTCPProcesses... . Each child generates its own
// ephemeral FIPS204 private key. The parent never owns or reads it.
func TestV3LabSignerChild(t *testing.T) {
	if os.Getenv("ZEPHYR_V3_LAB_SIGNER_CHILD") != "1" {
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := serveLabSigner(l, os.Stdout); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}

type labProcess struct {
	id     signerIdentity
	cmd    *exec.Cmd
	cancel context.CancelFunc
}

func startLabChild(t *testing.T) labProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3LabSignerChild$")
	cmd.Env = append(os.Environ(), "ZEPHYR_V3_LAB_SIGNER_CHILD=1")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	var id signerIdentity
	r := bufio.NewReader(io.LimitReader(pipe, 8<<10))
	line, err := r.ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &id) != nil ||
		id.PID <= 0 || id.PID == os.Getpid() || id.Production ||
		len(id.PublicKey) != pqwire.PublicKeySize {
		t.Fatalf("child did not provide an isolated real public key: %v, %q, %q", err, line, stderr.String())
	}
	host, _, err := net.SplitHostPort(id.Addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("child attempted non-loopback transport: %s", id.Addr)
	}
	return labProcess{id: id, cmd: cmd, cancel: cancel}
}

func labPost(t *testing.T, client *http.Client, id signerIdentity, path string, body any) (int, []byte) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+id.Addr+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("network request to separate validator PID %d failed: %v", id.PID, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func labPhase(t *testing.T, client *http.Client, id signerIdentity, endpoint string, req phaseRequest) pqwire.Evidence {
	t.Helper()
	status, raw := labPost(t, client, id, endpoint, req)
	if status != http.StatusOK {
		t.Fatalf("%s rejected by real validator PID %d: status=%d body=%s", endpoint, id.PID, status, raw)
	}
	var reply signedReply
	if json.Unmarshal(raw, &reply) != nil {
		t.Fatal("invalid transport evidence response")
	}
	e, err := pqwire.ParseBinary(reply.Evidence)
	if err != nil || !bytes.Equal(e.PublicKey, id.PublicKey) {
		t.Fatalf("validator returned malformed or other-key signature: %v", err)
	}
	return e
}

func TestV3FourRealTCPProcessesThresholdGenesisAndTwoPhaseExecutedQC(t *testing.T) {
	// Four genuinely distinct running Linux processes, not four in-memory
	// fake validators. This remains ONE host / ONE CI owner and an
	// unauthenticated, loopback-only experiment, NEVER mainnet proof.
	var processes [4]labProcess
	for i := range processes {
		processes[i] = startLabChild(t)
	}
	uniquePIDs := make(map[int]struct{}, len(processes))
	uniqueKeys := make(map[string]struct{}, len(processes))
	roster := make([]pqwire.Validator, len(processes))
	for i, child := range processes {
		if _, ok := uniquePIDs[child.id.PID]; ok {
			t.Fatal("four validators share an operating-system process")
		}
		if _, ok := uniqueKeys[string(child.id.PublicKey)]; ok {
			t.Fatal("two isolated processes share the same private-key identity")
		}
		uniquePIDs[child.id.PID] = struct{}{}
		uniqueKeys[string(child.id.PublicKey)] = struct{}{}
		roster[i] = pqwire.Validator{
			PublicKey: append([]byte(nil), child.id.PublicKey...), Power: 1,
		}
	}
	network, chain := [32]byte{0x73, 0x33}, [32]byte{0x76, 0x53}
	accounts := make([]pqwire.ExperimentalAccount, 2)
	for i := range accounts {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		accounts[i] = pqwire.ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(), Balance: uint64(40 + i*20),
		}
	}
	authorities := make([]*mldsa.PrivateKey, 4)
	for i := range authorities {
		var err error
		authorities[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(authorities, func(i, j int) bool {
		return bytes.Compare(authorities[i].PublicKey().Bytes(), authorities[j].PublicKey().Bytes()) < 0
	})
	council := make([][]byte, len(authorities))
	for i := range council {
		council[i] = authorities[i].PublicKey().Bytes()
	}
	manifest, err := pqwire.NewExperimentalGenesisManifest(
		chain, network, [32]byte{0x21}, [32]byte{0x93},
		accounts, roster, council,
	)
	if err != nil {
		t.Fatal(err)
	}
	manifestHash, err := manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	pin := pqwire.ExperimentalGenesisPin{
		ChainID: chain, Network: network,
		ManifestCommitment:   manifestHash,
		AuthorityCouncilRoot: manifest.AuthorityCouncilRoot,
		ReleaseDigest:        manifest.ReleaseDigest,
		ProtocolPolicyDigest: manifest.ProtocolPolicyDigest,
	}
	cert := pqwire.ExperimentalGenesisCertificate{Manifest: manifest}
	for i := 0; i < 3; i++ {
		approval, err := pqwire.SignExperimentalGenesisApproval(authorities[i], manifest, uint16(i))
		if err != nil {
			t.Fatal(err)
		}
		cert.Approvals = append(cert.Approvals, approval)
	}
	genesis, genesisState, err := pqwire.VerifyPinnedExperimentalGenesis(cert, pin, council, roster, accounts)
	if err != nil {
		t.Fatalf("actual ML-DSA 3/4 genesis preflight failed: %v", err)
	}
	// The signer processes accept their complete committee only once.
	// This bootstrap is NOT authenticated through a deployed trust store.
	client := &http.Client{Timeout: 5 * time.Second}
	for _, child := range processes {
		status, raw := labPost(t, client, child.id, "/configure", signerConfig{
			Network: network, Epoch: 0, Height: 1, Roster: roster,
		})
		if status != http.StatusOK {
			t.Fatalf("validator PID %d rejected initial committee: %s", child.id.PID, raw)
		}
		var response struct {
			RosterRoot [32]byte `json:"roster_root"`
			Production bool     `json:"production"`
		}
		if json.Unmarshal(raw, &response) != nil || response.Production ||
			response.RosterRoot != genesis.ActiveRosterRoot {
			t.Fatal("validator did not independently recompute the expected roster commitment")
		}
	}
	// 4th validator is now unavailable; 3 independent OS PIDs must
	// still produce real >=3/4 quorums, with no fabricated QC signatures.
	processes[3].cancel()
	_ = processes[3].cmd.Process.Kill()
	// Empty executed transfer body has its own nonzero commitment.
	body, err := pqwire.ExperimentalTransfersRoot(network, 0, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	header := pqwire.ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 1,
		ParentHash: genesis.BlockHash,
		StateRoot:  genesisState, TransfersRoot: body,
		RosterRoot: genesis.ActiveRosterRoot,
	}
	target, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	request := phaseRequest{Round: 2, Target: target}
	// PRECOMMIT without any prior vote/QC must fail closed.
	if status, _ := labPost(t, client, processes[0].id, "/precommit", request); status == http.StatusOK {
		t.Fatal("real validator signed PRECOMMIT before authenticated PREVOTE quorum")
	}
	prevotes := make([]pqwire.Evidence, 0, 3)
	for _, child := range processes[:3] {
		e := labPhase(t, client, child.id, "/prevote", request)
		if e.VerifyCryptographic(network, 0, pqwire.PurposePrevote) != nil ||
			e.Height != 1 || e.Round != request.Round || e.Target != target {
			t.Fatal("invalid or wrong-domain PREVOTE from live OS process")
		}
		prevotes = append(prevotes, e)
	}
	// 2/4 cannot be promoted into a certified block, even with two
	// genuinely signed network messages and a missing fourth peer.
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster, prevotes[:2],
	); err == nil {
		t.Fatal("two-of-four real V3 PREVOTE signatures authorized a QC")
	}
	prevoteQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster, prevotes,
	)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := prevoteQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// A conflicting target at the SAME height/round must never get a
	// second ML-DSA signature after this process already prevoted.
	conflict := phaseRequest{Round: 2, Target: [32]byte{0x99}}
	if status, _ := labPost(t, client, processes[0].id, "/prevote", conflict); status == http.StatusOK {
		t.Fatal("real validator signed two distinct nonnil targets at H1/R2")
	}
	commits := make([]pqwire.Evidence, 0, 3)
	for _, child := range processes[:3] {
		req := request
		req.PrevoteQC = wire
		e := labPhase(t, client, child.id, "/precommit", req)
		if e.VerifyCryptographic(network, 0, pqwire.PurposePrecommit) != nil {
			t.Fatal("real PRECOMMIT evidence invalid")
		}
		commits = append(commits, e)
	}
	commitQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, network, 0, 1, 2, target,
		genesis.ActiveRosterRoot, roster, commits,
	)
	if err != nil {
		t.Fatal(err)
	}
	tip := genesis
	tip.Height = 1
	tip.BlockHash = target
	proof := pqwire.ExperimentalPhaseOnlyExecutedBlock{
		Header: header,
		Phases: pqwire.ExperimentalTwoPhaseCommit{
			PrevoteQC: prevoteQC, PrecommitQC: commitQC,
		},
	}
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, accounts, roster,
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{proof},
		tip, genesisState,
	); err != nil {
		t.Fatalf("genuine real TCP/OS-process V3 quorums could not verify executed ancestry: %v", err)
	}
	// A peer cannot replace independent tip/account pins or forge
	// PRECOMMIT by replaying the PREVOTE binary/phase.
	badState := genesisState
	badState[0] ^= 0x80
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, accounts, roster,
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{proof},
		tip, badState,
	); err == nil {
		t.Fatal("network-certified V3 executed tip root spoofed")
	}
	bad := proof
	bad.Phases.PrecommitQC = prevoteQC
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		genesis, genesisState, accounts, roster,
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{bad},
		tip, genesisState,
	); err == nil {
		t.Fatal("PREVOTE incorrectly accepted as PRECOMMIT after real network execution")
	}
	if status, _ := labPost(t, client, processes[0].id, "/prevote", phaseRequest{
		Round: 3, Target: [32]byte{0x44},
	}); status == http.StatusOK {
		t.Fatal("live validator unlocked conflicting height after precommitting")
	}
	t.Logf("V3 LAB ONLY: distinct PIDs=%v, 3/4 real FIPS204 PREVOTE/PRECOMMIT TCP signatures, H1 executed; mainnet NO-GO", uniquePIDs)
}

func TestV3LabRejectsPublicListenerAndUnconfiguredSigning(t *testing.T) {
	public, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	if err := serveLabSigner(public, io.Discard); !errors.Is(err, errLabRefusal) {
		t.Fatalf("V3 source-only signer accidentally allowed public TCP/WAN binding: %v", err)
	}
	child := startLabChild(t)
	client := &http.Client{Timeout: 3 * time.Second}
	if status, _ := labPost(t, client, child.id, "/prevote", phaseRequest{
		Round: 0, Target: [32]byte{0x99},
	}); status == http.StatusOK {
		t.Fatal("unconfigured V3 network signer accepted PREVOTE")
	}
	// Unpinned/unknown committee cannot configure an ephemeral signer.
	if status, _ := labPost(t, client, child.id, "/configure", signerConfig{
		Network: [32]byte{0x19}, Height: 1,
		Roster: []pqwire.Validator{{PublicKey: make([]byte, 65), Power: 1}},
	}); status == http.StatusOK {
		t.Fatal("classical P-256 sized validator roster configured")
	}
}
