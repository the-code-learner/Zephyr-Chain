//go:build linux

package pqwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Exercise the actual standalone binary, not a duplicate test handler.
// All identities and certificates are disposable lab fixtures.
func TestV3StandaloneFloorBinaryOriginalIdentityRestart(t *testing.T) {
	testV3StandaloneFloorBinaries(t, "", "127.0.0.1:0")
}

func TestV3StandaloneFloorRoutedNetwork(t *testing.T) {
	wrapper := os.Getenv("ZEPHYR_RESEARCH_FLOOR_WRAPPER")
	listen := os.Getenv("ZEPHYR_RESEARCH_FLOOR_LISTEN")
	if wrapper == "" && listen == "" {
		t.Skip("explicit isolated routed network fixture required")
	}
	if wrapper == "" || listen != "192.0.2.2:19473" {
		t.Fatal("incomplete routed network fixture")
	}
	testV3StandaloneFloorBinaries(t, wrapper, listen)
}

func testV3StandaloneFloorBinaries(t *testing.T, wrapper, listen string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := testV3OnlyChain(t)
	g := f.genesis
	parent, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	history := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	voter := f.validatorA[0]
	initial, err := NewExperimentalAnchoredValidatorRecord(voter.PublicKey().Bytes(), g.pin, parent, root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	floorDir, journalDir, replayDir := filepath.Join(dir, "floor"), filepath.Join(dir, "signer"), filepath.Join(dir, "replay")
	for _, path := range []string{floorDir, journalDir, replayDir} {
		if os.Mkdir(path, 0o700) != nil {
			t.Fatal("private directory")
		}
	}
	enrollBinary := filepath.Join(dir, "enroll-research")
	enrollBuild := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", enrollBinary, "../cmd/zephyr-v3-enroll-research")
	enrollBuild.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if output, err := enrollBuild.CombinedOutput(); err != nil {
		t.Fatal("build standalone enrollment", err, string(output))
	}
	binary := filepath.Join(dir, "floor-research")
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "../cmd/zephyr-v3-floor-research")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatal("build standalone floor", err, string(output))
	}
	validatorBinary := filepath.Join(dir, "validator-research")
	build = exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", validatorBinary, "../cmd/zephyr-v3-validator-research")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatal("build standalone validator", err, string(output))
	}
	keyDir := filepath.Join(dir, "identity")
	if os.Mkdir(keyDir, 0o700) != nil {
		t.Fatal("private key directory")
	}
	clientSeedPath := filepath.Join(keyDir, "floor-client.seed")
	generate := exec.CommandContext(ctx, enrollBinary, "-operation", "generate-key", "-seed", clientSeedPath)
	clientPublic, err := generate.Output()
	if err != nil || len(clientPublic) != PublicKeySize {
		t.Fatal("host-local key generation", err)
	}
	if err := exec.CommandContext(ctx, enrollBinary, "-operation", "generate-key", "-seed", clientSeedPath).Run(); err == nil {
		t.Fatal("key replacement accepted")
	}
	publicAgain, err := exec.CommandContext(ctx, enrollBinary, "-operation", "public-key", "-seed", clientSeedPath).Output()
	if err != nil || !bytes.Equal(publicAgain, clientPublic) {
		t.Fatal("original public identity not retained", err)
	}
	seedRaw, err := os.ReadFile(clientSeedPath)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seedRaw)
	clear(seedRaw)
	if err != nil || !bytes.Equal(client.PublicKey().Bytes(), clientPublic) {
		t.Fatal("generated identity mismatch", err)
	}
	server, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cert, roots := v3HybridTLSLabCert(t)
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if os.WriteFile(path, raw, 0o600) != nil {
			t.Fatal("fixture file", name)
		}
		return path
	}
	initialWire, err := initial.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expected := write("expected.zar3", initialWire)
	voterSeed := voter.Bytes()
	voterPath := write("voter.seed", voterSeed)
	clear(voterSeed)
	historyWire, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	historyPath := write("genesis-history.json", historyWire)
	pinWire, err := json.Marshal(g.pin)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := write("independent-pin.json", pinWire)
	voterPublicPath := write("voter.pub", voter.PublicKey().Bytes())
	prepare := func(pin, public string) ([]byte, error) {
		return exec.CommandContext(ctx, enrollBinary, "-operation", "prepare-record",
			"-genesis-pin", pin, "-history", historyPath, "-voter-public", public).Output()
	}
	prepared, err := prepare(pinPath, voterPublicPath)
	if err != nil || !bytes.Equal(prepared, initialWire) {
		t.Fatal("public role record differs from independently expected record", err)
	}
	wrongPin := g.pin
	wrongPin.ReleaseDigest[0] ^= 1
	wrongPinWire, err := json.Marshal(wrongPin)
	if err != nil {
		t.Fatal(err)
	}
	if output, err := prepare(write("wrong-pin.json", wrongPinWire), voterPublicPath); err == nil || len(output) != 0 {
		t.Fatal("wrong independent pin emitted record")
	}
	if output, err := prepare(pinPath, write("nonmember.pub", clientPublic)); err == nil || len(output) != 0 {
		t.Fatal("nonmember emitted record")
	}
	enroll := func(role, dest string, extra ...string) error {
		args := []string{"-operation", role, "-directory", dest, "-expected", expected, "-history", historyPath}
		args = append(args, extra...)
		return exec.CommandContext(ctx, enrollBinary, args...).Run()
	}
	if enroll("enroll-floor", floorDir, "-seed", voterPath) == nil {
		t.Fatal("floor accepted consensus seed")
	}
	if enroll("enroll-signer", journalDir, "-seed", clientSeedPath) == nil {
		t.Fatal("wrong consensus key accepted")
	}
	if enroll("enroll-floor", floorDir) != nil || enroll("enroll-signer", journalDir, "-seed", voterPath) != nil {
		t.Fatal("explicit independent role enrollment")
	}
	if enroll("enroll-floor", floorDir) == nil || enroll("enroll-signer", journalDir, "-seed", voterPath) == nil {
		t.Fatal("role reenrollment accepted")
	}
	seed := server.Bytes()
	seedPath := write("responder.seed", seed)
	clear(seed)
	certPath := write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	keyPath := write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	clear(keyDER)
	args := []string{"-floor-dir", floorDir, "-expected", expected, "-client-public", write("client.pub", client.PublicKey().Bytes()),
		"-responder-seed", seedPath, "-replay-dir", replayDir, "-tls-cert", certPath, "-tls-key", keyPath}
	command := func(extra ...string) *exec.Cmd {
		return exec.CommandContext(ctx, binary, append(append([]string(nil), args...), extra...)...)
	}
	if output, err := command("-provision-replay").CombinedOutput(); err != nil {
		t.Fatal("explicit replay provisioning", err, string(output))
	}
	if err := command("-provision-replay").Run(); err == nil {
		t.Fatal("reprovision accepted")
	}
	var child *exec.Cmd
	defer func() {
		if child != nil && child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	launch := func(addr string) string {
		t.Helper()
		child = command("-listen", addr)
		if wrapper != "" {
			floorArgs := append(append([]string{binary}, args...), "-listen", addr)
			child = exec.CommandContext(ctx, wrapper, floorArgs...)
		}
		out, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "ZEPHYR_RESEARCH_FLOOR_READY ") {
			t.Fatal("binary readiness", err, line)
		}
		return strings.TrimSpace(strings.TrimPrefix(line, "ZEPHYR_RESEARCH_FLOOR_READY "))
	}
	addr := launch(listen)
	if wrapper != "" && addr != listen {
		t.Fatal("routed endpoint was not the pinned address")
	}
	pid := child.Process.Pid
	newClient := func(key *mldsa.PrivateKey) *ExperimentalHybridAnchoredFloorStore {
		t.Helper()
		store, err := NewExperimentalHybridAnchoredFloorStore(addr, "localhost", roots, g.pin, voter.PublicKey().Bytes(), key, server.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store := newClient(client)
	if _, err := newClient(wrong).Load(ctx, g.pin, voter.PublicKey().Bytes()); err == nil {
		t.Fatal("wrong client admitted")
	}
	serverPath := write("responder.pub", server.PublicKey().Bytes())
	block := f.proposed[0]
	candidate := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal}
	// Real fixture timeout certificates; not proof of timer expiry.
	var prefix []ExperimentalRoundTimeoutCertificate
	for round := uint64(0); round < candidate.Proposal.Round; round++ {
		target, err := ExperimentalRoundTimeoutTarget(parent, root, round)
		if err != nil {
			t.Fatal(err)
		}
		var votes []Evidence
		for _, k := range f.validatorA[:3] {
			e, err := SignExperimental(k, PurposeRoundTimeout, parent.Network, parent.ActiveEpoch, 1, round, target)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, e)
		}
		q, err := BuildExperimentalRoundTimeoutCertificate(parent, root, round, f.rosterA, votes)
		if err != nil {
			t.Fatal(err)
		}
		prefix = append(prefix, q)
	}
	invoke := func(phase Purpose, qc *ExperimentalPhaseCertificate, proof []ExperimentalRoundTimeoutCertificate, want string) (ExperimentalAnchoredValidatorRecord, Evidence) {
		t.Helper()
		cmd := exec.CommandContext(ctx, validatorBinary, "-journal-dir", journalDir, "-expected", expected,
			"-voter-seed", voterPath, "-client-seed", clientSeedPath, "-server-public", serverPath,
			"-floor-address", addr, "-floor-hostname", "localhost", "-tls-root", certPath)
		raw, err := json.Marshal(struct {
			Operation string
			Mode      ExperimentalAnchoredMode
			History   ExperimentalValidatorHistory
			Proposal  ExperimentalUncommittedV3Proposal
			Phase     Purpose
			QC        *ExperimentalPhaseCertificate
			Timeouts  []ExperimentalRoundTimeoutCertificate
		}{"vote", ExperimentalAnchoredHandover, history, candidate, phase, qc, proof})
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = bytes.NewReader(raw)
		cmd.Stderr = os.Stderr
		output, err := cmd.Output()
		if err != nil {
			t.Fatal("standalone validator operation", err)
		}
		var reply struct {
			Status string
			Record []byte
			Vote   []byte
		}
		if json.Unmarshal(output, &reply) != nil || reply.Status != want {
			t.Fatal("validator reply", string(output))
		}
		if want != "ok" {
			if len(reply.Record) != 0 || len(reply.Vote) != 0 {
				t.Fatal("refusal emitted evidence")
			}
			return ExperimentalAnchoredValidatorRecord{}, Evidence{}
		}
		record, err := ParseExperimentalAnchoredValidatorRecord(reply.Record)
		if err != nil {
			t.Fatal(err)
		}
		vote, err := ParseBinary(reply.Vote)
		if err != nil {
			t.Fatal(err)
		}
		return record, vote
	}
	_, _ = invoke(PurposePrevote, nil, nil, "rejected")
	if verifyAnchoredFloor(ctx, store, initial) != nil {
		t.Fatal("invalid prefix changed floor")
	}
	next, vote := invoke(PurposePrevote, nil, prefix, "ok")
	local := NewExperimentalLocalAnchoredFloorStore(floorDir)
	if next.Journal.Revision != 2 || vote.VerifyCryptographic(g.network, 0, PurposePrevote) != nil ||
		verifyAnchoredFloor(ctx, local, next) != nil {
		t.Fatal("binary-backed vote", err)
	}

	if wrapper != "" {
		// Terminate the service inside the dedicated floor namespace,
		// not only its sudo wrapper. Join the wrapper before returning
		// so no descendant retains the Go test runner's I/O pipes.
		stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if output, err := exec.CommandContext(stopCtx, wrapper, "--stop").CombinedOutput(); err != nil {
			t.Fatal("routed floor shutdown", err, string(output))
		}
		_ = child.Wait() // runuser may report signal termination.
		child = nil
		t.Log("ZFR3_TWO_NETWORK_NAMESPACES_ROUTED_CERTIFIED_PREVOTE_PASS")
		return
	}

	// Capture one authentic signed challenge whose reservation is
	// committed before the responder emits its answer. Deliberately
	// leave admission incomplete; replay must fail after restart.
	channel, err := newExperimentalFloorChannel(g.pin, voter.PublicKey().Bytes(), client.PublicKey().Bytes(), server.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	cache := NewExperimentalPeerSessionCache()
	request, err := cache.IssueExperimentalPeerChallenge(client, channel.network, 0, channel.root, channel.roster, channel.server, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := request.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	probe := func(replay bool) {
		t.Helper()
		cfg, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
		if err != nil {
			t.Fatal(err)
		}
		dialer := tls.Dialer{Config: cfg}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c := conn.(*tls.Conn)
		defer c.Close()
		if c.SetDeadline(time.Now().Add(5*time.Second)) != nil || floorTLSWrite(c, wire) != nil {
			t.Fatal("challenge transmission")
		}
		reply := make([]byte, ExperimentalPeerAnswerSize+SignatureSize)
		n, err := io.ReadFull(c, reply)
		if replay {
			if n != 0 || err == nil {
				t.Fatal("persisted request replay emitted answer")
			}
			return
		}
		if err != nil || n != len(reply) {
			t.Fatal("first challenge did not reserve and answer", err)
		}
		answer, err := ParseExperimentalPeerAnswer(reply[:ExperimentalPeerAnswerSize])
		if err != nil || cache.VerifyAndConsumeExperimentalPeerAnswer(answer, channel.network, 0, channel.root, channel.roster, channel.server) != nil {
			t.Fatal("invalid original answer")
		}
	}
	probe(false)
	if child.Process.Kill() != nil {
		t.Fatal("kill binary")
	}
	err = child.Wait()
	status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("binary did not terminate by SIGKILL", err)
	}
	child = nil
	// The initial opening pin is stale. No listener may start.
	staleCtx, stop := context.WithTimeout(ctx, 3*time.Second)
	stale := exec.CommandContext(staleCtx, binary, append(append([]string(nil), args...), "-listen", addr)...)
	output, err := stale.CombinedOutput()
	stop()
	if err == nil || !bytes.Contains(output, []byte("exact independently retained floor required")) {
		t.Fatal("stale opening record not refused", err, string(output))
	}
	nextWire, err := next.MarshalBinary()
	if err != nil || os.WriteFile(expected, nextWire, 0o600) != nil {
		t.Fatal("retain independently confirmed successor")
	}
	if launch(addr) != addr || child.Process.Pid == pid {
		t.Fatal("same endpoint / fresh process required")
	}
	probe(true)
	store = newClient(client)
	if _, err := OpenExperimentalStrictValidatorRuntime(ctx, journalDir, voter, initial, store); err == nil {
		t.Fatal("stale signer opening accepted")
	}
	// The actual validator binary reopens the exact acknowledged record.
	// The fixture QC is a genuine ML-DSA quorum for this target.
	qc := block.Executed.Phases.PrevoteQC
	final, precommit := invoke(PurposePrecommit, &qc, prefix, "ok")
	if final.Journal.Revision != 3 || final.PreviousDigest != next.Digest ||
		final.Journal.PreviousDigest != next.Journal.Digest ||
		precommit.VerifyCryptographic(g.network, 0, PurposePrecommit) != nil || verifyAnchoredFloor(ctx, local, final) != nil {
		t.Fatal("original identity precommit after floor restart", err)
	}
	if child.Process.Signal(syscall.SIGTERM) != nil || child.Wait() != nil {
		t.Fatal("graceful floor shutdown")
	}
	child = nil
	t.Log("ZFR3_STANDALONE_ROLE_ENROLLMENT_CERTIFIED_VOTE_FLOOR_RESTART_PASS")
}
