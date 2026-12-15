//go:build linux

package pqwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run the exact guest bootstrap with a local-only address. The
// independently trusted fixture reader pins public observations; real
// Fly logs alone are NOT an independent trust channel.
func TestV3WANFloorBootstrapLocalIdentity(t *testing.T) {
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
	wire, err := initial.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	hw, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if os.Mkdir(bin, 0o700) != nil {
		t.Fatal("bin")
	}
	for _, name := range []string{"zephyr-v3-enroll-research", "zephyr-v3-floor-research"} {
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", filepath.Join(bin, name), "../cmd/"+name)
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("build", err, string(output))
		}
	}
	state := filepath.Join(dir, "state")
	script := "../../../ci/cloudflare/zephyr-v3-wan-floor-bootstrap.sh"
	env := append(os.Environ(), "ZEPHYR_WAN_INITIAL_B64="+base64.StdEncoding.EncodeToString(wire),
		"ZEPHYR_WAN_HISTORY_B64="+base64.StdEncoding.EncodeToString(hw),
		"ZEPHYR_WAN_CLIENT_PUBLIC_B64="+base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()))
	cmd := exec.CommandContext(ctx, "/bin/sh", script, bin, state, "127.0.0.1:0")
	cmd.Env = env
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal("public identity", err)
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "ZEPHYR_WAN_FLOOR_PUBLIC_UNVERIFIED" {
		t.Fatal("public identity shape")
	}
	pub, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(pub) != PublicKeySize || bytes.Equal(pub, voter.PublicKey().Bytes()) || bytes.Equal(pub, client.PublicKey().Bytes()) {
		t.Fatal("responder identity")
	}
	pem, err := base64.StdEncoding.DecodeString(fields[2])
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("certificate")
	}
	ready, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(ready, "ZEPHYR_RESEARCH_FLOOR_READY ") {
		t.Fatal("listener", err)
	}
	addr := strings.TrimSpace(strings.TrimPrefix(ready, "ZEPHYR_RESEARCH_FLOOR_READY "))
	store, err := NewExperimentalHybridAnchoredFloorStore(addr, "zephyr-floor.invalid", roots, g.pin, voter.PublicKey().Bytes(), client, pub)
	if err != nil || verifyAnchoredFloor(ctx, store, initial) != nil {
		t.Fatal("authenticated opening floor", err)
	}
	journal := filepath.Join(dir, "journal")
	if os.Mkdir(journal, 0o700) != nil || ProvisionExperimentalAnchoredValidator(journal, initial, history) != nil {
		t.Fatal("local signer")
	}
	runtime, err := OpenExperimentalStrictValidatorRuntime(ctx, journal, voter, initial, store)
	if err != nil {
		t.Fatal(err)
	}
	block := f.proposed[0]
	candidate := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers, Transition: block.Executed.Transition, Proposal: block.Proposal}
	next, vote, err := runtime.VoteAdmitted(ctx, history, candidate, PurposePrevote, nil, ExperimentalAnchoredHandover)
	if err != nil || next.Journal.Revision != 2 || vote.VerifyCryptographic(g.network, 0, PurposePrevote) != nil ||
		verifyAnchoredFloor(ctx, NewExperimentalLocalAnchoredFloorStore(filepath.Join(state, "floor")), next) != nil {
		t.Fatal("guest bootstrap vote", err)
	}
	replay := exec.CommandContext(ctx, "/bin/sh", script, bin, state, "127.0.0.1:0")
	replay.Env = env
	if err := replay.Run(); err == nil {
		t.Fatal("existing state rebootstrap accepted")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	t.Log("ZAR3_WAN_GUEST_BOOTSTRAP_LOCAL_IDENTITY_AUTHENTICATED_PREVOTE_PASS")
}
