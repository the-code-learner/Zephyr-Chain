//go:build linux

package pqwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	certPEM, err := base64.StdEncoding.DecodeString(fields[2])
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("certificate")
	}
	ready, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(ready, "ZEPHYR_RESEARCH_FLOOR_READY ") {
		t.Fatal("listener", err)
	}
	addr := strings.TrimSpace(strings.TrimPrefix(ready, "ZEPHYR_RESEARCH_FLOOR_READY "))
	// The fixture is a trusted local process pipe, NOT authenticated Fly
	// provenance. A distinct fixture operator signs the observed public keys.
	cert, rest := pem.Decode(certPEM)
	if cert == nil || cert.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("certificate PEM")
	}
	operator, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	scope := ExperimentalWANFloorScope{
		SourceSHA: strings.Repeat("a", 40), RunID: "701", RunAttempt: "1",
		Nonce: strings.Repeat("b", 32), Address: addr,
	}
	now := time.Now()
	values := ExperimentalWANFloorPin{
		Scope: scope, RecordSHA256: sha256.Sum256(wire),
		ClientSHA256: sha256.Sum256(client.PublicKey().Bytes()), ResponderSHA256: sha256.Sum256(pub),
		CertificateSHA256: sha256.Sum256(cert.Bytes),
		NotBeforeUnix:     now.Unix() - 1, NotAfterUnix: now.Unix() + 120,
	}
	signed, err := SignExperimentalWANFloorPin(operator, values)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(operator.PublicKey().Bytes())
	reject := func(s ExperimentalWANFloorScope, p [32]byte, r, peer, der []byte, proof ExperimentalSignedWANFloorPin, when time.Time) {
		t.Helper()
		got, err := NewExperimentalOperatorPinnedWANFloorStore(s, p, r, client, peer, der, proof, when)
		if got != nil || err == nil {
			t.Fatal("invalid floor pin accepted")
		}
	}
	wrong := scope
	wrong.RunAttempt = "2"
	reject(wrong, pin, wire, pub, cert.Bytes, signed, now)
	wrong = scope
	wrong.Address = "127.0.0.1:1"
	reject(wrong, pin, wire, pub, cert.Bytes, signed, now)
	reject(scope, [32]byte{}, wire, pub, cert.Bytes, signed, now)
	reject(scope, sha256.Sum256(pub), wire, pub, cert.Bytes, signed, now)
	reject(scope, pin, wire, pub, cert.Bytes, signed, now.Add(121*time.Second))
	reject(scope, pin, wire, pub, cert.Bytes, signed, now.Add(-2*time.Second))
	badRecord := bytes.Clone(wire)
	badRecord[0] ^= 1
	reject(scope, pin, badRecord, pub, cert.Bytes, signed, now)
	badPeer := bytes.Clone(pub)
	badPeer[0] ^= 1
	reject(scope, pin, wire, badPeer, cert.Bytes, signed, now)
	badDER := bytes.Clone(cert.Bytes)
	badDER[0] ^= 1
	reject(scope, pin, wire, pub, badDER, signed, now)
	forged := signed
	forged.SignedWitness = bytes.Clone(signed.SignedWitness)
	forged.SignedWitness[len(forged.SignedWitness)-1] ^= 1
	reject(scope, pin, wire, pub, cert.Bytes, forged, now)
	forged = signed
	forged.Values.NotAfterUnix++
	reject(scope, pin, wire, pub, cert.Bytes, forged, now)
	if _, err := SignExperimentalWANFloorPin(client, values); err == nil {
		t.Fatal("client self-enrollment accepted")
	}
	store, err := NewExperimentalOperatorPinnedWANFloorStore(scope, pin, wire, client, pub, cert.Bytes, signed, now)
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
