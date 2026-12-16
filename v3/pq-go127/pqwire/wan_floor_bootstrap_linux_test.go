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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Run the exact guest bootstrap with a local-only address. The
// independently trusted fixture reader pins public observations; real
// Fly logs alone are NOT an independent trust channel.
func TestV3WANFloorBootstrapLocalIdentity(t *testing.T) {
	testV3WANFloorBootstrapIdentity(t, "", "127.0.0.1:0")
}

func TestV3WANFloorBootstrapRoutedIPv6(t *testing.T) {
	wrapper := os.Getenv("ZEPHYR_RESEARCH_FLOOR_WRAPPER")
	listen := os.Getenv("ZEPHYR_WAN_FLOOR_LISTEN")
	if wrapper == "" && listen == "" {
		t.Skip("explicit isolated IPv6 routed network fixture required")
	}
	if wrapper == "" || listen != "[fdaa:7e70:3::2]:19473" {
		t.Fatal("incomplete WAN IPv6 routed fixture")
	}
	testV3WANFloorBootstrapIdentity(t, wrapper, listen)
}

func testV3WANFloorBootstrapIdentity(t *testing.T, wrapper, listen string) {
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
	wire, err := initial.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	hw, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if os.Mkdir(bin, 0o700) != nil {
		t.Fatal("bin")
	}
	for _, name := range []string{"zephyr-v3-enroll-research", "zephyr-v3-floor-research", "zephyr-v3-validator-research"} {
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", filepath.Join(bin, name), "../cmd/"+name)
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("build", err, string(output))
		}
	}
	// Exercise the exact public-only preparation executable before starting
	// the floor. No private seed is supplied to this operation.
	writeMaterialInput := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pinJSON, err := json.Marshal(g.pin)
	if err != nil {
		t.Fatal(err)
	}
	// Use the original local preparation helper with the existing voter
	// seed, independent public inputs, and a fresh client seed on disk.
	pinFile := writeMaterialInput("material-genesis.json", pinJSON)
	historyFile := writeMaterialInput("material-history.json", hw)
	localVoterSeed := voter.Bytes()
	localVoterPath := writeMaterialInput("original-voter.seed", localVoterSeed)
	clear(localVoterSeed)
	localDir := filepath.Join(dir, "local-enrollment")
	if os.Mkdir(localDir, 0o700) != nil {
		t.Fatal("local enrollment directory")
	}
	enroll := filepath.Join(bin, "zephyr-v3-enroll-research")
	prepare := func(work, pin, history string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/bash", "../../../scripts/v3-wan-prepare-local-enrollment.sh",
			enroll, work, pin, history, localVoterPath)
	}
	output, err := prepare(localDir, pinFile, historyFile).Output()
	if err != nil || string(output) != "ZAR3_WAN_LOCAL_ENROLLMENT_PREPARED; INDEPENDENT REVIEW REQUIRED\n" {
		t.Fatal("original local enrollment preparation", err)
	}
	localClientPath := filepath.Join(localDir, "client.seed")
	clientBytes, err := os.ReadFile(localClientPath)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), clientBytes)
	clear(clientBytes)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(localClientPath); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		t.Fatal("local client seed permissions")
	}
	localClientPub := filepath.Join(localDir, "client.pub")
	localVoterPub := filepath.Join(localDir, "voter.pub")
	clientReadback, e1 := os.ReadFile(localClientPub)
	voterReadback, e2 := os.ReadFile(localVoterPub)
	initialReadback, e3 := os.ReadFile(filepath.Join(localDir, "initial.zar3"))
	if e1 != nil || e2 != nil || e3 != nil || !bytes.Equal(clientReadback, client.PublicKey().Bytes()) ||
		!bytes.Equal(voterReadback, voter.PublicKey().Bytes()) || !bytes.Equal(initialReadback, wire) {
		t.Fatal("local public enrollment readback")
	}
	materialArgs := []string{"-operation", "prepare-wan-material",
		"-genesis-pin", pinFile, "-history", historyFile,
		"-voter-public", localVoterPub, "-wan-client-public", localClientPub}
	materialWire, err := os.ReadFile(filepath.Join(localDir, "material.json"))
	var material struct {
		InitialB64      string `json:"initialB64"`
		HistoryB64      string `json:"historyB64"`
		ClientPublicB64 string `json:"clientPublicB64"`
	}
	if err != nil || json.Unmarshal(materialWire, &material) != nil ||
		material.InitialB64 != base64.StdEncoding.EncodeToString(wire) ||
		material.HistoryB64 != base64.StdEncoding.EncodeToString(hw) ||
		material.ClientPublicB64 != base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()) {
		t.Fatal("public materialWire differs from independently verified fixture", err)
	}
	canonicalMaterial, err := json.Marshal(material)
	if err != nil || !bytes.Equal(materialWire, append(canonicalMaterial, '\n')) {
		t.Fatal("noncanonical or extra materialWire fields")
	}
	badPin := g.pin
	badPin.ManifestCommitment[0] ^= 1
	badPinJSON, err := json.Marshal(badPin)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		index int
		path  string
	}{
		{3, writeMaterialInput("material-wrong-genesis.json", badPinJSON)},
		{7, materialArgs[9]},
		{9, materialArgs[7]},
		{9, writeMaterialInput("material-council.pub", g.council[0])},
		{9, writeMaterialInput("material-other-voter.pub", f.validatorA[1].PublicKey().Bytes())},
		{9, writeMaterialInput("material-wallet.pub", f.accounts[0].PublicKey)},
	} {
		a := append([]string(nil), materialArgs...)
		a[bad.index] = bad.path
		if out, err := exec.CommandContext(ctx, filepath.Join(bin, "zephyr-v3-enroll-research"), a...).Output(); err == nil || len(out) != 0 {
			t.Fatal("invalid public material emitted materialWire", bad.index)
		}
	}
	// No second enrollment on the same directory; no new client seed
	// or public candidate if the independently supplied genesis is wrong.
	if out, err := prepare(localDir, pinFile, historyFile).Output(); err == nil || len(out) != 0 {
		t.Fatal("local enrollment directory reused")
	}
	refusedDir := filepath.Join(dir, "refused-enrollment")
	if os.Mkdir(refusedDir, 0o700) != nil {
		t.Fatal("refused enrollment directory")
	}
	if out, err := prepare(refusedDir, writeMaterialInput("local-wrong-pin.json", badPinJSON), historyFile).Output(); err == nil || len(out) != 0 {
		t.Fatal("wrong genesis locally enrolled")
	}
	for _, name := range []string{"client.seed", "material.json"} {
		if _, err := os.Lstat(filepath.Join(refusedDir, name)); !os.IsNotExist(err) {
			t.Fatal("wrong genesis produced local client or material", name)
		}
	}
	retained, err := os.ReadFile(filepath.Join(localDir, "material.json"))
	if err != nil || !bytes.Equal(retained, materialWire) {
		t.Fatal("local enrollment changed after refusal")
	}
	// Optional explicit tooling integration: keep Node outside the portable
	// Go core dependency set. The routed offline gate requires this marker.
	if node := os.Getenv("ZEPHYR_WAN_REVIEW_NODE"); node != "" {
		reviewDir := filepath.Join(dir, "operator-public")
		if os.Mkdir(reviewDir, 0o700) != nil {
			t.Fatal("operator public directory")
		}
		publicFile := func(name string, raw []byte) string {
			t.Helper()
			p := filepath.Join(reviewDir, name)
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		source, nonce := strings.Repeat("a", 40), strings.Repeat("b", 32)
		contextWire := []byte(fmt.Sprintf(`{"sourceSHA":"%s","runID":"701","runAttempt":"1","nonce":"%s"}`, source, nonce))
		contextFile := publicFile("context.json", contextWire)
		// Independently compute the exact domain-separated digest in Go,
		// not by calling the Node implementation under test.
		digest := func(raw []byte) string {
			t.Helper()
			prefix := fmt.Sprintf(`{"domain":"zephyr/v3/research/wan-floor-material/1","sourceSHA":"%s","runID":"701","runAttempt":"1","nonce":"%s",`, source, nonce)
			return fmt.Sprintf("%x", sha256.Sum256(append([]byte(prefix), bytes.TrimSpace(raw)[1:]...)))
		}
		candidate := publicFile("material.json", materialWire)
		operatorPin := publicFile("genesis.json", pinJSON)
		operatorVoter := publicFile("authorized-voter.pub", voter.PublicKey().Bytes())
		review := func(contextPath, candidatePath, pinPath, voterPath, expected string) *exec.Cmd {
			return exec.CommandContext(ctx, node, "../../../scripts/v3-wan-review-public-material.mjs",
				enroll, contextPath, candidatePath, pinPath, voterPath, expected)
		}
		expected := digest(materialWire)
		receiptWire, err := review(contextFile, candidate, operatorPin, operatorVoter, expected).Output()
		var receipt struct {
			SourceSHA                 string `json:"sourceSHA"`
			RunID                     string `json:"runID"`
			RunAttempt                string `json:"runAttempt"`
			Nonce                     string `json:"nonce"`
			MaterialDigest            string `json:"materialDigest"`
			IndependentReviewRequired bool   `json:"independentReviewRequired"`
			ActualTunnelVerified      bool   `json:"actualTunnelVerified"`
			ExecutedBFTFinality       bool   `json:"executedBFTFinalityVerified"`
			MainnetAuthorized         bool   `json:"mainnetAuthorized"`
			PublicReconstructed       bool   `json:"publicMaterialReconstructed"`
			ApprovalInstalled         bool   `json:"operatorApprovalInstalled"`
			LaunchAuthorized          bool   `json:"launchAuthorized"`
		}
		if err != nil || json.Unmarshal(receiptWire, &receipt) != nil ||
			receipt.SourceSHA != source || receipt.RunID != "701" || receipt.RunAttempt != "1" ||
			receipt.Nonce != nonce || receipt.MaterialDigest != expected ||
			!receipt.IndependentReviewRequired || !receipt.PublicReconstructed || receipt.ApprovalInstalled ||
			receipt.LaunchAuthorized || receipt.ActualTunnelVerified || receipt.ExecutedBFTFinality || receipt.MainnetAuthorized {
			t.Fatal("offline public reconstruction receipt refused", err)
		}
		badInitial := material
		badInitial.InitialB64 = base64.StdEncoding.EncodeToString(append([]byte{wire[0] ^ 1}, wire[1:]...))
		badMaterialWire, err := json.Marshal(badInitial)
		if err != nil {
			t.Fatal(err)
		}
		badCandidate := publicFile("altered-material.json", badMaterialWire)
		for _, invalid := range []*exec.Cmd{
			review(contextFile, candidate, operatorPin, operatorVoter, strings.Repeat("f", 64)),
			review(contextFile, candidate, publicFile("wrong-genesis.json", badPinJSON), operatorVoter, expected),
			review(contextFile, candidate, operatorPin, publicFile("wrong-voter.pub", f.validatorA[1].PublicKey().Bytes()), expected),
			review(contextFile, badCandidate, operatorPin, operatorVoter, digest(badMaterialWire)),
			review(publicFile("wrong-context.json", bytes.Replace(contextWire, []byte("701"), []byte("702"), 1)), candidate, operatorPin, operatorVoter, expected),
		} {
			if out, err := invalid.Output(); err == nil || len(out) != 0 {
				t.Fatal("invalid public operator reconstruction emitted receipt")
			}
		}
		t.Log("ZAR3_WAN_OFFLINE_OPERATOR_REAL_EXECUTABLE_RECONSTRUCTION_PASS")
	}
	t.Log("ZAR3_WAN_ORIGINAL_LOCAL_ENROLLMENT_EXECUTABLE_PASS")
	t.Log("ZAR3_WAN_PUBLIC_MATERIAL_PREPARATION_EXECUTABLE_PASS")
	state := filepath.Join(dir, "state")
	script := "../../../ci/cloudflare/zephyr-v3-wan-floor-bootstrap.sh"
	publicEnv := []string{"ZEPHYR_WAN_INITIAL_B64=" + material.InitialB64,
		"ZEPHYR_WAN_HISTORY_B64=" + material.HistoryB64,
		"ZEPHYR_WAN_CLIENT_PUBLIC_B64=" + material.ClientPublicB64}
	bootstrap := func() *exec.Cmd {
		if wrapper != "" {
			// sudo/runuser may scrub inherited environment. Pass only the
			// three explicit PUBLIC enrollment inputs across the wrapper.
			args := append([]string{"/usr/bin/env"}, publicEnv...)
			args = append(args, "/bin/sh", script, bin, state, listen)
			return exec.CommandContext(ctx, wrapper, args...)
		}
		cmd := exec.CommandContext(ctx, "/bin/sh", script, bin, state, listen)
		cmd.Env = append(os.Environ(), publicEnv...)
		return cmd
	}
	cmd := bootstrap()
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
	if wrapper != "" && addr != listen {
		t.Fatal("unexpected routed IPv6 endpoint")
	}
	// Read the actual fixed public snapshot using the same argv shape as
	// the operator provider exec. In the routed lab it runs inside the
	// floor namespace, not through the validator's network connection.
	// This fixture has a shared filesystem; it does not prove remote custody.
	snapshotPath := filepath.Join(state, "public-enrollment.json")
	var snapshotCmd *exec.Cmd
	if wrapper != "" {
		snapshotCmd = exec.CommandContext(ctx, wrapper, "/bin/cat", snapshotPath)
	} else {
		snapshotCmd = exec.CommandContext(ctx, "/bin/cat", snapshotPath)
	}
	snapshot, err := snapshotCmd.Output()
	var observed struct {
		Address            string `json:"address"`
		ResponderPublicB64 string `json:"responderPublicB64"`
		CertificatePEMB64  string `json:"certificatePEMB64"`
	}
	if err != nil || len(snapshot) > 12000 || json.Unmarshal(snapshot, &observed) != nil {
		t.Fatal("public snapshot readback", err)
	}
	canonicalSnapshot, err := json.Marshal(observed)
	if err != nil || !bytes.Equal(snapshot, append(canonicalSnapshot, '\n')) ||
		observed.Address != listen || observed.ResponderPublicB64 != fields[1] ||
		observed.CertificatePEMB64 != fields[2] {
		t.Fatal("exact public-only snapshot does not match guest")
	}
	if st, err := os.Lstat(snapshotPath); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		t.Fatal("snapshot permissions")
	}
	if _, err := os.Lstat(filepath.Join(state, "public-enrollment.tmp")); !os.IsNotExist(err) {
		t.Fatal("temporary snapshot was not atomically published")
	}
	pub, err = base64.StdEncoding.DecodeString(observed.ResponderPublicB64)
	if err != nil || len(pub) != PublicKeySize {
		t.Fatal("public snapshot responder")
	}
	certPEM, err = base64.StdEncoding.DecodeString(observed.CertificatePEMB64)
	if err != nil {
		t.Fatal("public snapshot certificate")
	}
	// The distinct fixture operator signs the actual snapshot bytes.
	// In the local dynamic-port case only, the trusted test pipe supplies
	// the assigned port; the real WAN path requires the exact fixed IPv6.
	t.Log("ZAR3_WAN_FIXED_PUBLIC_SNAPSHOT_READBACK_PASS")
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
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	publicJSON := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, raw)
	}
	pin := sha256.Sum256(operator.PublicKey().Bytes())
	scopePath := publicJSON("scope.json", scope)
	operatorPath := write("operator.pin", pin[:])
	initialPath := write("initial.zar3", wire)
	clientPublicPath := write("client.pub", client.PublicKey().Bytes())
	responderPath := write("responder.pub", pub)
	certificatePath := write("cert.pem", certPEM)
	operatorSeed := operator.Bytes()
	operatorSeedPath := write("operator.seed", operatorSeed)
	clear(operatorSeed)
	expiry := time.Now().Add(120 * time.Second).Unix()
	issuer := exec.CommandContext(ctx, filepath.Join(bin, "zephyr-v3-enroll-research"),
		"-operation", "sign-wan-floor", "-seed", operatorSeedPath, "-expected", initialPath,
		"-wan-scope", scopePath, "-wan-operator-pin", operatorPath, "-wan-client-public", clientPublicPath,
		"-wan-responder-public", responderPath, "-wan-certificate", certificatePath,
		"-wan-expiry-unix", strconv.FormatInt(expiry, 10))
	issuer.Stderr = os.Stderr
	proofWire, err := issuer.Output()
	var signed ExperimentalSignedWANFloorPin
	if err != nil || json.Unmarshal(proofWire, &signed) != nil {
		t.Fatal("offline operator executable issuance", err)
	}
	// The signer receives the exact serialized proof from the issuer,
	// not a test-generated or reconstructed packet.
	proofPath := write("proof.json", proofWire)
	if err := os.Remove(operatorSeedPath); err != nil {
		t.Fatal("fixture operator seed isolation", err)
	}
	// Verify the exact public proof from the actual guest snapshot using
	// the public-only executable, before constructing the floor channel.
	// The issuer seed has already been removed.
	verifyProof := exec.CommandContext(ctx, filepath.Join(bin, "zephyr-v3-enroll-research"),
		"-operation", "verify-wan-floor", "-expected", initialPath,
		"-wan-scope", scopePath, "-wan-operator-pin", operatorPath, "-wan-client-public", clientPublicPath,
		"-wan-responder-public", responderPath, "-wan-certificate", certificatePath, "-wan-proof", proofPath)
	verifiedScope, err := verifyProof.Output()
	expectedScopeJSON, marshalErr := json.Marshal(scope)
	if err != nil || marshalErr != nil || !bytes.Equal(verifiedScope, append(expectedScopeJSON, '\n')) {
		t.Fatal("public verifier rejected actual guest identity", err)
	}
	// Exercise the exact public bundle verification before any floor
	// channel on the routed fixture. The issuer seed is already absent.
	if node := os.Getenv("ZEPHYR_WAN_REVIEW_NODE"); node != "" && wrapper != "" {
		contextWire := []byte(fmt.Sprintf(`{"sourceSHA":"%s","runID":"%s","runAttempt":"%s","nonce":"%s"}`, scope.SourceSHA, scope.RunID, scope.RunAttempt, scope.Nonce))
		prefix := fmt.Sprintf(`{"domain":"zephyr/v3/research/wan-floor-material/1","sourceSHA":"%s","runID":"%s","runAttempt":"%s","nonce":"%s",`, scope.SourceSHA, scope.RunID, scope.RunAttempt, scope.Nonce)
		digest := fmt.Sprintf("%x", sha256.Sum256(append([]byte(prefix), bytes.TrimSpace(materialWire)[1:]...)))
		type publicBundle struct {
			Scope              ExperimentalWANFloorScope `json:"scope"`
			MaterialDigest     string                    `json:"materialDigest"`
			ResponderPublicB64 string                    `json:"responderPublicB64"`
			CertificatePEMB64  string                    `json:"certificatePEMB64"`
			ProofB64           string                    `json:"proofB64"`
		}
		bundle := publicBundle{scope, digest, base64.StdEncoding.EncodeToString(pub),
			base64.StdEncoding.EncodeToString(certPEM), base64.StdEncoding.EncodeToString(proofWire)}
		contextFile := write("bundle-context.json", contextWire)
		verify := func(p, b string) *exec.Cmd {
			return exec.CommandContext(ctx, node, "../../../scripts/v3-wan-verify-operator-bundle.mjs",
				enroll, contextFile, filepath.Join(localDir, "material.json"), p, b, digest)
		}
		bundlePath := publicJSON("operator-bundle.json", bundle)
		out, err := verify(operatorPath, bundlePath).Output()
		var receipt struct {
			Scope                     ExperimentalWANFloorScope `json:"scope"`
			MaterialDigest            string                    `json:"materialDigest"`
			OperatorSignatureVerified bool                      `json:"operatorSignatureVerified"`
			ActualTunnelVerified      bool                      `json:"actualTunnelVerified"`
			ExecutedBFTFinality        bool                      `json:"executedBFTFinalityVerified"`
			MainnetAuthorized         bool                      `json:"mainnetAuthorized"`
		}
		if err != nil || json.Unmarshal(out, &receipt) != nil || receipt.Scope != scope ||
			receipt.MaterialDigest != digest || !receipt.OperatorSignatureVerified ||
			receipt.ActualTunnelVerified || receipt.ExecutedBFTFinality || receipt.MainnetAuthorized {
			t.Fatal("public operator bundle verification", err)
		}
		badScope := bundle
		badScope.Scope.Address = "[fdaa:7e70:3::3]:19473"
		badDigest := bundle
		badDigest.MaterialDigest = strings.Repeat("f", 64)
		badProof := bundle
		badBytes := bytes.Clone(proofWire)
		badBytes[len(badBytes)/2] ^= 1
		badProof.ProofB64 = base64.StdEncoding.EncodeToString(badBytes)
		for _, invalid := range []*exec.Cmd{
			verify(write("bundle-wrong.pin", bytes.Repeat([]byte{1}, 32)), bundlePath),
			verify(operatorPath, publicJSON("bundle-wrong-scope.json", badScope)),
			verify(operatorPath, publicJSON("bundle-wrong-digest.json", badDigest)),
			verify(operatorPath, publicJSON("bundle-wrong-proof.json", badProof)),
		} {
			if out, err := invalid.Output(); err == nil || len(out) != 0 {
				t.Fatal("invalid public operator bundle emitted receipt")
			}
		}
		t.Log("ZAR3_WAN_PUBLIC_OPERATOR_BUNDLE_REAL_VERIFICATION_PASS")
	}
	t.Log("ZAR3_WAN_PUBLIC_PREPARE_ISSUE_VERIFY_EXECUTABLE_PASS")
	values := signed.Values
	now := time.Now()
	if values.Scope != scope || values.NotAfterUnix != expiry ||
		values.RecordSHA256 != sha256.Sum256(wire) ||
		values.ClientSHA256 != sha256.Sum256(client.PublicKey().Bytes()) ||
		values.ResponderSHA256 != sha256.Sum256(pub) ||
		values.CertificateSHA256 != sha256.Sum256(cert.Bytes) {
		t.Fatal("issuer changed independent enrollment inputs")
	}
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
	reject(scope, pin, wire, pub, cert.Bytes, signed, time.Unix(values.NotAfterUnix, 0))
	reject(scope, pin, wire, pub, cert.Bytes, signed, time.Unix(values.NotBeforeUnix-1, 0))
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
	// Exercise the real validator executable, not just its Go constructor.
	// Retain independent scope, operator pin and initial record separately.
	currentPath := write("current.zar3", wire)
	voterPath := localVoterPath
	// Use the original generated seed directly, without copying it.
	clientPath := localClientPath
	args := []string{"-journal-dir", journal, "-expected", currentPath, "-voter-seed", voterPath,
		"-client-seed", clientPath, "-server-public", responderPath,
		"-floor-address", addr, "-floor-hostname", "zephyr-floor.invalid", "-tls-root", certificatePath}
	wanArgs := []string{"-wan-scope", scopePath, "-wan-operator-pin", operatorPath, "-wan-initial", initialPath, "-wan-proof", proofPath}
	block := f.proposed[0]
	candidate := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers, Transition: block.Executed.Transition, Proposal: block.Proposal}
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
	invoke := func(phase Purpose, qc *ExperimentalPhaseCertificate, extra []string, wantOK bool) (ExperimentalAnchoredValidatorRecord, Evidence) {
		t.Helper()
		raw, err := json.Marshal(struct {
			Operation string
			Mode      ExperimentalAnchoredMode
			History   ExperimentalValidatorHistory
			Proposal  ExperimentalUncommittedV3Proposal
			Phase     Purpose
			QC        *ExperimentalPhaseCertificate
			Timeouts  []ExperimentalRoundTimeoutCertificate
		}{"vote", ExperimentalAnchoredHandover, history, candidate, phase, qc, prefix})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, filepath.Join(bin, "zephyr-v3-validator-research"), append(append([]string(nil), args...), extra...)...)
		cmd.Stdin = bytes.NewReader(raw)
		cmd.Stderr = os.Stderr
		output, err := cmd.Output()
		if !wantOK {
			if err == nil || len(output) != 0 {
				t.Fatal("invalid WAN CLI invocation emitted evidence")
			}
			return ExperimentalAnchoredValidatorRecord{}, Evidence{}
		}
		var reply struct {
			Status string
			Record []byte
			Vote   []byte
		}
		if err != nil || json.Unmarshal(output, &reply) != nil || reply.Status != "ok" {
			t.Fatal("WAN validator CLI", err, string(output))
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
	invoke(PurposePrevote, nil, wanArgs[:2], false)
	bad := append([]string(nil), wanArgs...)
	bad[3] = write("wrong-operator.pin", make([]byte, 32))
	invoke(PurposePrevote, nil, bad, false)
	bad = append([]string(nil), wanArgs...)
	bad[7] = publicJSON("forged.json", forged)
	invoke(PurposePrevote, nil, bad, false)
	if verifyAnchoredFloor(ctx, store, initial) != nil {
		t.Fatal("rejected WAN enrollment changed floor")
	}
	next, vote := invoke(PurposePrevote, nil, wanArgs, true)
	local := NewExperimentalLocalAnchoredFloorStore(filepath.Join(state, "floor"))
	if next.Journal.Revision != 2 || vote.VerifyCryptographic(g.network, 0, PurposePrevote) != nil ||
		verifyAnchoredFloor(ctx, local, next) != nil {
		t.Fatal("guest bootstrap vote")
	}
	nextWire, err := next.MarshalBinary()
	if err != nil || os.WriteFile(currentPath, nextWire, 0o600) != nil {
		t.Fatal("retain exact successor")
	}
	final, precommit := invoke(PurposePrecommit, &block.Executed.Phases.PrevoteQC, wanArgs, true)
	if final.Journal.Revision != 3 || final.PreviousDigest != next.Digest ||
		precommit.VerifyCryptographic(g.network, 0, PurposePrecommit) != nil || verifyAnchoredFloor(ctx, local, final) != nil {
		t.Fatal("WAN CLI original identity PRECOMMIT")
	}
	replay := bootstrap()
	if err := replay.Run(); err == nil {
		t.Fatal("existing state rebootstrap accepted")
	}
	if wrapper != "" {
		stopCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		if output, err := exec.CommandContext(stopCtx, wrapper, "--stop").CombinedOutput(); err != nil {
			t.Fatal("routed WAN floor shutdown", err, string(output))
		}
		_ = cmd.Wait()
		t.Log("ZAR3_WAN_TWO_NETWORK_NAMESPACES_IPV6_ISSUER_PREVOTE_PRECOMMIT_PASS")
	} else {
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
	}
	t.Log("ZAR3_WAN_GUEST_BOOTSTRAP_LOCAL_IDENTITY_AUTHENTICATED_PREVOTE_PASS\nZAR3_WAN_PINNED_VALIDATOR_CLI_PREVOTE_PRECOMMIT_PASS\nZAR3_WAN_OFFLINE_ISSUER_TO_VALIDATOR_EXECUTABLE_PASS")
}
