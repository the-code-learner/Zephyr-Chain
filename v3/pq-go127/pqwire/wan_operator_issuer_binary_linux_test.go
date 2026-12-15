//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestV3WANOfflineOperatorIssuerExecutable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := testV3OnlyChain(t)
	g := f.genesis
	parent, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	voter := f.validatorA[0]
	record, err := NewExperimentalAnchoredValidatorRecord(voter.PublicKey().Bytes(), g.pin, parent, root)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := record.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	gen := func() *mldsa.PrivateKey {
		t.Helper()
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	operator, client, responder := gen(), gen(), gen()
	now := time.Now()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zephyr-floor.invalid"},
		DNSNames: []string{"zephyr-floor.invalid"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "enroll")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", binary, "../cmd/zephyr-v3-enroll-research")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatal("build issuer", err, string(output))
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	seed := operator.Bytes()
	seedPath := write("operator.seed", seed)
	clear(seed)
	pin := sha256.Sum256(operator.PublicKey().Bytes())
	scope := ExperimentalWANFloorScope{SourceSHA: strings.Repeat("a", 40), RunID: "701", RunAttempt: "1",
		Nonce: strings.Repeat("b", 32), Address: "[fdaa::1]:19473"}
	scopeJSON, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	args := []string{"-operation", "sign-wan-floor", "-seed", seedPath, "-expected", write("initial.zar3", initial),
		"-wan-scope", write("scope.json", scopeJSON), "-wan-operator-pin", write("operator.pin", pin[:]),
		"-wan-client-public", write("client.pub", client.PublicKey().Bytes()),
		"-wan-responder-public", write("responder.pub", responder.PublicKey().Bytes()),
		"-wan-certificate", write("cert.pem", certPEM), "-wan-expiry-unix", strconv.FormatInt(now.Unix()+120, 10)}
	invoke := func(a []string) ([]byte, error) {
		t.Helper()
		return exec.CommandContext(ctx, binary, a...).Output()
	}
	out, err := invoke(args)
	var proof ExperimentalSignedWANFloorPin
	if err != nil || json.Unmarshal(out, &proof) != nil {
		t.Fatal("offline issuance", err)
	}
	if _, err := NewExperimentalOperatorPinnedWANFloorStore(scope, pin, initial, client, responder.PublicKey().Bytes(), der, proof, time.Now()); err != nil {
		t.Fatal("issuer output not independently verifiable", err)
	}
	badScope := append([]byte("{\"RunID\":\"701\","), scopeJSON[1:]...)
	for _, bad := range []struct {
		index int
		value string
	}{
		{7, write("duplicate.json", badScope)},
		{9, write("wrong.pin", make([]byte, 32))},
		{11, write("voter.pub", voter.PublicKey().Bytes())},
		{13, write("same-client.pub", client.PublicKey().Bytes())},
		{15, write("multiple.pem", append(bytes.Clone(certPEM), certPEM...))},
		{17, strconv.FormatInt(now.Unix()-1, 10)},
		{17, strconv.FormatInt(now.Unix()+3600, 10)},
	} {
		a := append([]string(nil), args...)
		a[bad.index] = bad.value
		if out, err := invoke(a); err == nil || len(out) != 0 {
			t.Fatal("invalid operator input emitted proof", bad.index)
		}
	}
	voterSeed := voter.Bytes()
	voterSeedPath := write("voter.seed", voterSeed)
	clear(voterSeed)
	voterPin := sha256.Sum256(voter.PublicKey().Bytes())
	a := append([]string(nil), args...)
	a[3], a[9] = voterSeedPath, write("voter.pin", voterPin[:])
	if out, err := invoke(a); err == nil || len(out) != 0 {
		t.Fatal("consensus key used as operator")
	}
	// The separate runner verification uses only public files, not even
	// the client seed. Remove the issuer seed before invoking it.
	if err := os.Remove(seedPath); err != nil {
		t.Fatal(err)
	}
	verifyArgs := []string{"-operation", "verify-wan-floor", "-expected", args[5],
		"-wan-scope", args[7], "-wan-operator-pin", args[9], "-wan-client-public", args[11],
		"-wan-responder-public", args[13], "-wan-certificate", args[15], "-wan-proof", write("proof.json", out)}
	verified, err := invoke(verifyArgs)
	if err != nil || !bytes.Equal(verified, append(bytes.Clone(scopeJSON), '\n')) {
		t.Fatal("public verifier did not emit exact independent scope", err)
	}
	tampered := proof
	tampered.SignedWitness = bytes.Clone(proof.SignedWitness)
	tampered.SignedWitness[len(tampered.SignedWitness)-1] ^= 1
	raw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		index int
		value string
	}{
		{5, filepath.Join(dir, "duplicate.json")},
		{7, filepath.Join(dir, "wrong.pin")},
		{9, filepath.Join(dir, "voter.pub")},
		{11, filepath.Join(dir, "same-client.pub")},
		{13, filepath.Join(dir, "multiple.pem")},
		{15, write("tampered-proof.json", raw)},
	} {
		a := append([]string(nil), verifyArgs...)
		a[bad.index] = bad.value
		if output, err := invoke(a); err == nil || len(output) != 0 {
			t.Fatal("invalid public verification emitted scope", bad.index)
		}
	}
	if output, err := invoke(append(append([]string(nil), verifyArgs...), "-seed", voterSeedPath)); err == nil || len(output) != 0 {
		t.Fatal("public verifier accepted secret input")
	}
	t.Log("ZAR3_WAN_OFFLINE_PUBLIC_VERIFIER_EXECUTABLE_PASS")
	t.Log("ZAR3_WAN_OFFLINE_OPERATOR_ISSUER_EXECUTABLE_PASS")
}
