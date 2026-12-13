package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Ed25519 here is ONLY a disposable x509 lab fixture in _test.go.
// V3 non-test signer authentication remains FIPS204 ML-DSA65.
func pinnedCertificateFixture(t *testing.T, uris ...string) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]*url.URL, 0, len(uris))
	for _, v := range uris {
		parsed, err := url.Parse(v)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, parsed)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(9127), Subject: pkix.Name{CommonName: peerName},
		DNSNames: []string{peerName}, URIs: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestV3GHFlyPinnedRequesterCertificateStrictSingleSANAndKeyCommitment(t *testing.T) {
	original, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(original.PublicKey().Bytes())
	validURI := ghKeyPinURI + hex.EncodeToString(digest[:])
	raw := pinnedCertificateFixture(t, validURI)
	pin, err := pinnedRequesterFromPEM(raw)
	if err != nil || pin != digest {
		t.Fatal("original GH ML-DSA public-key commitment not bound into test certificate", err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if pin == sha256.Sum256(other.PublicKey().Bytes()) {
		t.Fatal("unrelated signer was treated as the original GH-owned key")
	}
	cases := map[string][]byte{
		"no prior enrolled GH key":   pinnedCertificateFixture(t),
		"second ambiguous URI pin":   pinnedCertificateFixture(t, validURI, validURI),
		"wrong protocol domain":      pinnedCertificateFixture(t, "urn:cortex:v3:gh-mldsa65:"+hex.EncodeToString(digest[:])),
		"uppercase noncanonical hex": pinnedCertificateFixture(t, ghKeyPinURI+strings.ToUpper(hex.EncodeToString(digest[:]))),
		"short public key hash":      pinnedCertificateFixture(t, ghKeyPinURI+"1234"),
		"zero hash":                  pinnedCertificateFixture(t, ghKeyPinURI+strings.Repeat("0", 64)),
		"trailing extra PEM":         append(append([]byte(nil), raw...), raw...),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := pinnedRequesterFromPEM(payload); err == nil {
				t.Fatal("malformed, duplicated or absent original-GH key pin accepted")
			}
		})
	}
}

func TestV3GHFlyOriginalRunIssuesOnceOnlyRunnerLocalMLDSASeed(t *testing.T) {
	scope := scope{SHA: strings.Repeat("a", 40), Run: "123456", Attempt: "1"}
	t.Setenv("RUNNER_TEMP", t.TempDir())
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
	t.Setenv("GITHUB_SHA", scope.SHA)
	t.Setenv("GITHUB_RUN_ID", scope.Run)
	t.Setenv("GITHUB_RUN_ATTEMPT", scope.Attempt)
	path := pinnedGHKeyFile()
	args := []string{"-mode=issue-key", "-sha=" + scope.SHA, "-run=" + scope.Run,
		"-attempt=" + scope.Attempt, "-out=" + path}
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("original protected runner could not create GH-only signer: %d %q", code, errOut.String())
	}
	if len(strings.TrimSpace(out.String())) != 64 {
		t.Fatal("public signer hash not emitted in canonical size")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("original GH ephemeral signer seed not protected by exclusive 0600 file", err)
	}
	key, err := loadPinnedGHKey()
	if err != nil || key == nil {
		t.Fatal("original protected GH signer seed cannot be recovered", err)
	}
	actual := sha256.Sum256(key.PublicKey().Bytes())
	if strings.TrimSpace(out.String()) != hex.EncodeToString(actual[:]) {
		t.Fatal("emitted value was not original public-key digest")
	}
	out.Reset()
	if code := run(args, &out, &errOut); code == 0 {
		t.Fatal("second invocation replaced the original GH runner's exclusive seed")
	}
	t.Setenv("GITHUB_REF", "refs/heads/untrusted")
	args[len(args)-1] = "-out=" + path + "-wrong"
	if code := run(args, &out, &errOut); code == 0 {
		t.Fatal("untrusted ref/path could issue a signer")
	}
}
