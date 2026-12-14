package main

// Research-only GH->Fly requester admission: the original GH runner generates
// its ML-DSA-65 key BEFORE provisioning the disposable Fly VM. Its public-key
// SHA256 commitment travels in a URI SAN of the already OIDC-provisioned,
// one-run test certificate. Only the GH VM holds the ML-DSA private seed.
// This is NOT a production identity provider, PQ x509, secure enclave or
// independently administered validator key-custody system.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const ghKeyPinURI = "urn:zephyr:v3:gh-mldsa65:"
const ghKeyFileName = "zephyr-v3-gh-fly-direct-mldsa.key"

func originalGHRunner(s scope) bool {
	return s.ok() && os.Getenv("GITHUB_ACTIONS") == "true" &&
		os.Getenv("RUNNER_OS") == "Linux" &&
		os.Getenv("GITHUB_REPOSITORY") == "the-code-learner/Zephyr-Chain" &&
		os.Getenv("GITHUB_REF") == "refs/heads/main" &&
		os.Getenv("GITHUB_EVENT_NAME") == "workflow_dispatch" &&
		os.Getenv("GITHUB_SHA") == s.SHA &&
		os.Getenv("GITHUB_RUN_ID") == s.Run &&
		os.Getenv("GITHUB_RUN_ATTEMPT") == s.Attempt
}

func pinnedGHKeyFile() string {
	return filepath.Join(os.Getenv("RUNNER_TEMP"), ghKeyFileName)
}

// issuePinnedGHKey creates one exclusive, runner-local ML-DSA seed; no
// repository/Actions artifact, Worker, Fly Machine or console receives it.
// The return value is ONLY SHA256(public key), suitable for test cert SAN.
func issuePinnedGHKey(path string) (string, error) {
	if os.Getenv("RUNNER_TEMP") == "" || path != pinnedGHKeyFile() {
		return "", rejected
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", rejected
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", rejected
	}
	defer f.Close()
	raw := key.Bytes()
	if len(raw) == 0 || len(raw) > 4096 {
		_ = os.Remove(path)
		return "", rejected
	}
	if n, err := f.Write(raw); err != nil || n != len(raw) {
		_ = os.Remove(path)
		return "", rejected
	}
	if f.Sync() != nil {
		_ = os.Remove(path)
		return "", rejected
	}
	digest := sha256.Sum256(key.PublicKey().Bytes())
	return hex.EncodeToString(digest[:]), nil
}

func loadPinnedGHKey() (*mldsa.PrivateKey, error) {
	if os.Getenv("RUNNER_TEMP") == "" {
		return nil, rejected
	}
	path := pinnedGHKeyFile()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Size() < 1 || info.Size() > 4096 {
		return nil, rejected
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, rejected
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() ||
		opened.Mode().Perm() != 0600 || opened.Size() != mldsa.PrivateKeySize {
		return nil, rejected
	}
	raw, err := io.ReadAll(io.LimitReader(f, mldsa.PrivateKeySize+1))
	if err != nil || len(raw) != mldsa.PrivateKeySize {
		clear(raw)
		return nil, rejected
	}
	defer clear(raw)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, rejected
	}
	return key, nil
}

func pinnedRequesterFromDER(raw []byte) ([32]byte, error) {
	leaf, err := x509.ParseCertificate(raw)
	if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return [32]byte{}, rejected
	}
	san := leaf.URIs[0].String()
	if !strings.HasPrefix(san, ghKeyPinURI) {
		return [32]byte{}, rejected
	}
	encoded := strings.TrimPrefix(san, ghKeyPinURI)
	if len(encoded) != 64 || strings.ToLower(encoded) != encoded {
		return [32]byte{}, rejected
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) != 32 {
		return [32]byte{}, rejected
	}
	var pin [32]byte
	copy(pin[:], decoded)
	if pin == ([32]byte{}) {
		return [32]byte{}, rejected
	}
	return pin, nil
}

func pinnedRequesterFromPEM(certPEM []byte) ([32]byte, error) {
	if len(certPEM) < 200 || len(certPEM) > 4096 {
		return [32]byte{}, rejected
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return [32]byte{}, rejected
	}
	return pinnedRequesterFromDER(block.Bytes)
}
