package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// An independently controlled verifier can attest its completed Go FIPS204
// reexecution OFFLINE. The public signed receipt may cross an untrusted
// channel; the receiving administrator must pin its distinct verifier key
// independently and still verify live B OIDC and atomic one-use D1.
const h2GoAttestationProtocol = "zephyr/v3/gh-fly/go-verified-d1-attestation/1"

type h2GoAttestation struct {
	Protocol             string                   `json:"protocol"`
	IssuedUnix           int64                    `json:"issuedUnix"`
	Receipt              h2ProviderD1ClaimReceipt `json:"receipt"`
	VerifierPublicKeyB64 string                   `json:"verifierPublicKeyB64"`
	SignatureB64         string                   `json:"signatureB64"`
}

// Fixed-order JSON array, not arbitrary object serialization. All string
// fields are canonical ASCII hex or decimal IDs, and both times are integer
// Unix seconds. Domain, issuer pin and all 14 receipt fields are signed
// using PURE ML-DSA-65 with empty FIPS204 context (no prehash mode).
func h2GoAttestationMessage(r h2ProviderD1ClaimReceipt, verifierSHA256 string, issuedUnix int64) ([]byte, error) {
	return json.Marshal([]any{
		h2GoAttestationProtocol, issuedUnix, verifierSHA256,
		r.PermitSHA256, r.SourceSHA, r.SourceRun, r.SourceAttempt,
		r.SourceRequesterSHA256, r.DeploymentSHA, r.DeploymentRun,
		r.DeploymentAttempt, r.DeploymentRequesterSHA256, r.OperatorAuthoritySHA256,
		r.SourceEnrollmentSHA256, r.SourceOriginalPacketSHA256,
		r.ValidFromUnix, r.ValidUntilUnix,
	})
}

// There is deliberately no command that signs a caller-provided receipt.
// Only the full real A/B verifier can reach the key loader, and the exact
// reviewed permit values must agree with the original signed public input.
func verifyAndAttestProviderH2(
	source, deployment scope, reviewed twoScopeH2DeploymentValues,
	enrollment, packet, permit []byte, verifierPin [32]byte, now time.Time,
	loadKey func() (*mldsa.PrivateKey, error),
) (h2GoAttestation, error) {
	fail := func() (h2GoAttestation, error) { return h2GoAttestation{}, rejected }
	if loadKey == nil || verifierPin == ([32]byte{}) || now.IsZero() ||
		now.Unix() <= 0 || verifierPin == source.PinnedGHKeyHash ||
		verifierPin == deployment.PinnedGHKeyHash || verifierPin == reviewed.OperatorAuthoritySHA256 ||
		len(enrollment) == 0 || len(enrollment) > maxSourceRunOperatorEnrollmentBytes ||
		len(packet) == 0 || len(packet) > maxOriginalExecutedTwoHeightTransportBytes ||
		len(permit) == 0 || len(permit) > maxSourceRunOperatorEnrollmentBytes {
		return fail()
	}
	p, err := decodeStrictTwoScopeH2Permit(permit)
	if err != nil || p.Values != reviewed {
		return fail()
	}
	receipt, err := verifyProviderH2AndBuildD1ClaimReceipt(
		source, deployment, hex.EncodeToString(reviewed.OperatorAuthoritySHA256[:]),
		base64.StdEncoding.EncodeToString(enrollment),
		base64.StdEncoding.EncodeToString(packet),
		base64.StdEncoding.EncodeToString(permit), now,
	)
	if err != nil {
		return fail()
	}
	// The bytes have already passed strict original packet decoding and
	// cryptographic validation above. Do not allow the verifier identity
	// to alias any of the authenticated original consensus validators.
	var original pqwire.GHRunnerExecutedTwoHeightBundle
	if json.Unmarshal(packet, &original) != nil {
		return fail()
	}
	for _, boot := range original.H1.Boots {
		if sha256.Sum256(boot.PublicKey) == verifierPin {
			return fail()
		}
	}
	key, err := loadKey()
	if err != nil || key == nil {
		return fail()
	}
	pub := key.PublicKey().Bytes()
	if len(pub) != mldsa.MLDSA65().PublicKeySize() || sha256.Sum256(pub) != verifierPin {
		return fail()
	}
	msg, err := h2GoAttestationMessage(receipt, hex.EncodeToString(verifierPin[:]), now.Unix())
	if err != nil {
		return fail()
	}
	sig, err := key.Sign(nil, msg, nil)
	if err != nil || len(sig) != mldsa.MLDSA65().SignatureSize() ||
		mldsa.Verify(key.PublicKey(), msg, sig, nil) != nil {
		return fail()
	}
	out := h2GoAttestation{}
	out.Protocol = h2GoAttestationProtocol
	out.IssuedUnix = now.Unix()
	out.Receipt = receipt
	out.VerifierPublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	out.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	return out, nil
}

// Operator/administrator-owned local files only. No signing in CI, no
// key generation, no network, no Fly or D1 write. The independently
// reviewed A/B configuration and verifier pin are NOT inferred from the
// untrusted public packet or from the signed attestation itself.
func attestOfflineH2Deployment(
	deployment scope, reviewPath, enrollmentPath, packetPath, permitPath,
	keyPath, verifierHex, outPath string, now time.Time,
) (string, error) {
	fail := func() (string, error) { return "", rejected }
	if !deployment.ok() || now.IsZero() || os.Getenv("GITHUB_ACTIONS") != "" ||
		os.Getenv("CI") != "" || !filepath.IsAbs(outPath) || filepath.Clean(outPath) != outPath {
		return fail()
	}
	pin, err := decodeOfflineH2Hex(verifierHex)
	if err != nil {
		return fail()
	}
	inputs := []string{reviewPath, enrollmentPath, packetPath, permitPath, keyPath}
	infos := make([]os.FileInfo, 0, len(inputs))
	for _, path := range inputs {
		if path == outPath || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fail()
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fail()
		}
		for _, other := range infos {
			if os.SameFile(info, other) {
				return fail()
			}
		}
		infos = append(infos, info)
	}
	dir, err := os.Lstat(filepath.Dir(outPath))
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return fail()
	}
	if _, err := os.Lstat(outPath); !os.IsNotExist(err) {
		return fail()
	}
	reviewRaw, err := readOfflineOwnerFile(reviewPath, 4096)
	if err != nil {
		return fail()
	}
	source, dep, reviewed, err := decodeOfflineTwoScopeH2Review(deployment, reviewRaw, now)
	if err != nil {
		return fail()
	}
	enrollment, err := readOfflineOwnerFile(enrollmentPath, maxSourceRunOperatorEnrollmentBytes)
	if err != nil {
		return fail()
	}
	packet, err := readOfflineOwnerFile(packetPath, maxOriginalExecutedTwoHeightTransportBytes)
	if err != nil {
		return fail()
	}
	permit, err := readOfflineOwnerFile(permitPath, maxSourceRunOperatorEnrollmentBytes)
	if err != nil {
		return fail()
	}
	attestation, err := verifyAndAttestProviderH2(source, dep, reviewed, enrollment, packet, permit, pin, now,
		func() (*mldsa.PrivateKey, error) {
			seed, err := readOfflineOwnerFile(keyPath, mldsa.PrivateKeySize)
			if err != nil {
				return nil, rejected
			}
			defer clear(seed)
			return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
		})
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(attestation)
	if err != nil || len(raw) > 16384 {
		return fail()
	}
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fail()
	}
	n, writeErr := f.Write(append(raw, '\n'))
	syncErr := f.Sync()
	closeErr := f.Close()
	if n != len(raw)+1 || writeErr != nil || syncErr != nil || closeErr != nil {
		os.Remove(outPath)
		return fail()
	}
	return fmt.Sprintf("%x", pin), nil
}
