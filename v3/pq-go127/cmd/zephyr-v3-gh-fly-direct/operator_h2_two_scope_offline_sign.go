package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// A separately operated human signs a SECOND, short-lived, deployment-run
// permit only AFTER the already reviewed original H0/H1/H2 source enrollment
// and full original six-VM public execution have been independently checked.
// This input must be cross-checked against source-run and deployment-run
// OIDC/requester records obtained by an operator OUTSIDE GitHub artifacts.
// A syntactically valid input does NOT establish independent governance.
const offlineTwoScopeH2ReviewProtocol = "zephyr/v3/gh-fly/offline-reviewed-source-to-deployment/1"

type offlineTwoScopeH2Review struct {
	Protocol                     string
	SourceSHA                    string
	SourceRun                    string
	SourceAttempt                string
	SourceRequesterSHA256        string
	DeploymentSHA                string
	DeploymentRun                string
	DeploymentAttempt            string
	DeploymentRequesterSHA256    string
	SourceOperatorEnvelopeSHA256 string
	SourceOriginalPacketSHA256   string
	OperatorAuthoritySHA256      string
	ValidFromUnix                int64
	ValidUntilUnix               int64
}

func decodeOfflineTwoScopeH2Review(
	deployment scope, raw []byte, now time.Time,
) (scope, scope, twoScopeH2DeploymentValues, error) {
	fail := func() (scope, scope, twoScopeH2DeploymentValues, error) {
		return scope{}, scope{}, twoScopeH2DeploymentValues{}, rejected
	}
	if !deployment.ok() || now.IsZero() || len(raw) == 0 || len(raw) > 4096 ||
		rejectAmbiguousBridgeJSON(raw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var approved offlineTwoScopeH2Review
	if d.Decode(&approved) != nil || d.Decode(new(any)) != io.EOF ||
		approved.Protocol != offlineTwoScopeH2ReviewProtocol ||
		approved.DeploymentSHA != deployment.SHA ||
		approved.DeploymentRun != deployment.Run ||
		approved.DeploymentAttempt != deployment.Attempt ||
		approved.SourceSHA != deployment.SHA ||
		approved.SourceRun == approved.DeploymentRun ||
		approved.ValidFromUnix <= 0 ||
		approved.ValidUntilUnix <= approved.ValidFromUnix ||
		approved.ValidUntilUnix-approved.ValidFromUnix > int64(twoScopeH2MaxPermitLifetime/time.Second) ||
		now.Unix() < approved.ValidFromUnix-int64(twoScopeH2MaxClockSkew/time.Second) ||
		now.Unix() >= approved.ValidUntilUnix {
		return fail()
	}
	source := scope{
		SHA: approved.SourceSHA, Run: approved.SourceRun,
		Attempt: approved.SourceAttempt, RequireGHRunnerPolka: true,
	}
	if !source.ok() {
		return fail()
	}
	sourceRequester, err := decodeOfflineH2Hex(approved.SourceRequesterSHA256)
	if err != nil {
		return fail()
	}
	deployRequester, err := decodeOfflineH2Hex(approved.DeploymentRequesterSHA256)
	if err != nil {
		return fail()
	}
	sourceEnvelope, err := decodeOfflineH2Hex(approved.SourceOperatorEnvelopeSHA256)
	if err != nil {
		return fail()
	}
	sourcePacket, err := decodeOfflineH2Hex(approved.SourceOriginalPacketSHA256)
	if err != nil {
		return fail()
	}
	operator, err := decodeOfflineH2Hex(approved.OperatorAuthoritySHA256)
	if err != nil || operator == sourceRequester ||
		operator == deployRequester || sourceRequester == deployRequester {
		return fail()
	}
	source.PinnedGHKeyHash = sourceRequester
	deployment.PinnedGHKeyHash = deployRequester
	return source, deployment, twoScopeH2DeploymentValues{
		Protocol:  twoScopeH2DeploymentProtocol,
		SourceSHA: source.SHA, SourceRun: source.Run, SourceAttempt: source.Attempt,
		DeploymentSHA: deployment.SHA, DeploymentRun: deployment.Run,
		DeploymentAttempt:            deployment.Attempt,
		SourceOperatorEnvelopeSHA256: sourceEnvelope,
		SourceOriginalPacketSHA256:   sourcePacket,
		OperatorAuthoritySHA256:      operator,
		DeploymentRequesterSHA256:    deployRequester,
		ValidFromUnix:                approved.ValidFromUnix, ValidUntilUnix: approved.ValidUntilUnix,
	}, nil
}

// signOfflineTwoScopeH2Deployment reads only private local 0600 inputs in
// 0700 dirs. It NEVER obtains a key from CI, creates a key, opens a network
// connection or modifies Fly/Cloudflare. The operator seed is opened ONLY
// after original signatures, wallet execution, both original QCs, reviewed
// hashes, source/run identity and requested expiry have been verified.
func signOfflineTwoScopeH2Deployment(
	deployment scope,
	reviewPath, sourceEnvelopePath, sourcePacketPath, keyPath, outPath string,
	now time.Time,
) (string, error) {
	fail := func() (string, error) { return "", rejected }
	if !deployment.ok() || now.IsZero() ||
		os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("CI") == "true" ||
		os.Getenv("GITHUB_ACTIONS") == "1" || os.Getenv("CI") == "1" ||
		!filepath.IsAbs(outPath) || filepath.Clean(outPath) != outPath {
		return fail()
	}
	inputs := []string{reviewPath, sourceEnvelopePath, sourcePacketPath, keyPath}
	for i, path := range inputs {
		if path == outPath || !filepath.IsAbs(path) ||
			filepath.Clean(path) != path {
			return fail()
		}
		for j := 0; j < i; j++ {
			if path == inputs[j] {
				return fail()
			}
			left, leftErr := os.Lstat(path)
			right, rightErr := os.Lstat(inputs[j])
			if leftErr != nil || rightErr != nil || os.SameFile(left, right) {
				return fail()
			}
		}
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
	source, dep, values, err := decodeOfflineTwoScopeH2Review(
		deployment, reviewRaw, now,
	)
	if err != nil {
		return fail()
	}
	enrollmentRaw, err := readOfflineOwnerFile(
		sourceEnvelopePath, maxSourceRunOperatorEnrollmentBytes,
	)
	if err != nil || sha256.Sum256(enrollmentRaw) != values.SourceOperatorEnvelopeSHA256 {
		return fail()
	}
	enrollment, err := decodeStrictTwoScopeH2SourceEnvelope(enrollmentRaw)
	if err != nil {
		return fail()
	}
	// The separate expected authority hash comes from HUMAN REVIEW,
	// not from the untrusted envelope's embedded signing public key.
	trusted, err := enrollOriginalTwoHeightOperatorPins(
		source, values.OperatorAuthoritySHA256, enrollment,
	)
	if err != nil {
		return fail()
	}
	packetRaw, err := readOfflineOwnerFile(
		sourcePacketPath, maxOriginalExecutedTwoHeightTransportBytes,
	)
	if err != nil || rejectAmbiguousBridgeJSON(packetRaw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(packetRaw))
	d.DisallowUnknownFields()
	var original pqwire.GHRunnerExecutedTwoHeightBundle
	if d.Decode(&original) != nil || d.Decode(new(any)) != io.EOF {
		return fail()
	}
	canonical, err := json.Marshal(&original)
	if err != nil || len(canonical) == 0 ||
		len(canonical) > maxOriginalExecutedTwoHeightTransportBytes ||
		sha256.Sum256(canonical) != values.SourceOriginalPacketSHA256 {
		return fail()
	}
	// The full original execution is validated against ALREADY PINNED
	// H0/H1/H2 values before even opening the operator's private key.
	if _, err := verifyOriginalExecutedTwoHeightBridgeProof(trusted, &original); err != nil {
		return fail()
	}
	for _, boot := range original.H1.Boots {
		if sha256.Sum256(boot.PublicKey) == dep.PinnedGHKeyHash {
			return fail()
		}
	}
	seed, err := readOfflineOwnerFile(keyPath, 4096)
	if err != nil {
		return fail()
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	for i := range seed {
		seed[i] = 0
	}
	if err != nil {
		return fail()
	}
	pub := key.PublicKey().Bytes()
	fingerprint := sha256.Sum256(pub)
	if fingerprint != values.OperatorAuthoritySHA256 ||
		!bytes.Equal(pub, enrollment.OperatorKey) {
		return fail()
	}
	permitTarget, err := twoScopeH2DeploymentTarget(values)
	if err != nil {
		return fail()
	}
	witness, err := pqwire.SignExperimental(
		key, pqwire.PurposeWitness, dep.network(), 0, 2, 0, permitTarget,
	)
	if err != nil {
		return fail()
	}
	wire, err := witness.MarshalBinary()
	if err != nil {
		return fail()
	}
	permit, err := json.Marshal(signedTwoScopeH2Deployment{
		Values: values, OperatorKey: pub, SignedWitness: wire,
	})
	if err != nil || len(permit) == 0 || len(permit) > maxSourceRunOperatorEnrollmentBytes {
		return fail()
	}
	// Re-verify through the SAME two-scope admission prerequisite future
	// provider administration must invoke. This is NOT a durable CAS.
	if _, err := verifyTwoScopeH2ResearchGate(
		source, dep, fingerprint, enrollmentRaw, &original, permit, now,
	); err != nil {
		return fail()
	}
	file, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fail()
	}
	if n, err := file.Write(append(permit, '\n')); err != nil || n != len(permit)+1 {
		file.Close()
		os.Remove(outPath)
		return fail()
	}
	if file.Sync() != nil || file.Close() != nil {
		os.Remove(outPath)
		return fail()
	}
	return fmt.Sprintf("%x", fingerprint), nil
}
