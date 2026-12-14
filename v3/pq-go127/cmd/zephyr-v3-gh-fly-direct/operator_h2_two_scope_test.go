package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func TestV3GHFlyTwoScopeIndependentOperatorOriginalH1H2SourceAndLaterDeployment(t *testing.T) {
	source := scope{
		SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1",
		RequireGHRunnerPolka: true,
	}
	bundle, originalScope, _ := testOriginalExecutedH1H2TLSFixture(t, source)
	source.PinnedGHKeyHash = originalScope.PinnedGHKeyHash
	// The separate deployment GH VM has a newly provisioned transport
	// ML-DSA-65 key and OIDC run identity. These must NEVER be silently
	// set to the old original-validator run's key or run ID.
	newRequester, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	deployment := scope{
		SHA: source.SHA, Run: "67890", Attempt: "1",
		PinnedGHKeyHash: sha256.Sum256(newRequester.PublicKey().Bytes()),
	}
	operator, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	operatorKey := operator.PublicKey().Bytes()
	authority := sha256.Sum256(operatorKey)
	oldPin := operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: source.SHA, RunID: source.Run, Attempt: source.Attempt,
		GHRequesterSHA256: source.PinnedGHKeyHash,
		H0:                originalScope.ExecutedParentPin,
		H0StateRoot:       originalScope.ExecutedParentStateRoot,
		H1BlockHash:       originalScope.ExecutedTipBlockHash,
		H1StateRoot:       originalScope.ExecutedTipStateRoot,
		H2BlockHash:       originalScope.ExecutedH2BlockHash,
		H2StateRoot:       originalScope.ExecutedH2StateRoot,
	}
	pinTarget, err := operatorTwoHeightPinTarget(oldPin)
	if err != nil {
		t.Fatal(err)
	}
	oldWitness, err := pqwire.SignExperimental(
		operator, pqwire.PurposeWitness, source.network(), 0, 2, 0, pinTarget,
	)
	if err != nil {
		t.Fatal(err)
	}
	oldWire, err := oldWitness.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	originalEnvelope, err := json.Marshal(signedOperatorTwoHeightPins{
		Values: oldPin, OperatorKey: operatorKey, SignedWitness: oldWire,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1800000000, 0).UTC()
	originalRaw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	values := twoScopeH2DeploymentValues{
		Protocol:  twoScopeH2DeploymentProtocol,
		SourceSHA: source.SHA, SourceRun: source.Run, SourceAttempt: source.Attempt,
		DeploymentSHA: deployment.SHA, DeploymentRun: deployment.Run,
		DeploymentAttempt:            deployment.Attempt,
		SourceOperatorEnvelopeSHA256: sha256.Sum256(originalEnvelope),
		SourceOriginalPacketSHA256:   sha256.Sum256(originalRaw),
		OperatorAuthoritySHA256:      authority,
		DeploymentRequesterSHA256:    deployment.PinnedGHKeyHash,
		ValidFromUnix:                fixedNow.Unix() - 3,
		ValidUntilUnix:               fixedNow.Unix() + 600,
	}
	sign := func(v twoScopeH2DeploymentValues) []byte {
		t.Helper()
		target, err := twoScopeH2DeploymentTarget(v)
		if err != nil {
			t.Fatal(err)
		}
		e, err := pqwire.SignExperimental(
			operator, pqwire.PurposeWitness, deployment.network(), 0, 2, 0, target,
		)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := e.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		result, err := json.Marshal(signedTwoScopeH2Deployment{
			Values: v, OperatorKey: operatorKey, SignedWitness: wire,
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	genuinePermit := sign(values)
	// Derive the future D1 claim values from the ACTUAL Go FIPS 204
	// dual-run proof, not a requester-provided JSON "verified" flag.
	receipt, err := verifyProviderH2AndBuildD1ClaimReceipt(
		source, deployment, hex.EncodeToString(authority[:]),
		base64.StdEncoding.EncodeToString(originalEnvelope),
		base64.StdEncoding.EncodeToString(originalRaw),
		base64.StdEncoding.EncodeToString(genuinePermit), fixedNow,
	)
	wantPermitHash := sha256.Sum256(genuinePermit)
	wantSourceEnvelopeHash := sha256.Sum256(originalEnvelope)
	wantOriginalHash := sha256.Sum256(originalRaw)
	if err != nil ||
		receipt.PermitSHA256 != hex.EncodeToString(wantPermitHash[:]) ||
		receipt.SourceSHA != source.SHA ||
		receipt.SourceRun != source.Run ||
		receipt.SourceAttempt != source.Attempt ||
		receipt.SourceRequesterSHA256 != hex.EncodeToString(source.PinnedGHKeyHash[:]) ||
		receipt.DeploymentSHA != deployment.SHA ||
		receipt.DeploymentRun != deployment.Run ||
		receipt.DeploymentAttempt != deployment.Attempt ||
		receipt.DeploymentRequesterSHA256 != hex.EncodeToString(deployment.PinnedGHKeyHash[:]) ||
		receipt.OperatorAuthoritySHA256 != hex.EncodeToString(authority[:]) ||
		receipt.SourceEnrollmentSHA256 != hex.EncodeToString(wantSourceEnvelopeHash[:]) ||
		receipt.SourceOriginalPacketSHA256 != hex.EncodeToString(wantOriginalHash[:]) ||
		receipt.ValidFromUnix != values.ValidFromUnix ||
		receipt.ValidUntilUnix != values.ValidUntilUnix {
		t.Fatalf("real ML-DSA verified provider claim receipt missing required B OIDC or original A/permit bindings: %v", err)
	}
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(receiptJSON, &fields); err != nil || len(fields) != 14 ||
		fields["sourceSHA"] != source.SHA ||
		fields["deploymentRun"] != deployment.Run ||
		fields["sourceOriginalPacketSHA256"] != hex.EncodeToString(wantOriginalHash[:]) ||
		fields["permitSHA256"] != hex.EncodeToString(wantPermitHash[:]) {
		t.Fatal("Go public receipt contract does not match the Cloudflare source-only D1 claim field names")
	}
	// Use a FOURTH distinct laboratory key: the independent provider-side
	// verifier is not the source requester, B requester or operator.
	verifierKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	verifierPin := sha256.Sum256(verifierKey.PublicKey().Bytes())
	loadCalls := 0
	loader := func() (*mldsa.PrivateKey, error) {
		loadCalls++
		return verifierKey, nil
	}
	attestation, err := verifyAndAttestProviderH2(source, deployment, values,
		originalEnvelope, originalRaw, genuinePermit, verifierPin, fixedNow, loader)
	if err != nil || loadCalls != 1 || attestation.Receipt != receipt ||
		attestation.Protocol != h2GoAttestationProtocol || attestation.IssuedUnix != fixedNow.Unix() {
		t.Fatal("real independent verifier attestation failed:", err)
	}
	attestationJSON, err := json.Marshal(attestation)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("attestation refuses malformed evidence before reading key", func(t *testing.T) {
		bad := values
		bad.DeploymentRun = "67891"
		for _, invalid := range []struct {
			review twoScopeH2DeploymentValues
			packet []byte
			pin    [32]byte
			now    time.Time
		}{
			{bad, originalRaw, verifierPin, fixedNow},
			{values, []byte("{}"), verifierPin, fixedNow},
			{values, originalRaw, authority, fixedNow},
			{values, originalRaw, deployment.PinnedGHKeyHash, fixedNow},
			{values, originalRaw, verifierPin, fixedNow.Add(11 * time.Minute)},
		} {
			loadCalls = 0
			got, err := verifyAndAttestProviderH2(source, deployment, invalid.review,
				originalEnvelope, invalid.packet, genuinePermit, invalid.pin, invalid.now, loader)
			if err == nil || got != (h2GoAttestation{}) || loadCalls != 0 {
				t.Fatal("untrusted evidence reached verifier key loader")
			}
		}
	})
	t.Run("offline verifier exports only a verified public attestation", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		review := offlineTwoScopeH2Review{}
		review.Protocol = offlineTwoScopeH2ReviewProtocol
		review.SourceSHA, review.SourceRun, review.SourceAttempt = source.SHA, source.Run, source.Attempt
		review.SourceRequesterSHA256 = hex.EncodeToString(source.PinnedGHKeyHash[:])
		review.DeploymentSHA, review.DeploymentRun, review.DeploymentAttempt = deployment.SHA, deployment.Run, deployment.Attempt
		review.DeploymentRequesterSHA256 = hex.EncodeToString(deployment.PinnedGHKeyHash[:])
		review.SourceOperatorEnvelopeSHA256 = hex.EncodeToString(wantSourceEnvelopeHash[:])
		review.SourceOriginalPacketSHA256 = hex.EncodeToString(wantOriginalHash[:])
		review.OperatorAuthoritySHA256 = hex.EncodeToString(authority[:])
		review.ValidFromUnix, review.ValidUntilUnix = values.ValidFromUnix, values.ValidUntilUnix
		reviewRaw, err := json.Marshal(review)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{"review.json", "enrollment.json", "packet.json", "permit.json", "verifier.seed"}
		material := [][]byte{reviewRaw, originalEnvelope, originalRaw, genuinePermit, verifierKey.Bytes()}
		for i := range names {
			names[i] = filepath.Join(dir, names[i])
			if err := os.WriteFile(names[i], material[i], 0600); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("CI", "true")
		t.Setenv("GITHUB_ACTIONS", "true")
		output := filepath.Join(dir, "attestation.json")
		call := func(pin string) (string, error) {
			return attestOfflineH2Deployment(deployment, names[0], names[1], names[2],
				names[3], names[4], pin, output, fixedNow)
		}
		pinHex := hex.EncodeToString(verifierPin[:])
		if _, err := call(pinHex); err == nil {
			t.Fatal("offline verifier must not sign on CI")
		}
		t.Setenv("CI", "")
		t.Setenv("GITHUB_ACTIONS", "")
		if _, err := call(strings.Repeat("f", 64)); err == nil {
			t.Fatal("foreign verifier pin accepted")
		}
		if _, err := os.Lstat(output); !os.IsNotExist(err) {
			t.Fatal("attestation file created on refusal")
		}
		if got, err := call(pinHex); err != nil || got != pinHex {
			t.Fatal("offline verified attestation:", err)
		}
		out, err := os.ReadFile(output)
		var decoded h2GoAttestation
		if err != nil || json.Unmarshal(out, &decoded) != nil || decoded.Receipt != receipt ||
			decoded.VerifierPublicKeyB64 != attestation.VerifierPublicKeyB64 {
			t.Fatal("incorrect offline attestation export")
		}
		if _, err := call(pinHex); err == nil {
			t.Fatal("offline signer overwrote public attestation")
		}
	})
	// The CI-only cross-runtime contract test consumes an ephemeral PUBLIC
	// receipt generated *after* genuine Go FIPS204 verification. Only the
	// 14-field public digest record is written, never the synthetic operator
	// private key, OIDC token, Fly token or signed original packet.
	// This file is NOT an authenticated production Go -> Worker channel.
	if requested := os.Getenv("ZEPHYR_V3_H2_GO_D1_RECEIPT_OUTPUT"); requested != "" {
		expected := filepath.Join(os.Getenv("RUNNER_TEMP"), "zephyr-v3-h2-go-verified-public-receipt.json")
		if os.Getenv("GITHUB_ACTIONS") != "true" ||
			os.Getenv("GITHUB_REPOSITORY") != "the-code-learner/Zephyr-Chain" ||
			os.Getenv("RUNNER_TEMP") == "" || requested != expected {
			t.Fatal("refuse cross-runtime fixture outside exact source-only GH runner scope")
		}
		out, err := os.OpenFile(expected, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal("refuse overwrite/symlink of provider verified test fixture:", err)
		}
		if _, err := out.Write(append(receiptJSON, '\n')); err != nil {
			out.Close()
			t.Fatal("failed to write verified public fixture:", err)
		}
		if err := out.Close(); err != nil {
			t.Fatal("failed to finalize verified public fixture:", err)
		}
		signed, err := os.OpenFile(expected+".attestation", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal("refuse overwrite of signed test fixture:", err)
		}
		if _, err := signed.Write(append(attestationJSON, '\n')); err != nil {
			signed.Close()
			t.Fatal("write signed test fixture:", err)
		}
		if err := signed.Close(); err != nil {
			t.Fatal(err)
		}
	}

	refuseReceipt := func(name string, src, dep scope, operatorHex, enrollment, packet, permit string, now time.Time) {
		t.Helper()
		t.Run("receipt "+name, func(t *testing.T) {
			got, e := verifyProviderH2AndBuildD1ClaimReceipt(src, dep,
				operatorHex, enrollment, packet, permit, now)
			if e == nil || got != (h2ProviderD1ClaimReceipt{}) {
				t.Fatal("source-only provider built an insertable D1 claim without authentic FIPS204 A/B verification")
			}
		})
	}
	goodEnrollment := base64.StdEncoding.EncodeToString(originalEnvelope)
	goodPacket := base64.StdEncoding.EncodeToString(originalRaw)
	goodPermit := base64.StdEncoding.EncodeToString(genuinePermit)
	refuseReceipt("missing independently pinned operator", source, deployment,
		"", goodEnrollment, goodPacket, goodPermit, fixedNow)
	refuseReceipt("wrong operator", source, deployment,
		strings.Repeat("f", 64), goodEnrollment, goodPacket, goodPermit, fixedNow)
	refuseReceipt("foreign signed original packet", source, deployment,
		hex.EncodeToString(authority[:]), goodEnrollment,
		base64.StdEncoding.EncodeToString([]byte("{}")), goodPermit, fixedNow)
	swappedRun := deployment
	swappedRun.Run = "67891"
	refuseReceipt("foreign actual GH B OIDC", source, swappedRun,
		hex.EncodeToString(authority[:]), goodEnrollment, goodPacket, goodPermit, fixedNow)
	refuseReceipt("expired B permit", source, deployment,
		hex.EncodeToString(authority[:]), goodEnrollment, goodPacket, goodPermit, fixedNow.Add(11*time.Minute))
	// Exercise the exact future provider ADMIN input boundary, rather than
	// only the in-memory cryptographic helper. Public JSON cannot self-pin.
	authorityHex := hex.EncodeToString(authority[:])
	enrollmentB64 := base64.StdEncoding.EncodeToString(originalEnvelope)
	packetB64 := base64.StdEncoding.EncodeToString(originalRaw)
	permitB64 := base64.StdEncoding.EncodeToString(genuinePermit)
	provider, err := parseProviderTwoScopeH2Admission(
		source, deployment, authorityHex,
		enrollmentB64, packetB64, permitB64, fixedNow,
	)
	if err != nil || provider.PermitHash != sha256.Sum256(genuinePermit) ||
		!provider.Source.OperatorPinEnrollmentVerified ||
		!provider.Source.RequireExecutedH2 || provider.Deployment != deployment {
		t.Fatalf("provider two-run independent FIPS 204 preflight rejected genuine signed original H1/H2: %v", err)
	}
	// Deliberate replay: cryptographic read-only preflight is stateless.
	// Only the future provider-side durable atomic CAS can reject reuse.
	repeated, err := parseProviderTwoScopeH2Admission(
		source, deployment, authorityHex,
		enrollmentB64, packetB64, permitB64, fixedNow,
	)
	if err != nil || repeated.PermitHash != provider.PermitHash {
		t.Fatal("provider preflight unexpectedly claimed to be a durable one-use permit CAS")
	}
	refuseProvider := func(name string, src, dep scope, trusted, enrollment, packet, permit string, now time.Time) {
		t.Helper()
		t.Run("provider "+name, func(t *testing.T) {
			got, e := parseProviderTwoScopeH2Admission(
				src, dep, trusted, enrollment, packet, permit, now,
			)
			if e == nil || got != (verifiedTwoScopeH2Research{}) {
				t.Fatal("provider accepted malformed, swapped or untrusted source/deployment authority")
			}
		})
	}
	refuseProvider("missing independent authority", source, deployment, "",
		enrollmentB64, packetB64, permitB64, fixedNow)
	refuseProvider("uppercase authority not canonical", source, deployment,
		strings.ToUpper(authorityHex), enrollmentB64, packetB64, permitB64, fixedNow)
	refuseProvider("public source self-pin is not authority", source, deployment,
		hex.EncodeToString(source.PinnedGHKeyHash[:]), enrollmentB64, packetB64, permitB64, fixedNow)
	refuseProvider("malformed original packet base64", source, deployment,
		authorityHex, enrollmentB64, packetB64+"\\n", permitB64, fixedNow)
	refuseProvider("noncanonical deployment permit base64", source, deployment,
		authorityHex, enrollmentB64, packetB64, "_"+permitB64[1:], fixedNow)
	refuseProvider("oversized enrollment", source, deployment,
		authorityHex, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), maxSourceRunOperatorEnrollmentBytes+1)), packetB64, permitB64, fixedNow)
	refuseProvider("ambiguous original H1 packet JSON", source, deployment,
		authorityHex, enrollmentB64,
		base64.StdEncoding.EncodeToString(bytes.Replace(originalRaw,
			[]byte(`"H1":`), []byte(`"H1":null,"H1":`), 1)), permitB64, fixedNow)
	refuseProvider("foreign source GH attempt", scope{
		SHA: source.SHA, Run: source.Run, Attempt: "2",
		PinnedGHKeyHash: source.PinnedGHKeyHash, RequireGHRunnerPolka: true,
	}, deployment, authorityHex, enrollmentB64, packetB64, permitB64, fixedNow)
	otherDeployment := deployment
	otherDeployment.Run = "67891"
	refuseProvider("foreign verified B OIDC run", source, otherDeployment,
		authorityHex, enrollmentB64, packetB64, permitB64, fixedNow)
	refuseProvider("expired B permit", source, deployment, authorityHex,
		enrollmentB64, packetB64, permitB64, fixedNow.Add(11*time.Minute))
	got, err := verifyTwoScopeH2ResearchGate(
		source, deployment, authority, originalEnvelope, &bundle,
		genuinePermit, fixedNow,
	)
	if err != nil || !got.Source.OperatorPinEnrollmentVerified ||
		!got.Source.RequireExecutedH2 || got.Deployment != deployment ||
		got.Source.OperatorPinAuthoritySHA256 != authority ||
		got.Original.h2Hash != originalScope.ExecutedH2BlockHash ||
		got.Original.h2Root != originalScope.ExecutedH2StateRoot ||
		got.Original.executedHash != originalScope.ExecutedTipBlockHash ||
		got.Original.executedRoot != originalScope.ExecutedTipStateRoot ||
		got.PermitHash != sha256.Sum256(genuinePermit) {
		t.Fatalf("genuine two-scope signed source and independent deployment admission failed: %v", err)
	}

	refuse := func(name string, src, dep scope, anchor [32]byte, old []byte,
		b *pqwire.GHRunnerExecutedTwoHeightBundle, permit []byte, now time.Time) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			got, e := verifyTwoScopeH2ResearchGate(src, dep, anchor, old, b, permit, now)
			if e == nil || got != (verifiedTwoScopeH2Research{}) {
				t.Fatal("foreign, expired, replaced or self-pinned dual-scope deployment accepted")
			}
		})
	}
	refuse("no independent operator authority", source, deployment, [32]byte{},
		originalEnvelope, &bundle, genuinePermit, fixedNow)
	refuse("substituted operator anchor", source, deployment,
		sha256.Sum256([]byte("forged independent operator")),
		originalEnvelope, &bundle, genuinePermit, fixedNow)
	refuse("original source and deployment cannot be same run", source,
		scope{SHA: source.SHA, Run: source.Run, Attempt: "2",
			PinnedGHKeyHash: deployment.PinnedGHKeyHash}, authority,
		originalEnvelope, &bundle, genuinePermit, fixedNow)
	changedDeployment := deployment
	changedDeployment.Run = "67891"
	refuse("foreign deployment GH OIDC run", source, changedDeployment,
		authority, originalEnvelope, &bundle, genuinePermit, fixedNow)
	changedDeployment = deployment
	changedDeployment.Attempt = "2"
	refuse("replayed deployment attempt", source, changedDeployment,
		authority, originalEnvelope, &bundle, genuinePermit, fixedNow)
	changedDeployment = deployment
	changedDeployment.SHA = strings.Repeat("b", 40)
	refuse("changed reviewed deployment source SHA", source, changedDeployment,
		authority, originalEnvelope, &bundle, genuinePermit, fixedNow)
	changedDeployment = deployment
	changedDeployment.PinnedGHKeyHash = sha256.Sum256([]byte("second GH transport key"))
	refuse("deployment swaps original pinned GH transport requester",
		source, changedDeployment, authority, originalEnvelope, &bundle,
		genuinePermit, fixedNow)
	changedDeployment = deployment
	changedDeployment.PinnedGHKeyHash = source.PinnedGHKeyHash
	refuse("transport GH self-reuses original source requester identity",
		source, changedDeployment, authority, originalEnvelope, &bundle,
		genuinePermit, fixedNow)
	changedDeployment = deployment
	changedDeployment.RequireExecutedH2 = true
	refuse("tainted prearmed deployment trust scope", source,
		changedDeployment, authority, originalEnvelope, &bundle,
		genuinePermit, fixedNow)
	changedSource := source
	changedSource.Run = "12346"
	refuse("foreign original source GH run", changedSource, deployment,
		authority, originalEnvelope, &bundle, genuinePermit, fixedNow)
	changedSource = source
	changedSource.PinnedGHKeyHash = deployment.PinnedGHKeyHash
	refuse("original requester changed after separate approval", changedSource,
		deployment, authority, originalEnvelope, &bundle, genuinePermit, fixedNow)
	changedSource = source
	changedSource.OperatorPinEnrollmentVerified = true
	refuse("partly preenrolled source may not overwrite offpath pin", changedSource,
		deployment, authority, originalEnvelope, &bundle, genuinePermit, fixedNow)
	refuse("no original public packet", source, deployment, authority,
		originalEnvelope, nil, genuinePermit, fixedNow)
	badBundle := bundle
	badBundle.H2Precommits = append([][]byte(nil), bundle.H2Precommits...)
	badBundle.H2Precommits[0] = append([]byte(nil), bundle.H2Precommits[0]...)
	badBundle.H2Precommits[0][len(badBundle.H2Precommits[0])-1] ^= 0x10
	refuse("tampered original H2 FIPS204 precommit before deployment",
		source, deployment, authority, originalEnvelope, &badBundle,
		genuinePermit, fixedNow)
	refuse("unknown original operator JSON", source, deployment, authority,
		append(append([]byte(nil), originalEnvelope...), []byte("{}")...),
		&bundle, genuinePermit, fixedNow)
	refuse("duplicate original operator H0-H1-H2 key", source, deployment,
		authority, bytes.Replace(originalEnvelope, []byte(`"Values":`),
			[]byte(`"Values":null,"Values":`), 1),
		&bundle, genuinePermit, fixedNow)
	refuse("trailing deployment permit", source, deployment, authority,
		originalEnvelope, &bundle, append(append([]byte(nil), genuinePermit...), []byte("{}")...),
		fixedNow)
	refuse("duplicate deployment permit values", source, deployment, authority,
		originalEnvelope, &bundle,
		bytes.Replace(genuinePermit, []byte(`"Values":`),
			[]byte(`"Values":null,"Values":`), 1), fixedNow)
	refuse("not before validity window", source, deployment, authority,
		originalEnvelope, &bundle, genuinePermit, fixedNow.Add(-time.Hour))
	refuse("expired approval", source, deployment, authority,
		originalEnvelope, &bundle, genuinePermit, fixedNow.Add(11*time.Minute))
	refuse("zero verifier wall clock", source, deployment, authority,
		originalEnvelope, &bundle, genuinePermit, time.Time{})
	changed := values
	changed.ValidUntilUnix = changed.ValidFromUnix + int64(twoScopeH2MaxPermitLifetime/time.Second) + 1
	refuse("separately signed too long permit", source, deployment, authority,
		originalEnvelope, &bundle, sign(changed), fixedNow)
	changed = values
	changed.SourceOriginalPacketSHA256 = sha256.Sum256([]byte("substituted original six-host proof"))
	refuse("operator signed a different exact original six-VM packet", source,
		deployment, authority, originalEnvelope, &bundle, sign(changed), fixedNow)
	changed = values
	changed.SourceOperatorEnvelopeSHA256 = sha256.Sum256([]byte("different original envelope"))
	refuse("real signature on swapped original operator approval", source,
		deployment, authority, originalEnvelope, &bundle, sign(changed), fixedNow)
	changed = values
	changed.DeploymentRun = "98765"
	refuse("real signature on different deployment run", source, deployment,
		authority, originalEnvelope, &bundle, sign(changed), fixedNow)
	changed = values
	changed.OperatorAuthoritySHA256 = sha256.Sum256([]byte("other authority"))
	refuse("real signature endorses foreign authority", source, deployment,
		authority, originalEnvelope, &bundle, sign(changed), fixedNow)
	changed = values
	changed.DeploymentRequesterSHA256 = sha256.Sum256([]byte("forged deployment requester"))
	refuse("real signature endorses foreign GH transport requester",
		source, deployment, authority, originalEnvelope, &bundle, sign(changed), fixedNow)
	// Invalid ML-DSA wire must fail even with perfectly matching public
	// hashes and all correctly approved original source checkpoint pins.
	var wire signedTwoScopeH2Deployment
	if err := json.Unmarshal(genuinePermit, &wire); err != nil {
		t.Fatal(err)
	}
	wire.SignedWitness[100] ^= 0x10
	badPermit, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	refuse("forged deployment ML-DSA-65 operator signature", source, deployment,
		authority, originalEnvelope, &bundle, badPermit, fixedNow)
}
