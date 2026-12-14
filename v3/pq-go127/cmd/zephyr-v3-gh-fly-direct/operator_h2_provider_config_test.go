package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestV3GHFlyProviderAdminSignedH0H1H2EnrollmentStrictBeforeTLS(t *testing.T) {
	source := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	_, approved, _ := testOriginalExecutedH1H2TLSFixture(t, source)
	initial := scope{
		SHA: approved.SHA, Run: approved.Run, Attempt: approved.Attempt,
		RequireGHRunnerPolka: true, PinnedGHKeyHash: approved.PinnedGHKeyHash,
	}
	pins := operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: initial.SHA, RunID: initial.Run, Attempt: initial.Attempt,
		GHRequesterSHA256: initial.PinnedGHKeyHash,
		H0:                approved.ExecutedParentPin,
		H0StateRoot:       approved.ExecutedParentStateRoot,
		H1BlockHash:       approved.ExecutedTipBlockHash,
		H1StateRoot:       approved.ExecutedTipStateRoot,
		H2BlockHash:       approved.ExecutedH2BlockHash,
		H2StateRoot:       approved.ExecutedH2StateRoot,
	}
	auth, authorityHash := testSignOperatorTwoHeightPins(t, initial, pins)
	raw, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := hex.EncodeToString(authorityHash[:])
	packet := base64.StdEncoding.EncodeToString(raw)
	s, err := parseProviderOperatorEnrollment(initial, fingerprint, packet)
	if err != nil || !s.OperatorPinEnrollmentVerified ||
		s.OperatorPinAuthoritySHA256 != authorityHash ||
		s.ExecutedParentPin != approved.ExecutedParentPin ||
		s.ExecutedParentStateRoot != approved.ExecutedParentStateRoot ||
		s.ExecutedTipBlockHash != approved.ExecutedTipBlockHash ||
		s.ExecutedH2BlockHash != approved.ExecutedH2BlockHash ||
		s.ExecutedH2StateRoot != approved.ExecutedH2StateRoot ||
		!s.RequireExecutedProof || !s.RequireExecutedH2 {
		t.Fatalf("provider-admin operator enrollment failed before TLS: %v", err)
	}
	reject := func(name string, sender scope, key, bundle string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			got, err := parseProviderOperatorEnrollment(sender, key, bundle)
			if err == nil || got != (scope{}) {
				t.Fatal("foreign, replayed or ambiguous administrator-supplied H0-H1-H2 authority accepted")
			}
		})
	}
	reject("absent out-of-band authority", initial, "", packet)
	reject("all-zero separately claimed authority", initial, strings.Repeat("0", 64), packet)
	reject("unknown authority", initial, strings.Repeat("1", 64), packet)
	reject("noncanonical uppercase authority fingerprint", initial, strings.ToUpper(fingerprint), packet)
	reject("truncated public admin attestation", initial, fingerprint, packet[:len(packet)-4])
	// Outer encoding is ASCII JSON, so it may contain no '+' characters.
	// Force one non-standard base64url alphabet byte deterministically.
	reject("noncanonical alternate base64", initial, fingerprint, packet[:1]+"_"+packet[2:])
	reject("unexpected literal newline", initial, fingerprint, packet+"\n")
	reject("wrong source SHA", scope{SHA: strings.Repeat("b", 40), Run: initial.Run, Attempt: initial.Attempt,
		RequireGHRunnerPolka: true, PinnedGHKeyHash: initial.PinnedGHKeyHash}, fingerprint, packet)
	differentRun := initial
	differentRun.Run = "54321"
	reject("different GitHub run", differentRun, fingerprint, packet)
	differentAttempt := initial
	differentAttempt.Attempt = "2"
	reject("different GitHub attempt", differentAttempt, fingerprint, packet)
	differentGH := initial
	differentGH.PinnedGHKeyHash = sha256.Sum256([]byte("other pinned GH requester"))
	reject("other requester key", differentGH, fingerprint, packet)
	reject("duplicate enrollment", s, fingerprint, packet)
	// Keep the full provider ADMIN boundary fail-closed, not only the
	// lower-level enrollment helper: this envelope has a fresh genuine
	// ML-DSA operator signature but its H0 is for a foreign network.
	foreign := pins
	foreign.H0.Network = sha256.Sum256([]byte("authentically-approved-foreign-provider-H0"))
	foreignSigned, foreignFingerprint := testSignOperatorTwoHeightPins(t, initial, foreign)
	foreignJSON, err := json.Marshal(foreignSigned)
	if err != nil {
		t.Fatal(err)
	}
	reject("genuinely signed but foreign-network provider H0", initial,
		hex.EncodeToString(foreignFingerprint[:]), base64.StdEncoding.EncodeToString(foreignJSON))
	stale := initial
	stale.ExecutedParentPin = pins.H0
	reject("provider already has a conflicting H0 trust pin", stale, fingerprint, packet)
	reject("duplicate outer JSON property", initial, fingerprint,
		base64.StdEncoding.EncodeToString(bytes.Replace(
			raw, []byte(`"Values":`), []byte(`"Values":null,"Values":`), 1)))
	reject("unexpected nested trust property", initial, fingerprint,
		base64.StdEncoding.EncodeToString(bytes.Replace(
			raw, []byte(`"SourceSHA":`), []byte(`"OperatorWasIndependent":true,"SourceSHA":`), 1)))
	reject("trailing second signed packet", initial, fingerprint,
		base64.StdEncoding.EncodeToString(append(append([]byte(nil), raw...), raw...)))
	reject("overlong provider configuration", initial, fingerprint,
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), maxSourceRunOperatorEnrollmentBytes+1)))
	reject("non-UTF8 signed bundle", initial, fingerprint,
		base64.StdEncoding.EncodeToString(append(append([]byte(nil), raw...), 0xff)))
}

func TestV3GHFlyProviderResearchH2ModeNeverActivatedByLegacyServe(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	args := []string{"-sha=" + s.SHA, "-run=" + s.Run, "-attempt=" + s.Attempt}
	t.Setenv("ZEPHYR_V3_DIRECT_SOURCE_SHA", s.SHA)
	t.Setenv("ZEPHYR_V3_DIRECT_RUN_ID", s.Run)
	t.Setenv("ZEPHYR_V3_DIRECT_ATTEMPT", s.Attempt)
	t.Setenv("ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256", strings.Repeat("a", 64))
	t.Setenv("ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64", base64.StdEncoding.EncodeToString([]byte("{}")))
	var out, errOut bytes.Buffer
	if code := run(append([]string{"-mode=serve"}, args...), &out, &errOut); code != 2 {
		t.Fatalf("legacy Fly serve silently accepted operator H2 configuration: %d", code)
	}
	if code := run(append([]string{"-mode=serve-executed-h2"}, args...), &out, &errOut); code != 2 {
		t.Fatalf("research-only H2 server enabled without explicit experiment flag: %d", code)
	}
	t.Setenv("ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY", "1")
	// With the former H2 opt-in present, refuse BEFORE TLS/certificate
	// parsing: source-run-only operator pins cannot authorize a different
	// deployment run B or replace a durable provider-side one-use claim.
	errOut.Reset()
	out.Reset()
	if code := run(append([]string{"-mode=serve-executed-h2"}, args...), &out, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "durable one-use CAS") || out.Len() != 0 {
		t.Fatalf("legacy H2 listener bypassed dual-run fail-closed deployment gate: exit=%d err=%q", code, errOut.String())
	}
	if code := run(append([]string{"-mode=serve-executed-h2"}, args...), &out, &errOut); code == 0 {
		t.Fatal("research H2 Fly server opened without any authenticated OIDC-provisioned GH certificate")
	}
	// A partial H2 request with a research flag but missing signed pins
	// must NOT downgrade to H1-only success on the existing Fly CLI.
	t.Setenv("ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256", "")
	t.Setenv("ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64", "")
	if code := run(append([]string{"-mode=serve"}, args...), &out, &errOut); code != 2 {
		t.Fatalf("legacy Fly serve accepted partial experimental H2 configuration: %d", code)
	}
	if code := run(append([]string{"-mode=serve-executed-h2"}, args...), &out, &errOut); code != 2 {
		t.Fatalf("experimental H2 server accepted unsigned or unpinned operator authorization: %d", code)
	}
}
