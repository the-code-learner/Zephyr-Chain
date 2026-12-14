package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// decodeProviderTwoScopeB64 rejects truncated, noncanonical and oversized
// provider ADMIN input before JSON allocation or any FIPS 204 verification.
// No value from this public input may become an independently trusted pin.
func decodeProviderTwoScopeB64(text string, max int) ([]byte, error) {
	if max <= 0 || len(text) == 0 || len(text)%4 != 0 ||
		len(text) > base64.StdEncoding.EncodedLen(max) {
		return nil, rejected
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) == 0 || len(raw) > max {
		return nil, rejected
	}
	return raw, nil
}

// parseProviderTwoScopeH2Admission is the SOURCE-ONLY cryptographic part of
// the future provider-administrative admission. The calling provider MUST
// obtain both scopes, their distinct GH requester key fingerprints and the
// operator key fingerprint independently (OIDC + reviewed trust registry).
// It MUST NOT copy these pins from the signed/public JSON being verified.
//
// Successful verification is NOT Fly launch authorization: the provider must
// additionally check a genuine B-run OIDC token, atomically consume the
// permit digest with a durable one-use CAS BEFORE any Fly API write, and
// provision separate A-consensus/B-transport identities in the runtime.
// Until then serve-executed-h2 is deliberately disabled in the CLI.
func parseProviderTwoScopeH2Admission(
	source, deployment scope,
	externallyPinnedOperatorHex string,
	sourceEnrollmentB64, originalPacketB64, deploymentPermitB64 string,
	now time.Time,
) (verifiedTwoScopeH2Research, error) {
	fail := func() (verifiedTwoScopeH2Research, error) {
		return verifiedTwoScopeH2Research{}, rejected
	}
	authority, err := decodeOfflineH2Hex(externallyPinnedOperatorHex)
	if err != nil {
		return fail()
	}
	enrollment, err := decodeProviderTwoScopeB64(
		sourceEnrollmentB64, maxSourceRunOperatorEnrollmentBytes,
	)
	if err != nil {
		return fail()
	}
	packetRaw, err := decodeProviderTwoScopeB64(
		originalPacketB64, maxOriginalExecutedTwoHeightTransportBytes,
	)
	if err != nil || rejectAmbiguousBridgeJSON(packetRaw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(packetRaw))
	d.DisallowUnknownFields()
	var packet pqwire.GHRunnerExecutedTwoHeightBundle
	if d.Decode(&packet) != nil || d.Decode(new(any)) != io.EOF {
		return fail()
	}
	permit, err := decodeProviderTwoScopeB64(
		deploymentPermitB64, maxSourceRunOperatorEnrollmentBytes,
	)
	if err != nil {
		return fail()
	}
	// The same verifier used by the independent OFFLINE operator signer:
	// authentic original H0/H1/H2 roots and QC replay, both separate GH
	// run scopes, operator key, B requester and signed permit expiry.
	verified, err := verifyTwoScopeH2ResearchGate(
		source, deployment, authority, enrollment, &packet, permit, now,
	)
	if err != nil {
		return fail()
	}
	return verified, nil
}
