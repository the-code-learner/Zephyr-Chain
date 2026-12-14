package main

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// h2ProviderD1ClaimReceipt is the PUBLIC, source-only claim DATA derived
// from REAL FIPS204 verification by this Go process. It contains NO seed,
// operator private key, bearer token, JWT, app name or Fly credentials.
// It is NOT an authenticated remote attestation: a JSON blob copied through
// an untrusted request can be forged. The Cloudflare side must receive this
// only from an independently trusted, provider-owned Go verifier boundary
// with authenticated process identity, and must independently verify B OIDC.
//
// Fields deliberately match zephyr-v3-h2-oidc-claim-source.mjs and its
// dedicated, not-yet-deployed Zephyr-only D1 insert column sequence.
type h2ProviderD1ClaimReceipt struct {
	PermitSHA256               string `json:"permitSHA256"`
	SourceSHA                  string `json:"sourceSHA"`
	SourceRun                  string `json:"sourceRun"`
	SourceAttempt              string `json:"sourceAttempt"`
	SourceRequesterSHA256      string `json:"sourceRequesterSHA256"`
	DeploymentSHA              string `json:"deploymentSHA"`
	DeploymentRun              string `json:"deploymentRun"`
	DeploymentAttempt          string `json:"deploymentAttempt"`
	DeploymentRequesterSHA256  string `json:"deploymentRequesterSHA256"`
	OperatorAuthoritySHA256    string `json:"operatorAuthoritySHA256"`
	SourceEnrollmentSHA256     string `json:"sourceEnrollmentSHA256"`
	SourceOriginalPacketSHA256 string `json:"sourceOriginalPacketSHA256"`
	ValidFromUnix              int64  `json:"validFromUnix"`
	ValidUntilUnix             int64  `json:"validUntilUnix"`
}

// verifyProviderH2AndBuildD1ClaimReceipt performs the exact same REAL
// independent Go FIPS 204 checks as the Fly source-only admin preflight
// before constructing the D1 claim data. No external caller may bypass it
// by supplying a preformatted receipt, a hash or a "verified" boolean.
// Source and deployment requester pins MUST come from independently pinned
// records; their provenance cannot be inferred from these public inputs.
//
// Deliberately has NO network/server CLI or D1/Cloudflare/Fly side effects.
// It is NOT sufficient to authorize or provision a physical H2 Machine.
func verifyProviderH2AndBuildD1ClaimReceipt(
	source, deployment scope,
	operatorSHA256Hex, sourceEnrollmentB64, originalPacketB64, permitB64 string,
	now time.Time,
) (h2ProviderD1ClaimReceipt, error) {
	fail := func() (h2ProviderD1ClaimReceipt, error) {
		return h2ProviderD1ClaimReceipt{}, rejected
	}
	verified, err := parseProviderTwoScopeH2Admission(
		source, deployment, operatorSHA256Hex,
		sourceEnrollmentB64, originalPacketB64, permitB64, now,
	)
	if err != nil {
		return fail()
	}
	// Re-read the already verified public B permit only to extract its
	// cryptographically bound *values*; never treat it as trust enrollment.
	permitRaw, err := decodeProviderTwoScopeB64(
		permitB64, maxSourceRunOperatorEnrollmentBytes,
	)
	if err != nil {
		return fail()
	}
	permit, err := decodeStrictTwoScopeH2Permit(permitRaw)
	if err != nil {
		return fail()
	}
	authority, err := decodeOfflineH2Hex(operatorSHA256Hex)
	if err != nil || authority != verified.Source.OperatorPinAuthoritySHA256 {
		return fail()
	}
	enrollment, err := decodeProviderTwoScopeB64(
		sourceEnrollmentB64, maxSourceRunOperatorEnrollmentBytes,
	)
	if err != nil || sha256.Sum256(enrollment) != permit.Values.SourceOperatorEnvelopeSHA256 ||
		verified.PermitHash != sha256.Sum256(permitRaw) ||
		verified.Deployment != deployment {
		return fail()
	}
	v := permit.Values
	return h2ProviderD1ClaimReceipt{
		PermitSHA256:               hex.EncodeToString(verified.PermitHash[:]),
		SourceSHA:                  verified.Source.SHA,
		SourceRun:                  verified.Source.Run,
		SourceAttempt:              verified.Source.Attempt,
		SourceRequesterSHA256:      hex.EncodeToString(verified.Source.PinnedGHKeyHash[:]),
		DeploymentSHA:              verified.Deployment.SHA,
		DeploymentRun:              verified.Deployment.Run,
		DeploymentAttempt:          verified.Deployment.Attempt,
		DeploymentRequesterSHA256:  hex.EncodeToString(verified.Deployment.PinnedGHKeyHash[:]),
		OperatorAuthoritySHA256:    hex.EncodeToString(authority[:]),
		SourceEnrollmentSHA256:     hex.EncodeToString(v.SourceOperatorEnvelopeSHA256[:]),
		SourceOriginalPacketSHA256: hex.EncodeToString(v.SourceOriginalPacketSHA256[:]),
		ValidFromUnix:              v.ValidFromUnix,
		ValidUntilUnix:             v.ValidUntilUnix,
	}, nil
}
