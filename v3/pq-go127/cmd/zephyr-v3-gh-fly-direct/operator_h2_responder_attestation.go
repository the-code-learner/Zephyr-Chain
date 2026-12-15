package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

const h2ResponderAttestationProtocol = "zephyr/v3/gh-fly/go-verified-responder-d1-attestation/1"

type h2ResponderClaimReceipt struct {
	h2ProviderD1ClaimReceipt
	ResponderSHA256      string `json:"responderSHA256"`
	ResponderGrantSHA256 string `json:"responderGrantSHA256"`
	GrantFromUnix        int64  `json:"grantFromUnix"`
	GrantUntilUnix       int64  `json:"grantUntilUnix"`
}

type h2ResponderAttestation struct {
	Protocol             string                  `json:"protocol"`
	IssuedUnix           int64                   `json:"issuedUnix"`
	Receipt              h2ResponderClaimReceipt `json:"receipt"`
	VerifierPublicKeyB64 string                  `json:"verifierPublicKeyB64"`
	SignatureB64         string                  `json:"signatureB64"`
}

func h2ResponderAttestationMessage(r h2ResponderClaimReceipt, pin string, issued int64) ([]byte, error) {
	return json.Marshal([]any{
		h2ResponderAttestationProtocol, issued, pin,
		r.PermitSHA256, r.SourceSHA, r.SourceRun, r.SourceAttempt,
		r.SourceRequesterSHA256, r.DeploymentSHA, r.DeploymentRun,
		r.DeploymentAttempt, r.DeploymentRequesterSHA256, r.OperatorAuthoritySHA256,
		r.SourceEnrollmentSHA256, r.SourceOriginalPacketSHA256,
		r.ValidFromUnix, r.ValidUntilUnix, r.ResponderSHA256, r.ResponderGrantSHA256,
		r.GrantFromUnix, r.GrantUntilUnix,
	})
}

// Offline research-only independent verifier. Full A/B and ZRG3 proof
// must pass before accessing the verifier key. The caller supplies all
// exact pins independently; no digest-only signing or provider write.
func verifyAndAttestResponderBoundH2(
	trust twoScopeTransportTrust, req twoScopeTransportRequest,
	pin [32]byte, now time.Time, loadKey func() (*mldsa.PrivateKey, error),
) (h2ResponderAttestation, error) {
	fail := func() (h2ResponderAttestation, error) { return h2ResponderAttestation{}, rejected }
	if loadKey == nil || pin == ([32]byte{}) || pin == trust.Source.PinnedGHKeyHash ||
		pin == trust.Deployment.PinnedGHKeyHash || pin == trust.OperatorSHA256 || pin == trust.ResponderSHA256 ||
		req.Nonce != ([32]byte{}) || len(req.Signature) != 0 {
		return fail()
	}
	g, err := verifyTwoScopeTransportEvidence(trust, req, now)
	if err != nil {
		return fail()
	}
	for _, boot := range req.Original.H1.Boots {
		if sha256.Sum256(boot.PublicKey) == pin {
			return fail()
		}
	}
	packet, err := json.Marshal(req.Original)
	if err != nil {
		return fail()
	}
	base, err := verifyProviderH2AndBuildD1ClaimReceipt(
		trust.Source, trust.Deployment, hex.EncodeToString(trust.OperatorSHA256[:]),
		base64.StdEncoding.EncodeToString(req.SourceEnvelope), base64.StdEncoding.EncodeToString(packet),
		base64.StdEncoding.EncodeToString(req.Permit), now,
	)
	if err != nil {
		return fail()
	}
	r := h2ResponderClaimReceipt{
		h2ProviderD1ClaimReceipt: base,
		ResponderSHA256:          hex.EncodeToString(trust.ResponderSHA256[:]),
		ResponderGrantSHA256:     hex.EncodeToString(g.ResponderGrantHash[:]),
		GrantFromUnix:            g.ValidFromUnix, GrantUntilUnix: g.ValidUntilUnix,
	}
	key, err := loadKey()
	if err != nil || key == nil {
		return fail()
	}
	pub := key.PublicKey().Bytes()
	if len(pub) != mldsa.MLDSA65().PublicKeySize() || sha256.Sum256(pub) != pin {
		return fail()
	}
	msg, err := h2ResponderAttestationMessage(r, hex.EncodeToString(pin[:]), now.Unix())
	if err != nil {
		return fail()
	}
	sig, err := key.Sign(nil, msg, nil)
	if err != nil || len(sig) != mldsa.MLDSA65().SignatureSize() || mldsa.Verify(key.PublicKey(), msg, sig, nil) != nil {
		return fail()
	}
	return h2ResponderAttestation{
		Protocol: h2ResponderAttestationProtocol, IssuedUnix: now.Unix(), Receipt: r,
		VerifierPublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		SignatureB64:         base64.StdEncoding.EncodeToString(sig),
	}, nil
}
