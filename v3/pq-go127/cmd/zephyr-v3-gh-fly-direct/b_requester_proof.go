package main

// Research-only B requester proof, using the SAME Go-owned ML-DSA-65 key
// that supplies the transport certificate commitment. Neither a GitHub
// bearer token nor a private seed is passed in command-line arguments.

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
)

const bRequesterProofProtocol = "zephyr/v3/h2/b-requester-proof/1"
const bRequesterPermitProofProtocol = "zephyr/v3/h2/b-requester-permit-proof/1"
const bRequesterLabWorkflow = "the-code-learner/Zephyr-Chain/.github/workflows/v3-h2-requester-enrollment.yml@"
const bRequesterMainWorkflow = "the-code-learner/Zephyr-Chain/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main"

var bRequesterLabRef = regexp.MustCompile("^refs/pull/[1-9][0-9]*/merge$")
var bRequesterDigest = regexp.MustCompile("^[a-f0-9]{64}$")

type bRequesterProof struct {
	Protocol     string `json:"protocol"`
	SHA          string `json:"sha"`
	Run          string `json:"run"`
	Attempt      string `json:"attempt"`
	Challenge    string `json:"challenge"`
	PermitSHA256 string `json:"permitSHA256,omitempty"`
	PublicKeyB64 string `json:"publicKeyB64"`
	SignatureB64 string `json:"signatureB64"`
}

func validBRequesterDigest(value string) bool {
	return bRequesterDigest.MatchString(value) && value != strings.Repeat("0", 64)
}

// Local environment checks prevent accidental cross-mode use. Authenticity
// of the GitHub identity comes ONLY from the receiver's signed JWT checks.
func originalBRequesterLabRunner(s scope) bool {
	ref := os.Getenv("GITHUB_REF")
	return s.ok() && os.Getenv("GITHUB_ACTIONS") == "true" &&
		os.Getenv("RUNNER_OS") == "Linux" &&
		os.Getenv("GITHUB_REPOSITORY") == "the-code-learner/Zephyr-Chain" &&
		os.Getenv("GITHUB_EVENT_NAME") == "pull_request" &&
		bRequesterLabRef.MatchString(ref) &&
		os.Getenv("GITHUB_WORKFLOW_REF") == bRequesterLabWorkflow+ref &&
		os.Getenv("GITHUB_SHA") == s.SHA &&
		os.Getenv("GITHUB_RUN_ID") == s.Run &&
		os.Getenv("GITHUB_RUN_ATTEMPT") == s.Attempt
}

func makeBRequesterProof(s scope, challenge, expectedPin, tokenDigest string, key *mldsa.PrivateKey) (bRequesterProof, error) {
	return makeBRequesterBoundProof(s, challenge, expectedPin, tokenDigest, "", key)
}

func makeBRequesterPermitProof(s scope, challenge, expectedPin, tokenDigest, permit string, key *mldsa.PrivateKey) (bRequesterProof, error) {
	if !validBRequesterDigest(permit) {
		return bRequesterProof{}, rejected
	}
	return makeBRequesterBoundProof(s, challenge, expectedPin, tokenDigest, permit, key)
}

func makeBRequesterBoundProof(s scope, challenge, expectedPin, tokenDigest, permit string, key *mldsa.PrivateKey) (bRequesterProof, error) {
	if !s.ok() || key == nil || !validBRequesterDigest(challenge) ||
		!validBRequesterDigest(expectedPin) || !validBRequesterDigest(tokenDigest) {
		return bRequesterProof{}, rejected
	}
	pub := key.PublicKey().Bytes()
	digest := sha256.Sum256(pub)
	if len(pub) != 1952 || hex.EncodeToString(digest[:]) != expectedPin {
		return bRequesterProof{}, rejected
	}
	// Exact same fixed-order JSON array as the JS verifier. All fields are
	// canonical ASCII hex or decimal values. No arbitrary message signing.
	protocol := bRequesterProofProtocol
	fields := []string{protocol, s.SHA, s.Run, s.Attempt, challenge, expectedPin}
	if permit != "" {
		protocol = bRequesterPermitProofProtocol
		fields[0] = protocol
		fields = append(fields, permit)
	}
	msg, err := json.Marshal(append(fields, tokenDigest))
	if err != nil {
		return bRequesterProof{}, rejected
	}
	sig, err := key.Sign(nil, msg, nil)
	if err != nil || len(sig) != 3309 || mldsa.Verify(key.PublicKey(), msg, sig, nil) != nil {
		return bRequesterProof{}, rejected
	}
	return bRequesterProof{
		Protocol:     protocol,
		SHA:          s.SHA,
		Run:          s.Run,
		Attempt:      s.Attempt,
		Challenge:    challenge,
		PermitSHA256: permit,
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}
