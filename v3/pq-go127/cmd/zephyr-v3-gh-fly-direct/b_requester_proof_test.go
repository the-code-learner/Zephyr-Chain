package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestV3GHFlyBRequesterGoProofUsesOriginalKey(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "67890", Attempt: "1"}
	t.Setenv("RUNNER_TEMP", t.TempDir())
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("RUNNER_OS", "Linux")
	t.Setenv("GITHUB_REPOSITORY", "the-code-learner/Zephyr-Chain")
	t.Setenv("GITHUB_REF", "refs/pull/438/merge")
	t.Setenv("GITHUB_WORKFLOW_REF", bRequesterLabWorkflow+"refs/pull/438/merge")
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	t.Setenv("GITHUB_SHA", s.SHA)
	t.Setenv("GITHUB_RUN_ID", s.Run)
	t.Setenv("GITHUB_RUN_ATTEMPT", s.Attempt)
	args := []string{"-sha=" + s.SHA, "-run=" + s.Run, "-attempt=" + s.Attempt}
	var out, errOut bytes.Buffer
	issue := append(append([]string{}, args...), "-mode=issue-b-requester-lab-key", "-out="+pinnedGHKeyFile())
	if run(issue, &out, &errOut) != 0 {
		t.Fatal("lab key issuance rejected")
	}
	pin := strings.TrimSpace(out.String())
	challenge := strings.Repeat("b", 64)
	digest := strings.Repeat("c", 64)
	prove := append(append([]string{}, args...), "-mode=prove-b-requester-lab",
		"-b-challenge="+challenge, "-b-requester-sha256="+pin, "-b-oidc-sha256="+digest)
	out.Reset()
	if run(prove, &out, &errOut) != 0 {
		t.Fatal("Go proof rejected")
	}
	var proof bRequesterProof
	if json.Unmarshal(out.Bytes(), &proof) != nil || proof.Protocol != bRequesterProofProtocol ||
		proof.SHA != s.SHA || proof.Run != s.Run || proof.Attempt != s.Attempt || proof.Challenge != challenge {
		t.Fatal("unexpected proof shape")
	}
	key, err := loadPinnedGHKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(proof.PublicKeyB64)
	if err != nil || !bytes.Equal(pub, key.PublicKey().Bytes()) {
		t.Fatal("proof did not use original runner key")
	}
	sig, err := base64.StdEncoding.DecodeString(proof.SignatureB64)
	message, _ := json.Marshal([]string{bRequesterProofProtocol, s.SHA, s.Run, s.Attempt, challenge, pin, digest})
	if err != nil || mldsa.Verify(key.PublicKey(), message, sig, nil) != nil {
		t.Fatal("Go proof signature invalid")
	}
	for i, value := range []string{"-b-challenge=" + strings.Repeat("0", 64),
		"-b-requester-sha256=" + strings.Repeat("f", 64), "-b-oidc-sha256=token-not-digest"} {
		bad := append([]string{}, prove...)
		bad[len(bad)-3+i] = value
		out.Reset()
		if run(bad, &out, &errOut) == 0 || out.Len() != 0 {
			t.Fatal("bad proof input accepted")
		}
	}
	out.Reset()
	if run(issue, &out, &errOut) == 0 {
		t.Fatal("overwrote the original key")
	}
	prod := append([]string{}, prove...)
	prod[len(args)] = "-mode=prove-b-requester"
	if run(prod, &out, &errOut) == 0 {
		t.Fatal("lab runner accepted as protected main")
	}
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
	t.Setenv("GITHUB_WORKFLOW_REF", bRequesterMainWorkflow)
	out.Reset()
	if run(prod, &out, &errOut) != 0 {
		t.Fatal("protected-main proof mode refused exact local scope")
	}
	permit := strings.Repeat("d", 64)
	claim := append([]string{}, prod...)
	claim[len(args)] = "-mode=prove-b-requester-permit"
	claim = append(claim, "-b-permit-sha256="+permit)
	out.Reset()
	if run(claim, &out, &errOut) != 0 {
		t.Fatal("protected-main permit proof refused")
	}
	var bound bRequesterProof
	if json.Unmarshal(out.Bytes(), &bound) != nil || bound.Protocol != bRequesterPermitProofProtocol ||
		bound.PermitSHA256 != permit || bound.PublicKeyB64 != proof.PublicKeyB64 {
		t.Fatal("permit proof did not use original key and domain")
	}
	boundSig, err := base64.StdEncoding.DecodeString(bound.SignatureB64)
	boundMessage, _ := json.Marshal([]string{bRequesterPermitProofProtocol, s.SHA, s.Run, s.Attempt, challenge, pin, permit, digest})
	if err != nil || mldsa.Verify(key.PublicKey(), boundMessage, boundSig, nil) != nil ||
		mldsa.Verify(key.PublicKey(), message, boundSig, nil) == nil {
		t.Fatal("permit proof not domain-separated from enrollment")
	}
	for _, bad := range [][]string{claim[:len(claim)-1], append(append([]string{}, prod...), "-b-permit-sha256="+permit)} {
		out.Reset()
		if run(bad, &out, &errOut) == 0 || out.Len() != 0 {
			t.Fatal("ambiguous permit proof arguments accepted")
		}
	}
	t.Setenv("GITHUB_WORKFLOW_REF", "foreign/workflow")
	if run(prod, &out, &errOut) == 0 {
		t.Fatal("foreign workflow accepted")
	}
	if err := os.Chmod(pinnedGHKeyFile(), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPinnedGHKey(); err == nil {
		t.Fatal("unprotected seed accepted")
	}
}
