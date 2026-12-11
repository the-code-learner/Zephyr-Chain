package main

import (
	"bytes"
	"io"
	"net/http"
	"syscall"
	"testing"
)

type hybridResetOnRead struct {
	reads int
}

func (r *hybridResetOnRead) Read([]byte) (int, error) {
	r.reads++
	return 0, syscall.ECONNRESET
}

func TestV3HybridRefusedHTTPBodyNeverReadAsSuccessfulVote(t *testing.T) {
	// This is the deterministic version of the post-merge, single-shot
	// TLS race: a 403 header was already authenticated and parsed but the
	// process closed before the client could drain the rejection body.
	reset := &hybridResetOnRead{}
	denied := &http.Response{
		StatusCode: http.StatusForbidden,
		Body:       io.NopCloser(reset),
	}
	status, raw, err := hybridQuorumReadSignedResponse(denied)
	if err != nil || status != http.StatusForbidden || len(raw) != 0 ||
		reset.reads != 0 || status == http.StatusOK {
		t.Fatalf("rejected one-shot HTTP body treated as signed vote: %d %q %v (reads=%d)",
			status, raw, err, reset.reads)
	}

	// An otherwise identical response pretending to sign MUST fail
	// when its 200 body cannot be read in full. No synthetic evidence.
	positive := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(&hybridResetOnRead{}),
	}
	status, raw, err = hybridQuorumReadSignedResponse(positive)
	if err == nil || status == http.StatusOK || len(raw) != 0 {
		t.Fatalf("truncated successful response escaped signature refusal: %d %q %v",
			status, raw, err)
	}

	valid := []byte("{\"signed\":true}")
	status, raw, err = hybridQuorumReadSignedResponse(&http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(valid)),
	})
	if err != nil || status != http.StatusOK || !bytes.Equal(raw, valid) {
		t.Fatalf("valid bounded 200 frame could not be decoded: %d %q %v", status, raw, err)
	}
	status, raw, err = hybridQuorumReadSignedResponse(&http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(make([]byte, maxLabRequestBytes+1))),
	})
	if err == nil || status == http.StatusOK || len(raw) != 0 {
		t.Fatalf("oversized 200 body escaped bounded signer response check: %d %d %v",
			status, len(raw), err)
	}
}
