package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestV3SourceOnlyLiveGETTransientEdgeNeverAuthenticatesPhase(t *testing.T) {
	id := identity{Commit: strings.Repeat("a", 40), RunID: "123", Attempt: "1"}
	public := testLivePhaseWire(t, "prevote")
	authenticated := syntheticVerifiedHybrid()

	clientFor := func(status int, unsafeTLS bool) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			tlsState := authenticated
			if unsafeTLS {
				bad := *authenticated
				bad.CurveID = 0 // wrong/non-hybrid negotiated group
				tlsState = &bad
			}
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       io.NopCloser(bytes.NewReader([]byte("not an ML-DSA phase"))),
				TLS:        tlsState,
			}, nil
		})}
	}
	// A temporary GET response can NEVER supply a signature, a QC or a
	// state transition, and only exact verified TLS1.3/X25519MLKEM768
	// can distinguish an edge outage from a hostile/downgraded response.
	for _, code := range []int{429, 502, 503, 504} {
		got, err := exchange(context.Background(), clientFor(code, false),
			"test-jwt", id, "prevote", 0, nil)
		if len(got) != 0 || !errors.Is(err, errLiveTemporaryGet) ||
			errors.Is(err, errNotYet) {
			t.Fatalf("verified-hybrid HTTP %d GET was incorrectly authenticated: %v", code, err)
		}
		got, err = exchange(context.Background(), clientFor(code, true),
			"test-jwt", id, "prevote", 0, nil)
		if len(got) != 0 || err == nil || errors.Is(err, errLiveTemporaryGet) {
			t.Fatalf("classical or malformed TLS HTTP %d unlocked an edge retry: %v", code, err)
		}
		got, err = exchange(context.Background(), clientFor(code, false),
			"test-jwt", id, "prevote", 0, public)
		if len(got) != 0 || err == nil || errors.Is(err, errLiveTemporaryGet) {
			t.Fatalf("uncertain POST HTTP %d was allowed to retry an immutable D1 write: %v", code, err)
		}
	}
	for _, code := range []int{200, 400, 401, 403, 404, 409, 500, 530} {
		got, err := exchange(context.Background(), clientFor(code, false),
			"test-jwt", id, "prevote", 0, nil)
		if len(got) != 0 || err == nil || errors.Is(err, errLiveTemporaryGet) {
			t.Fatalf("untrusted HTTP %d classified as transient or valid: %v", code, err)
		}
	}
}

func TestV3SourceOnlyLiveGETOnlyNetworkTimeoutIsRetryable(t *testing.T) {
	id := identity{Commit: strings.Repeat("a", 40), RunID: "123", Attempt: "1"}
	public := testLivePhaseWire(t, "prevote")
	makeClient := func(err error) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, err
		})}
	}
	for _, tc := range []struct {
		name      string
		err       error
		retryable bool
	}{
		{name: "network timeout", err: &net.DNSError{Err: "timeout", IsTimeout: true}, retryable: true},
		{name: "untrusted certificate", err: errors.New("certificate untrusted"), retryable: false},
		{name: "connection refusal", err: errors.New("connection refused"), retryable: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, post := range []bool{false, true} {
				var payload []byte
				if post {
					payload = public
				}
				raw, err := exchange(context.Background(), makeClient(tc.err),
					"test-jwt", id, "prevote", 0, payload)
				if len(raw) != 0 || err == nil ||
					errors.Is(err, errLiveTemporaryGet) != (tc.retryable && !post) {
					t.Fatalf("network error classified unsafely post=%t: %v", post, err)
				}
			}
		})
	}
}
