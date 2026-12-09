package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/internal/dpos"
)

// An authenticated (or unauthenticated) peer must not force unbounded
// allocation during signed QC request verification or JSON decoding.
func TestCertifiedDeliveryRejectsOversizedDeclaredAndStreamingBodies(t *testing.T) {
	server := newTestServer(t, Config{
		DataDir: t.TempDir(), NodeID: "bounded-certified-target",
		EnablePeerSync: false, BlockInterval: 0, SyncInterval: 0,
		RequireConsensusCertificates: true,
	})

	t.Run("oversized content length before proof verification", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, "/v1/internal/certified-blocks", bytes.NewReader([]byte("{}")))
		request.ContentLength = maxCertifiedBlockDeliveryBytes + 1
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized declared body returned %d, expected 413", recorder.Code)
		}
	})

	t.Run("oversized chunked signed peer body", func(t *testing.T) {
		// Set unknown Content-Length to force streaming enforcement. A real
		// signed peer proof may itself inspect the body; the limit must
		// apply BEFORE that verification as well as JSON parsing.
		signer := newConsensusSigner(t)
		body := bytes.Repeat([]byte(" "), int(maxCertifiedBlockDeliveryBytes)+1)
		request := signedPeerRequestWithSigner(t, signer, http.MethodPost, "/v1/internal/certified-blocks", body)
		request.ContentLength = -1
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized streaming body returned %d, expected 413", recorder.Code)
		}
	})
	if got := server.ledger.Status().Height; got != 0 {
		t.Fatalf("oversized body advanced finalized height to %d", got)
	}
}

// The protected certified endpoint advertised 64 MiB but used to be stopped
// by TWO independent 1 MiB gates: PublicHandler and the signed peer proof
// reader. Exercise real P-256 proof verification with chunked and declared
// bodies larger than 1 MiB. Invalid JSON must reach the decoder (400), rather
// than fail with a spurious 413 or missing/invalid peer proof.
func TestCertifiedDeliveryAuthenticatedRouteUsesFullTransportLimit(t *testing.T) {
	signer := newConsensusSigner(t)
	server := newTestServer(t, Config{
		DataDir: t.TempDir(), NodeID: "full-certified-transport-target",
		EnablePeerSync: false, BlockInterval: 0, SyncInterval: 0,
		RequireConsensusCertificates: true,
	})
	if _, err := server.ledger.SetValidators(
		[]dpos.Validator{{Rank: 1, Address: signer.address, VotingPower: 100, SelfStake: 100}},
		dpos.ElectionConfig{MaxValidators: 1},
	); err != nil {
		t.Fatal(err)
	}
	const route = "/v1/internal/certified-blocks"
	body := bytes.Repeat([]byte{' '}, int(maxPublicRequestBodyBytes)+256)

	for _, tt := range []struct {
		name    string
		handler http.Handler
		chunked bool
	}{
		{name: "internal handler declared length", handler: server.Handler()},
		{name: "public handler declared length", handler: server.PublicHandler(PublicHandlerOptions{})},
		{name: "public handler chunked", handler: server.PublicHandler(PublicHandlerOptions{}), chunked: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := signedPeerRequestWithSigner(t, signer, http.MethodPost, route, body)
			if tt.chunked {
				request.ContentLength = -1
			}
			recorder := httptest.NewRecorder()
			tt.handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest ||
				!strings.Contains(recorder.Body.String(), "invalid certified block payload") {
				t.Fatalf("signed body above public 1 MiB did not reach certified JSON decoder: status=%d response=%q",
					recorder.Code, recorder.Body.String())
			}
		})
	}

	// Do not relax the body bound of any other route, including signed
	// legacy internal POSTs. Test both the process wrapper and proof reader.
	for _, tt := range []struct {
		name    string
		path    string
		handler http.Handler
	}{
		{name: "public transaction", path: "/v1/transactions", handler: server.PublicHandler(PublicHandlerOptions{})},
		{name: "public legacy internal block", path: "/v1/internal/blocks", handler: server.PublicHandler(PublicHandlerOptions{})},
		{name: "direct legacy internal block proof", path: "/v1/internal/blocks", handler: server.Handler()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := signedPeerRequestWithSigner(t, signer, http.MethodPost, tt.path, body)
			recorder := httptest.NewRecorder()
			tt.handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("non-certified %s incorrectly allowed >1 MiB: status=%d response=%q",
					tt.path, recorder.Code, recorder.Body.String())
			}
		})
	}

	// Declared lengths at the exact 64 MiB limit must not be rejected
	// by a hidden 1 MiB wrapper, but limit+1 must be 413. These are
	// DECLARED-length boundary checks, not 64 MiB signed transfer proofs.
	for _, tt := range []struct {
		name  string
		limit int64
		want  int
	}{
		{name: "exact certified limit", limit: maxCertifiedBlockDeliveryBytes, want: http.StatusForbidden},
		{name: "one over certified limit", limit: maxCertifiedBlockDeliveryBytes + 1, want: http.StatusRequestEntityTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, route, strings.NewReader("{}"))
			request.ContentLength = tt.limit
			recorder := httptest.NewRecorder()
			server.PublicHandler(PublicHandlerOptions{}).ServeHTTP(recorder, request)
			if recorder.Code != tt.want {
				t.Fatalf("declared certified length %d returned %d, want %d", tt.limit, recorder.Code, tt.want)
			}
		})
	}
	if got := server.ledger.Status().Height; got != 0 {
		t.Fatalf("invalid/oversized request advanced certified height to %d", got)
	}
}
