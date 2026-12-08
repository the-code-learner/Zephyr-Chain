package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A successfully replayed history must not be reported as a live height-zero
// snapshot after restart; returning 503 is an explicit fail-closed fence.
func TestRecoveredCertifiedHistoryStatusNeverClaimsCurrentQC(t *testing.T) {
	for _, tc := range []struct {
		name          string
		recovered     uint64
		wantHTTP      int
		wantLive      bool
	}{
		{"fresh genesis", 0, http.StatusOK, false},
		{"replayed height one", 1, http.StatusServiceUnavailable, true},
		{"replayed multiple signed heights", 3, http.StatusServiceUnavailable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, payload := observerNoLiveSnapshotStatus(tc.recovered)
			if code != tc.wantHTTP || payload["height"] != tc.recovered ||
				payload["qcVerified"] != false {
				t.Fatalf("wrong recovered height or false live QC: %d %#v", code, payload)
			}
			if tc.wantLive {
				if payload["localCertifiedHistoryReplayed"] != true ||
					payload["liveCertificateUnavailable"] != true {
					t.Fatalf("replayed local history not explicitly scoped: %#v", payload)
				}
			} else if _, ok := payload["localCertifiedHistoryReplayed"]; ok {
				t.Fatal("genesis-zero status falsely claims a replayed certificate")
			}
			if payload["isValidator"] != false {
		t.Fatal("nonvoting observer control must never claim validator authority")
	}
			writer := httptest.NewRecorder()
			writeObserverStatus(writer, code, payload)
			result := writer.Result()
			defer result.Body.Close()
			if result.StatusCode != code ||
				result.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("misleading control-plane HTTP response: %s", result.Status)
			}
			var decoded map[string]any
			if err := json.NewDecoder(result.Body).Decode(&decoded); err != nil {
				t.Fatal(err)
			}
			if decoded["height"] != float64(tc.recovered) ||
				decoded["qcVerified"] != false {
				t.Fatalf("JSON status falsely downgrades recovered height: %#v", decoded)
			}
		})
	}
}
