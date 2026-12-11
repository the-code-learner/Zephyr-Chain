package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"syscall"
	"testing"
)

// A rejected, mutually authenticated hybrid-TLS test request may close
// while the client is still writing its frame. Such closure must remain a
// strict non-success: never a synthetic HTTP 200 or an assumed ML-DSA vote.
func TestV3HybridRefusalDisconnectIsStrictNonSuccess(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"eof", io.EOF, true},
		{"reset", syscall.ECONNRESET, true},
		{"broken_pipe", syscall.EPIPE, true},
		{"wrapped_reset", fmt.Errorf("write hybrid frame: %w", syscall.ECONNRESET), true},
		{"wrapped_pipe", fmt.Errorf("write hybrid frame: %w", syscall.EPIPE), true},
		{"unexpected_eof", io.ErrUnexpectedEOF, false},
		{"deadline", context.DeadlineExceeded, false},
		{"malformed_data", errors.New("invalid signer response"), false},
		{"nil", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isHybridQuorumRefusalDisconnect(tc.err); got != tc.want {
				t.Fatalf("transport refusal classification = %t, want %t for %v", got, tc.want, tc.err)
			}
		})
	}
}
