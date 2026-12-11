package main

import (
	"fmt"
	"io"
	"strings"
	"testing"
)

// The production path is NOT this test-only HTTP/1.1 frame adapter.
// Its constraints must nevertheless be enforced before a disposable
// ML-DSA process receives any vote or configuration request.
func TestV3HybridQuorumFrameRequiresBoundedUnambiguousSinglePost(t *testing.T) {
	const prefix = "POST /prevote HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
	const body = "{}"
	valid := prefix + "Content-Length: 2\r\n\r\n" + body
	request, err := readHybridQuorumTestFrame(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("valid bounded fixed-length frame refused: %v", err)
	}
	defer request.Body.Close()
	got, err := io.ReadAll(request.Body)
	if err != nil || string(got) != body {
		t.Fatalf("valid frame body was not preserved: %q, %v", got, err)
	}
	if request.ContentLength != 2 || !request.Close || request.Method != "POST" {
		t.Fatalf("unexpected parsing of safe local TLS request: %+v", request)
	}

	tests := []struct {
		name string
		wire string
	}{
		{"missing close", "POST /prevote HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}"},
		{"unsafe get", "GET /prevote HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"},
		{"http10", "POST /prevote HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"},
		{"implicit body length", prefix + "\r\n{}"},
		{"empty length", prefix + "Content-Length: 0\r\n\r\n"},
		{"oversized body declaration", prefix + fmt.Sprintf("Content-Length: %d\r\n\r\n", maxLabRequestBytes+1)},
		{"chunked framing", prefix + "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"},
		{"conflicting lengths", prefix + "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}"},
		{"overlong header line", prefix + "X-Pad: " + strings.Repeat("X", maxHybridQuorumHeaderLineBytes) + "\r\nContent-Length: 2\r\n\r\n{}"},
		{"oversized aggregate headers", prefix + strings.Repeat("X-Pad: ok\r\n", 2000) + "Content-Length: 2\r\n\r\n{}"},
		{"noncanonical LF header terminator", "POST /prevote HTTP/1.1\nHost: localhost\nConnection: close\nContent-Length: 2\n\n{}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := readHybridQuorumTestFrame(strings.NewReader(tc.wire))
			if err == nil {
				if req != nil && req.Body != nil {
					req.Body.Close()
				}
				t.Fatal("ambiguous or oversized hybrid TLS request reached signing dispatcher")
			}
		})
	}
}
