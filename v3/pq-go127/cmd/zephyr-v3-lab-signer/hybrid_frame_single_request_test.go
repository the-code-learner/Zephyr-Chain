package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Exercise the actual four-signer lab's hybrid TLS adapter, not merely
// the pure HTTP parser. A client cannot smuggle a second configuration
// request behind one rejected PREVOTE on the same connection.
func TestV3HybridTLSFrameClosesBeforePipelinedSecondRequest(t *testing.T) {
	child := startHybridQuorumChild(t)
	config := signerConfig{
		Network: [32]byte{0x71}, Height: 1,
		Roster: []pqwire.Validator{{PublicKey: child.id.PublicKey, Power: 1}},
	}
	first, err := json.Marshal(phaseRequest{Round: 0, Target: [32]byte{0x44}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	makeFrame := func(path string, body []byte) []byte {
		return []byte(fmt.Sprintf(
			"POST %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			path, len(body), body,
		))
	}
	pipeline := bytes.Join([][]byte{
		makeFrame("/prevote", first), makeFrame("/configure", second),
	}, nil)

	cert, err := x509.ParseCertificate(child.id.TestCertDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg, err := pqwire.NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 7 * time.Second},
		"tcp", child.id.Addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := pqwire.ValidateExperimentalV3HybridTLSClientSession(conn.ConnectionState()); err != nil {
		t.Fatalf("test did not negotiate actual verified hybrid TLS: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(pipeline); err != nil {
		t.Fatalf("failed to transmit a pipelined frame: %v", err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxLabRequestBytes))
	_ = response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("unconfigured PREVOTE should fail; got status %d", response.StatusCode)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	n, err := reader.Read(one[:])
	if n != 0 || err == nil {
		t.Fatal("second HTTP response escaped the one-request-per-hybrid-TLS-session gate")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("hybrid TLS connection remained open after first request")
	}

	// If the smuggled second frame reached /configure, this legitimate
	// fresh-session setup would fail because configuration is one-shot.
	status, raw := hybridQuorumPost(t, child, "/configure", config)
	if status != http.StatusOK {
		t.Fatalf("second pipelined request altered V3 signer state: %d %q", status, raw)
	}
}
