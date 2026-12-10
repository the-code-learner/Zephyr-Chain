package node

import (
	"net/http"
	"net/url"

	"github.com/zephyr-chain/zephyr-chain/internal/security/pqtls"
)

// NewHybridOnlyHTTPWitnessFloorSource opts in to a strict TLS 1.3 hybrid
// client for an existing independently pinned HTTPS witness publisher.
// This refuses P-256 server/CA certificate keys and classical-only KEX;
// unlike the legacy constructor it does not silently fall back.
// IMPORTANT: witness checkpoint and inventory keys are still ED25519 in
// V2, so this is a transport-only incremental hardening step, NOT a
// post-quantum witness authentication or mainnet release boundary.
func NewHybridOnlyHTTPWitnessFloorSource(endpoint string) (*HTTPWitnessFloorSource, error) {
	source, err := NewHTTPWitnessFloorSource(endpoint)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(source.endpoint)
	if err != nil {
		return nil, ErrWitnessSigningIntent
	}
	cfg, err := pqtls.NewClientConfig(u.Hostname())
	if err != nil {
		return nil, ErrWitnessSigningIntent
	}
	oldTransport, ok := source.client.Transport.(*http.Transport)
	if !ok {
		return nil, ErrWitnessSigningIntent
	}
	transport := oldTransport.Clone()
	transport.TLSClientConfig = cfg
	transport.Proxy = nil
	transport.DisableCompression = true
	source.client.Transport = transport
	return source, nil
}
