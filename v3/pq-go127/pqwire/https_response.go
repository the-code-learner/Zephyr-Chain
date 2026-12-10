package pqwire

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

var ErrHTTPSResponseProof = errors.New("invalid or untrusted experimental PQ HTTPS response proof")

const (
	// A bounded signed snapshot is deliberately much smaller than a general
	// HTTP response: the signing server must never accept arbitrary streaming
	// bytes or unsigned redirects as part of this source-only protocol.
	MaxHTTPSResponseBytes = 1 << 20
	MaxHTTPSRouteBytes    = 256
	httpsResponseDomain   = "zephyr/v3/https-response-body/1"
)

// HTTPSResponseChallenge is a FRESH, locally generated nonce-bound request.
// It is NEVER received from the untrusted HTTPS endpoint as a trust anchor.
// A caller must bind the exact intended DNS name and the exact canonical
// resource path, and must check an externally authenticated network/epoch.
// This protocol signs a complete GET / 200 response body, not arbitrary
// request methods, redirects, headers, WebPKI certificates, or TLS channels.
type HTTPSResponseChallenge struct {
	Network  [32]byte
	Epoch    uint64
	Height   uint64
	Hostname string
	Route    string
	Nonce    [32]byte
}

// NewExperimentalHTTPSChallenge obtains a unique per-request nonce from a
// cryptographically secure random source. Never reuse a challenge for a
// different request, and never rely on a server-chosen challenge value.
func NewExperimentalHTTPSChallenge(network [32]byte, epoch, height uint64, hostname, route string) (HTTPSResponseChallenge, error) {
	c := HTTPSResponseChallenge{Network: network, Epoch: epoch, Height: height, Hostname: hostname, Route: route}
	if err := c.validateShape(false); err != nil {
		return HTTPSResponseChallenge{}, err
	}
	if _, err := rand.Read(c.Nonce[:]); err != nil {
		return HTTPSResponseChallenge{}, err
	}
	if err := c.validateShape(true); err != nil {
		return HTTPSResponseChallenge{}, err
	}
	return c, nil
}

func (c HTTPSResponseChallenge) validateShape(checkNonce bool) error {
	if c.Network == ([32]byte{}) || c.Height == 0 ||
		(checkNonce && c.Nonce == ([32]byte{})) {
		return ErrHTTPSResponseProof
	}
	// In this experimental source protocol DNS names are lower-case ASCII
	// hostnames with no scheme, port, userinfo, trailing dot or IP literal.
	// The production HTTPS client MUST additionally perform TLS hostname
	// verification and reject a redirected URL or a changed authority.
	if len(c.Hostname) < 3 || len(c.Hostname) > 253 ||
		strings.ToLower(c.Hostname) != c.Hostname ||
		!strings.Contains(c.Hostname, ".") ||
		net.ParseIP(c.Hostname) != nil {
		return ErrHTTPSResponseProof
	}
	for _, label := range strings.Split(c.Hostname, ".") {
		if len(label) == 0 || len(label) > 63 ||
			!isHostAlnum(label[0]) || !isHostAlnum(label[len(label)-1]) {
			return ErrHTTPSResponseProof
		}
		for i := 1; i < len(label)-1; i++ {
			if !isHostAlnum(label[i]) && label[i] != '-' {
				return ErrHTTPSResponseProof
			}
		}
	}
	// Reject all escapes, query strings, path normalization, separators and
	// dot segments to avoid ambiguity between signed and fetched resources.
	if len(c.Route) == 0 || len(c.Route) > MaxHTTPSRouteBytes ||
		c.Route[0] != '/' || strings.Contains(c.Route, "//") {
		return ErrHTTPSResponseProof
	}
	for _, seg := range strings.Split(c.Route[1:], "/") {
		if seg == "." || seg == ".." {
			return ErrHTTPSResponseProof
		}
	}
	for i := 0; i < len(c.Route); i++ {
		b := c.Route[i]
		if !isHostAlnum(b) && b != '/' && b != '-' && b != '_' &&
			b != '.' && b != '~' {
			return ErrHTTPSResponseProof
		}
	}
	return nil
}

func isHostAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}

// ExperimentalHTTPSResponseDigest signs the original host + path + client
// nonce + immutable response bytes (SHA-256), status 200 and intended
// network/epoch/height. Only this narrow, source-only GET response profile
// is supported; applications MUST still authenticate the returned ledger
// state and separately validate TLS confidentiality and peer admission.
func ExperimentalHTTPSResponseDigest(c HTTPSResponseChallenge, status int, body []byte) ([32]byte, error) {
	if err := c.validateShape(true); err != nil || status != 200 ||
		len(body) == 0 || len(body) > MaxHTTPSResponseBytes {
		return [32]byte{}, ErrHTTPSResponseProof
	}
	digest := sha256.New()
	digest.Write([]byte(httpsResponseDomain))
	digest.Write([]byte{0})
	digest.Write(c.Network[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], c.Epoch)
	digest.Write(n[:])
	binary.BigEndian.PutUint64(n[:], c.Height)
	digest.Write(n[:])
	// Prefix strings to ensure that no components can be reinterpreted
	// if the allowed route/host grammar changes in a future version.
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(c.Hostname)))
	digest.Write(size[:])
	digest.Write([]byte(c.Hostname))
	binary.BigEndian.PutUint16(size[:], uint16(len(c.Route)))
	digest.Write(size[:])
	digest.Write([]byte(c.Route))
	digest.Write(c.Nonce[:])
	binary.BigEndian.PutUint64(n[:], uint64(status))
	digest.Write(n[:])
	binary.BigEndian.PutUint64(n[:], uint64(len(body)))
	digest.Write(n[:])
	bodyDigest := sha256.Sum256(body)
	digest.Write(bodyDigest[:])
	var result [32]byte
	copy(result[:], digest.Sum(nil))
	return result, nil
}

// SignExperimentalHTTPSResponse is exclusively an OFFLINE experimental
// application payload proof. Keeping the key outside the Cloudflare Worker
// and preventing arbitrary signing requests are separate requirements.
// Do NOT use it to authenticate TLS, sign redirects, or bypass a P-256 CA.
func SignExperimentalHTTPSResponse(privateKey *mldsa.PrivateKey, c HTTPSResponseChallenge, status int, body []byte) (Evidence, error) {
	if privateKey == nil {
		return Evidence{}, ErrHTTPSResponseProof
	}
	target, err := ExperimentalHTTPSResponseDigest(c, status, body)
	if err != nil {
		return Evidence{}, err
	}
	return SignExperimental(privateKey, PurposeHTTPSResponse, c.Network, c.Epoch, c.Height, 0, target)
}

// VerifyPinnedExperimentalHTTPSResponse checks response authenticity under
// a separately provisioned EXACT ML-DSA-65 public key. An Evidence.PublicKey
// supplied by the endpoint is NOT an authorization source. The challenge
// must be client-generated and fresh; merely accepting any prior valid
// signed response would permit replay. This checks only response integrity
// and signed-server origin, NOT TLS secrecy or consensus finality.
func VerifyPinnedExperimentalHTTPSResponse(
	e Evidence, c HTTPSResponseChallenge, status int, body []byte, pinnedServerKey []byte,
) error {
	if len(pinnedServerKey) != PublicKeySize || len(e.PublicKey) != PublicKeySize ||
		subtle.ConstantTimeCompare(e.PublicKey, pinnedServerKey) != 1 ||
		e.Purpose != PurposeHTTPSResponse || e.Network != c.Network ||
		e.Epoch != c.Epoch || e.Height != c.Height || e.Round != 0 {
		return ErrHTTPSResponseProof
	}
	target, err := ExperimentalHTTPSResponseDigest(c, status, body)
	if err != nil || e.Target != target {
		return ErrHTTPSResponseProof
	}
	if err := e.VerifyCryptographic(c.Network, c.Epoch, PurposeHTTPSResponse); err != nil {
		return ErrHTTPSResponseProof
	}
	return nil
}
