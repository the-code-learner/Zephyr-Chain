package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
)

func testHTTPSProofFixture(t *testing.T) (HTTPSResponseChallenge, []byte, *mldsa.PrivateKey, Evidence) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := NewExperimentalHTTPSChallenge(
		[32]byte{0x77, 0x11}, 5, 120,
		"zephyr-v3.example.org", "/v3/checkpoint",
	)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("QC-certified payload must separately validate state-root/epoch; this is only an HTTP body")
	signed, err := SignExperimentalHTTPSResponse(key, challenge, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	return challenge, body, key, signed
}

func TestPQHTTPSResponseRealPinnedSignatureAndWireRoundTrip(t *testing.T) {
	challenge, body, key, proof := testHTTPSProofFixture(t)
	pinned := append([]byte(nil), key.PublicKey().Bytes()...)
	if challenge.Nonce == ([32]byte{}) {
		t.Fatal("nonce must come from crypto/rand")
	}
	if err := VerifyPinnedExperimentalHTTPSResponse(proof, challenge, 200, body, pinned); err != nil {
		t.Fatalf("genuine pinned ML-DSA-65 HTTPS response refused: %v", err)
	}
	wire, err := proof.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBinary(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExperimentalHTTPSResponse(parsed, challenge, 200, body, pinned); err != nil {
		t.Fatalf("wire-decoded pinned response failed: %v", err)
	}
	// A second independent challenge should not collide by accident, and
	// must reject a proof bound to the first client's nonce.
	second, err := NewExperimentalHTTPSChallenge(challenge.Network, challenge.Epoch, challenge.Height, challenge.Hostname, challenge.Route)
	if err != nil {
		t.Fatal(err)
	}
	if second.Nonce == challenge.Nonce {
		t.Fatal("fresh HTTPS nonce unexpectedly repeated")
	}
	if err := VerifyPinnedExperimentalHTTPSResponse(proof, second, 200, body, pinned); err == nil {
		t.Fatal("signed response was replayable under another client challenge")
	}
}

func TestPQHTTPSResponseRefusesEveryClassicalRelaySubstitution(t *testing.T) {
	challenge, body, key, proof := testHTTPSProofFixture(t)
	pinned := append([]byte(nil), key.PublicKey().Bytes()...)
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	foreignProof, err := SignExperimentalHTTPSResponse(other, challenge, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	// The server-chosen signature public key must never authorize itself.
	if err := VerifyPinnedExperimentalHTTPSResponse(foreignProof, challenge, 200, body, pinned); err == nil {
		t.Fatal("self-advertised foreign HTTPS signing key was trusted")
	}
	reject := func(name string, edit func(*HTTPSResponseChallenge, *[]byte, *Evidence, *[]byte)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			c := challenge
			b := append([]byte(nil), body...)
			e := proof
			e.PublicKey = append([]byte(nil), proof.PublicKey...)
			e.Signature = append([]byte(nil), proof.Signature...)
			k := append([]byte(nil), pinned...)
			edit(&c, &b, &e, &k)
			if err := VerifyPinnedExperimentalHTTPSResponse(e, c, 200, b, k); !errors.Is(err, ErrHTTPSResponseProof) {
				t.Fatalf("forged response accepted: %v", err)
			}
		})
	}
	reject("modified body", func(_ *HTTPSResponseChallenge, b *[]byte, _ *Evidence, _ *[]byte) { (*b)[0] ^= 1 })
	reject("truncated body", func(_ *HTTPSResponseChallenge, b *[]byte, _ *Evidence, _ *[]byte) { *b = (*b)[:len(*b)-1] })
	reject("empty body", func(_ *HTTPSResponseChallenge, b *[]byte, _ *Evidence, _ *[]byte) { *b = nil })
	reject("body over size limit", func(_ *HTTPSResponseChallenge, b *[]byte, _ *Evidence, _ *[]byte) {
		*b = bytes.Repeat([]byte{1}, MaxHTTPSResponseBytes+1)
	})
	reject("changed hostname", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Hostname = "evil.example.org" })
	reject("uppercase hostname", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) {
		c.Hostname = "Zephyr-v3.example.org"
	})
	reject("changed route", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Route = "/v3/witness" })
	reject("path traversal", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Route = "/v3/../checkpoint" })
	reject("escaped ambiguous route", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Route = "/v3/%63heckpoint" })
	reject("changed network", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Network[0] ^= 1 })
	reject("changed epoch", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Epoch++ })
	reject("changed height", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Height++ })
	reject("changed challenge nonce", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Nonce[0] ^= 1 })
	reject("zero challenge nonce", func(c *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, _ *[]byte) { c.Nonce = [32]byte{} })
	reject("wrong independently pinned signer", func(_ *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, k *[]byte) { (*k)[0] ^= 1 })
	reject("short signer key", func(_ *HTTPSResponseChallenge, _ *[]byte, _ *Evidence, k *[]byte) { *k = (*k)[:10] })
	reject("tampered public key", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) { e.PublicKey[0] ^= 1 })
	reject("corrupted signature", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) { e.Signature[0] ^= 1 })
	reject("ordinary vote purpose", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) { e.Purpose = PurposeVote })
	reject("witness purpose", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) { e.Purpose = PurposeWitness })
	reject("roster transition purpose", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) {
		e.Purpose = PurposeRosterTransition
	})
	reject("wrong round", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) { e.Round++ })
	reject("changed signature target", func(_ *HTTPSResponseChallenge, _ *[]byte, e *Evidence, _ *[]byte) { e.Target[0] ^= 1 })
	// An authentic signature for another purpose is *also* invalid, even
	// when the attacker knows the exact target digest and pinned signer.
	target, err := ExperimentalHTTPSResponseDigest(challenge, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []Purpose{PurposeVote, PurposeWitness, PurposeRosterTransition} {
		fake, err := SignExperimental(key, purpose, challenge.Network, challenge.Epoch, challenge.Height, 0, target)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyPinnedExperimentalHTTPSResponse(fake, challenge, 200, body, pinned); err == nil {
			t.Fatalf("real ML-DSA signature for a foreign role %d accepted as HTTPS proof", purpose)
		}
	}
}

func TestPQHTTPSResponseRejectsStatusHeadersAndNoncanonicalInput(t *testing.T) {
	c, body, key, proof := testHTTPSProofFixture(t)
	pinned := key.PublicKey().Bytes()
	for _, status := range []int{0, 204, 301, 302, 307, 400, 500} {
		if err := VerifyPinnedExperimentalHTTPSResponse(proof, c, status, body, pinned); err == nil {
			t.Fatalf("HTTP status %d accepted as signed 200 response", status)
		}
		if _, err := SignExperimentalHTTPSResponse(key, c, status, body); err == nil {
			t.Fatalf("signer accepted HTTP status %d", status)
		}
	}
	for _, host := range []string{
		"https://zephyr-v3.example.org", "zephyr-v3.example.org:443",
		"zephyr-v3.example.org.", "a..example.org", "-a.example.org",
		"a-.example.org", "a_example.org", "a@b.example.org",
		strings.Repeat("a", 64) + ".example.org", "127.0.0.1",
	} {
		if _, err := NewExperimentalHTTPSChallenge(c.Network, c.Epoch, c.Height, host, c.Route); err == nil {
			t.Fatalf("noncanonical or forbidden hostname %q accepted", host)
		}
	}
	for _, route := range []string{
		"", "v3/checkpoint", "//v3", "/v3//checkpoint",
		"/v3/./checkpoint", "/v3/../checkpoint", "/v3?x=1",
		"/v3#x", "/v3/%2e%2e", "/v3\\checkpoint",
		"/v3\r\nX-Test: forged", "/" + strings.Repeat("a", MaxHTTPSRouteBytes),
	} {
		if _, err := NewExperimentalHTTPSChallenge(c.Network, c.Epoch, c.Height, c.Hostname, route); err == nil {
			t.Fatalf("noncanonical or ambiguous route %q accepted", route)
		}
	}
	if _, err := NewExperimentalHTTPSChallenge([32]byte{}, c.Epoch, c.Height, c.Hostname, c.Route); err == nil {
		t.Fatal("zero network accepted")
	}
	if _, err := NewExperimentalHTTPSChallenge(c.Network, c.Epoch, 0, c.Hostname, c.Route); err == nil {
		t.Fatal("zero height accepted")
	}
	if _, err := SignExperimentalHTTPSResponse(nil, c, 200, body); err == nil {
		t.Fatal("nil signer accepted")
	}
}

func FuzzV3ExperimentalHTTPSResponseDigest(f *testing.F) {
	f.Add("/v3/checkpoint", []byte("signed checkpoint"))
	f.Add("/v3/../checkpoint", []byte{0, 1})
	f.Add("/v3/checkpoint?x=1", []byte("bad route"))
	f.Add("/", []byte("body"))
	f.Add("", []byte("body"))
	f.Fuzz(func(t *testing.T, route string, body []byte) {
		c := HTTPSResponseChallenge{
			Network: [32]byte{4}, Epoch: 3, Height: 6,
			Hostname: "zephyr-v3.example.org", Route: route,
			Nonce: [32]byte{8},
		}
		d, err := ExperimentalHTTPSResponseDigest(c, 200, body)
		if err != nil {
			if !errors.Is(err, ErrHTTPSResponseProof) {
				t.Fatalf("unexpected fuzz digest error: %v", err)
			}
			return
		}
		if d == ([32]byte{}) {
			t.Fatal("accepted all-zero digest")
		}
		again, err := ExperimentalHTTPSResponseDigest(c, 200, body)
		if err != nil || d != again {
			t.Fatal("non-deterministic digest for accepted canonical input")
		}
		c.Nonce[0] ^= 1
		changed, err := ExperimentalHTTPSResponseDigest(c, 200, body)
		if err != nil || changed == d {
			t.Fatal("fresh nonce was not cryptographically bound")
		}
	})
}
