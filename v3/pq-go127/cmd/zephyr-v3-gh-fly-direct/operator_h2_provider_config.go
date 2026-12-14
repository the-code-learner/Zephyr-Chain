package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
)

// The separate FIPS204 operator authority fingerprint and the source-run
// signed enrollment arrive through trusted provider ADMINISTRATION, never
// over the peer TCP connection or in the public GH validator artifact.
// The controller must source the operator key hash from a separately governed
// immutable trust anchor. Supplying a hash copied from this envelope itself
// does NOT constitute independent genesis or production authorization.
const maxSourceRunOperatorEnrollmentBytes = 16 << 10

// parseProviderOperatorEnrollment refuses untrusted, oversized, ambiguous
// or source-run-mismatched administrative configuration BEFORE the Go TLS
// listener is created. The operator's private ML-DSA key is not transported.
func parseProviderOperatorEnrollment(
	s scope, expectedOperatorKeySHA256Hex, signedEnrollmentB64 string,
) (scope, error) {
	refuse := func() (scope, error) { return scope{}, rejected }
	if len(expectedOperatorKeySHA256Hex) != 64 ||
		len(signedEnrollmentB64) == 0 ||
		len(signedEnrollmentB64) > 4*((maxSourceRunOperatorEnrollmentBytes+2)/3) ||
		len(signedEnrollmentB64)%4 != 0 {
		return refuse()
	}
	pinRaw, err := hex.DecodeString(expectedOperatorKeySHA256Hex)
	if err != nil || len(pinRaw) != 32 ||
		hex.EncodeToString(pinRaw) != expectedOperatorKeySHA256Hex {
		return refuse()
	}
	var pinned [32]byte
	copy(pinned[:], pinRaw)
	// base64.StdEncoding.Strict rejects noncanonical padding and any
	// whitespace/alternate alphabet; the JSON decoder rejects unknown
	// properties, duplicate object keys (including nested), and trailing
	// documents, before expensive ML-DSA verification.
	raw, err := base64.StdEncoding.Strict().DecodeString(signedEnrollmentB64)
	if err != nil || len(raw) == 0 ||
		len(raw) > maxSourceRunOperatorEnrollmentBytes ||
		rejectAmbiguousBridgeJSON(raw) != nil {
		return refuse()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var envelope signedOperatorTwoHeightPins
	if decoder.Decode(&envelope) != nil || decoder.Decode(new(any)) != io.EOF {
		return refuse()
	}
	return enrollOriginalTwoHeightOperatorPins(s, pinned, envelope)
}
