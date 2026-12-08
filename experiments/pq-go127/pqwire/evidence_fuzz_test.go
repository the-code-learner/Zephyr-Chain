package pqwire

import (
    "bytes"
    "crypto/mldsa"
    "testing"
)

// FuzzV3WireCanonicalRoundTrip treats every random input as untrusted.
// Parsing only checks canonical envelope structure: it MUST NOT be mistaken
// for signature, roster, quorum or BFT finality verification.
func FuzzV3WireCanonicalRoundTrip(f *testing.F) {
    f.Add([]byte{})
    f.Add([]byte("ZPQ3"))
    f.Add(bytes.Repeat([]byte{0}, WireSize))

    key, err := mldsa.GenerateKey(mldsa.MLDSA65())
    if err != nil {
        f.Fatal(err)
    }
    signed, err := SignExperimental(
        key, PurposeVote, [32]byte{1, 2}, 7, 42, 3, [32]byte{9, 8})
    if err != nil {
        f.Fatal(err)
    }
    seed, err := signed.MarshalBinary()
    if err != nil {
        f.Fatal(err)
    }
    f.Add(seed)

    f.Fuzz(func(t *testing.T, input []byte) {
        decoded, parseErr := ParseBinary(input)
        if parseErr != nil {
            return // malformed bytes must remain non-authoritative
        }
        if len(input) != WireSize {
            t.Fatalf("parser accepted noncanonical length %d", len(input))
        }
        encoded, marshalErr := decoded.MarshalBinary()
        if marshalErr != nil {
            t.Fatalf("parsed envelope cannot marshal canonically: %v", marshalErr)
        }
        if !bytes.Equal(encoded, input) {
            t.Fatal("parser silently changed an accepted evidence encoding")
        }
        // Successfully parsing an envelope NEVER constitutes a verified
        // cryptographic signature or membership in a consensus roster.
    })
}
