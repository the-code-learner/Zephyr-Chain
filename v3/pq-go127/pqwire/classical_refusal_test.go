package pqwire

import (
	"bytes"
	"errors"
	"testing"
)

// A classical V2 key or signature is never a substitute for one genuine
// ML-DSA-65 witness/validator signature, even if an attacker knows the
// current network, height, round and target.
func TestClassicalECDSAP256KeyAndSignatureCannotDowngradeV3(t *testing.T) {
	e, network := testKeyAndEvidence(t)
	classicalKey := make([]byte, 65)
	classicalKey[0] = 4
	for i := 1; i < len(classicalKey); i++ {
		classicalKey[i] = byte(i)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*Evidence)
	}{
		{"P256 uncompressed public key", func(v *Evidence) {
			v.PublicKey = append([]byte(nil), classicalKey...)
		}},
		{"P256 ECDSA raw signature", func(v *Evidence) {
			v.Signature = bytes.Repeat([]byte{7}, 64)
		}},
		{"empty signature", func(v *Evidence) {
			v.Signature = nil
		}},
		{"signature swap", func(v *Evidence) {
			v.Signature = append([]byte(nil), v.Signature...)
			v.Signature[0] ^= 0x80
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := e
			tc.mutate(&attempt)
			if err := attempt.VerifyCryptographic(network, 7, PurposeVote); err == nil {
				t.Fatal("classical or corrupted signature accepted in V3")
			}
			if _, err := attempt.MarshalBinary(); err == nil &&
				(len(attempt.PublicKey) != PublicKeySize || len(attempt.Signature) != SignatureSize) {
				t.Fatal("classical signature serialized as canonical V3")
			}
		})
	}

	raw, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, attack := range [][]byte{
		append(append([]byte(nil), raw...), bytes.Repeat([]byte{1}, 64)...),
		raw[:len(raw)-1],
		append([]byte("V2Q3"), raw[4:]...),
	} {
		if _, err := ParseBinary(attack); !errors.Is(err, ErrMalformed) {
			t.Fatalf("classical/noncanonical envelope was accepted: %v", err)
		}
	}
}
