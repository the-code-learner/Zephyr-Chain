// Tests for the isolated experiment; Go 1.27 required; not run in V2 CI.
package main

import (
	"crypto/mldsa"
	"testing"
)

func TestMLDSA65ExactSizesAndIsolation(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if got := len(key.PublicKey().Bytes()); got != mldsa.MLDSA65PublicKeySize {
		t.Fatalf("public key size: %d", got)
	}
	msg := []byte("zephyr test")
	sig, err := key.Sign(nil, msg, &mldsa.Options{Context: signingContext})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(sig); got != mldsa.MLDSA65SignatureSize {
		t.Fatalf("signature size: %d", got)
	}
	if err := mldsa.Verify(key.PublicKey(), msg, sig, &mldsa.Options{Context: signingContext}); err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(key.PublicKey(), msg, sig, &mldsa.Options{Context: "zephyr/consensus/vote/v3"}); err == nil {
		t.Fatal("domain-crossing signature accepted")
	}
	if err := mldsa.Verify(key.PublicKey(), []byte("different"), sig, &mldsa.Options{Context: signingContext}); err == nil {
		t.Fatal("message substitution accepted")
	}
}

func TestMeasurementRejectsUnboundedWork(t *testing.T) {
	for _, n := range []int{0, -1, 100001} {
		if _, err := measure(n); err == nil {
			t.Fatalf("accepted iterations=%d", n)
		}
	}
}
