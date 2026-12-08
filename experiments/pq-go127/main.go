// Standalone Go 1.27 ML-DSA-65 experiment. NOT consensus, wallets or mainnet.
package main

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"
)

const signingContext = "zephyr-pq-experiment-v1"

type result struct {
	Algorithm          string  `json:"algorithm"`
	PublicKeyBytes     int     `json:"public_key_bytes"`
	SignatureBytes     int     `json:"signature_bytes"`
	Iterations         int     `json:"iterations"`
	SignOpsPerSecond   float64 `json:"sign_ops_per_second"`
	VerifyOpsPerSecond float64 `json:"verify_ops_per_second"`
	GoVersion          string  `json:"go_version"`
	Architecture       string  `json:"architecture"`
	CPUs               int     `json:"cpus"`
	Experimental       bool    `json:"experimental"`
}

func measure(iterations int) (result, error) {
	if iterations < 1 || iterations > 100000 {
		return result{}, errors.New("iterations out of bounds")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return result{}, err
	}
	public := key.PublicKey()
	recovered, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public.Bytes())
	if err != nil {
		return result{}, err
	}
	msg := []byte("zephyr non-production PQ signature benchmark")
	opts := &mldsa.Options{Context: signingContext}
	sig, err := key.Sign(nil, msg, opts)
	if err != nil {
		return result{}, err
	}
	if err = mldsa.Verify(recovered, msg, sig, opts); err != nil {
		return result{}, fmt.Errorf("sign/verify self-test failed: %w", err)
	}
	forged := append([]byte(nil), sig...)
	forged[len(forged)-1] ^= 1
	if err := mldsa.Verify(recovered, msg, forged, opts); err == nil {
		return result{}, errors.New("tampered signature accepted")
	}
	if err := mldsa.Verify(recovered, msg, sig, &mldsa.Options{Context: "zephyr-other-purpose"}); err == nil {
		return result{}, errors.New("wrong signature domain accepted")
	}
	if err := mldsa.Verify(recovered, []byte("different message"), sig, opts); err == nil {
		return result{}, errors.New("wrong message accepted")
	}

	start := time.Now()
	for i := 0; i < iterations; i++ {
		sig, err = key.Sign(nil, msg, opts)
		if err != nil {
			return result{}, err
		}
	}
	signSeconds := time.Since(start).Seconds()
	start = time.Now()
	for i := 0; i < iterations; i++ {
		if err := mldsa.Verify(recovered, msg, sig, opts); err != nil {
			return result{}, err
		}
	}
	verifySeconds := time.Since(start).Seconds()
	return result{
		Algorithm:      "ML-DSA-65",
		PublicKeyBytes: len(public.Bytes()), SignatureBytes: len(sig),
		Iterations: iterations, SignOpsPerSecond: float64(iterations) / signSeconds,
		VerifyOpsPerSecond: float64(iterations) / verifySeconds,
		GoVersion:          runtime.Version(), Architecture: runtime.GOARCH,
		CPUs: runtime.NumCPU(), Experimental: true,
	}, nil
}

func main() {
	iterations := flag.Int("iterations", 100, "number of isolated signing and verification operations, 1..100000")
	flag.Parse()
	report, err := measure(*iterations)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
