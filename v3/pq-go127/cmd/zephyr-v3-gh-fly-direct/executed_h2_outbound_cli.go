package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"os"
	"path/filepath"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// GH->Fly source-lab H1/H2 outbound preflight MUST happen before even
// attempting the provider/TLS connection. The public signed GH six-VM
// artifact contains NO authority: the separately governed operator public
// key fingerprint and signed H0/H1/H2 pin enrollment are authenticated
// through the ADMIN environment, never selected by the received bundle.
func preflightOriginalH2Outbound(
	s scope, ghKey *mldsa.PrivateKey, publicFile string,
) (scope, *pqwire.GHRunnerExecutedTwoHeightBundle, error) {
	fail := func() (scope, *pqwire.GHRunnerExecutedTwoHeightBundle, error) {
		return scope{}, nil, rejected
	}
	if !originalGHRunner(s) || ghKey == nil ||
		os.Getenv("GITHUB_WORKSPACE") == "" ||
		os.Getenv("ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY") != "1" ||
		publicFile != filepath.Join(os.Getenv("GITHUB_WORKSPACE"), "public",
			"original-gh-fly-executed-h1-h2-public-bundle.json") {
		return fail()
	}
	s.PinnedGHKeyHash = sha256.Sum256(ghKey.PublicKey().Bytes())
	s.RequireGHRunnerPolka = true
	trusted, err := parseProviderOperatorEnrollment(
		s,
		os.Getenv("ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256"),
		os.Getenv("ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64"),
	)
	if err != nil {
		return fail()
	}
	bundle, err := readOriginalExecutedTwoHeightFile(trusted, publicFile)
	if err != nil {
		return fail()
	}
	return trusted, bundle, nil
}
