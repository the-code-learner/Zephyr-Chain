package pqwire

// OriginalGHRunnerSourceNetwork deterministically derives the ORIGINAL
// validator/QC network for one exact GitHub source/run/attempt. This is
// deliberately DISTINCT from the GH-to-Fly transport/WITNESS network.
//
// The protocol's executed H1/H2 verifiers use this domain-separated
// derivation; provider-side operator H0 admission must pin the very SAME
// consensus network, not the unrelated transport network. The derivation
// conveys no independent operator authority or authenticated genesis.
func OriginalGHRunnerSourceNetwork(sha, run, attempt string) ([32]byte, error) {
	if !ghRunnerValidSource(sha, run, attempt) {
		return [32]byte{}, ErrGHRunnerPolka
	}
	return ghRunnerSourceTarget(
		"zephyr/v3/ci/gh-runner-network/1", sha, run, attempt, "",
	), nil
}
