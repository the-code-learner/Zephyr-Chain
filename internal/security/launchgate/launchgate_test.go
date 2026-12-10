package launchgate

import (
	"errors"
	"testing"
)

func TestClassicalV2NeverStartsExplicitMainnet(t *testing.T) {
	cases := []struct {
		name, mode, chain, enabled string
		want                       error
	}{
		{"default lab", "", "zephyr-devnet", "", nil},
		{"explicit devnet", "devnet", "zephyr-v2-test", "0", nil},
		{"testnet mode", "testnet", "zephyr-testnet-1", "false", nil},
		{"mainnet mode", "mainnet", "zephyr-devnet", "", ErrMainnetRequiresPQC},
		{"production mode", "production", "zephyr-devnet", "", ErrMainnetRequiresPQC},
		{"prod alias", "prod", "zephyr-devnet", "", ErrMainnetRequiresPQC},
		{"case folded", " MAINNET ", "zephyr-devnet", "", ErrMainnetRequiresPQC},
		{"chain mainnet", "devnet", "zephyr-MAINNET-v2", "", ErrMainnetRequiresPQC},
		{"chain production", "", "production-chain", "", ErrMainnetRequiresPQC},
		{"mainnet flag true", "devnet", "zephyr-devnet", "TRUE", ErrMainnetRequiresPQC},
		{"mainnet flag yes", "", "zephyr-devnet", "yes", ErrMainnetRequiresPQC},
		{"v3 ID must not run V2", "devnet", "zephyr-v3-testnet", "", ErrV3CannotUseV2},
		{"v3 suffix", "testnet", "zephyr-v3", "", ErrV3CannotUseV2},
		{"v3 prefix", "devnet", "v3-sim", "", ErrV3CannotUseV2},
		{"invalid flag", "devnet", "zephyr-devnet", "approve-me", ErrInvalidReleaseFlag},
		{"invalid mode", "live", "zephyr-devnet", "", ErrUnrecognizedNetworkMode},
		{"blank chain", "", "", "", ErrUnrecognizedNetworkMode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.mode, tc.chain, tc.enabled)
			if tc.want == nil && err != nil {
				t.Fatalf("unexpected refusal: %v", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
