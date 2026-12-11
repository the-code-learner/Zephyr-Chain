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
		{"V3 underscore segment cannot fall back to V2", "devnet", "zephyr_v3_lab", "", ErrV3CannotUseV2},
		{"V3 dotted segment cannot fall back to V2", "testnet", "zephyr.v3.test", "", ErrV3CannotUseV2},
		{"V3 mixed separators cannot fall back to V2", "lab", "ZEPHYR_V3.lab", "", ErrV3CannotUseV2},
		{"V3 colon segment cannot fall back to V2", "devnet", "zephyr:v3:lab", "", ErrV3CannotUseV2},
		{"V3 slash segment cannot fall back to V2", "devnet", "zephyr/v3/lab", "", ErrV3CannotUseV2},
		{"false version text not a V3 token", "devnet", "zephyr-notv3test", "", nil},
		{"split mainnet in chain", "devnet", "zephyr-main_net", "", ErrMainnetRequiresPQC},
		{"dotted mainnet in chain", "lab", "zephyr.main.net.lab", "", ErrMainnetRequiresPQC},
		{"underscore production chain", "testnet", "zephyr-pro_duction-test", "", ErrMainnetRequiresPQC},
		{"mixed-case split mainnet", "devnet", "ZEPHYR.Main_Net", "", ErrMainnetRequiresPQC},
		{"actual legacy hyphenated devnet stays valid", "devnet", "zephyr-v2-testnet", "", nil},
		{"underscored V2 devnet stays valid", "devnet", "zephyr_v2_testnet", "", nil},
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
