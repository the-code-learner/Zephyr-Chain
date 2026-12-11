// Package launchgate prevents the classical-cryptography V2 runtime from
// advertising or starting a mainnet. This is a negative safety gate only.
// It does NOT certify V3, post-quantum consensus, or operator custody.
package launchgate

import (
	"errors"
	"strings"
)

var ErrMainnetRequiresPQC = errors.New("mainnet requires audited post-quantum V3 consensus, wallet, peer and witness authentication; V2 startup refused")
var ErrUnrecognizedNetworkMode = errors.New("unknown ZEPHYR_NETWORK_MODE; fail closed")
var ErrV3CannotUseV2 = errors.New("a V3 chain ID requires the V3 protocol and post-quantum signatures, not the classical V2 node")
var ErrInvalidReleaseFlag = errors.New("invalid ZEPHYR_ENABLE_MAINNET; fail closed")

// Check refuses any mainnet/production label for this classical V2 node.
// A blank mode retains backwards-compatible local laboratory behavior;
// it must never be treated as mainnet approval. Do not rely on arbitrary
// operator-supplied mode/chain labels to establish true production status.
func Check(mode, chainID, enableMainnet string) error {
	switch strings.ToLower(strings.TrimSpace(enableMainnet)) {
	case "", "0", "false", "no", "off":
	case "1", "true", "yes", "on":
		return ErrMainnetRequiresPQC
	default:
		return ErrInvalidReleaseFlag
	}

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "lab", "devnet", "testnet":
	case "mainnet", "production", "prod":
		return ErrMainnetRequiresPQC
	default:
		return ErrUnrecognizedNetworkMode
	}

	// Prevent accidental production-shaped network IDs even if a launch
	// script forgot to set the explicit network mode. Chain IDs alone
	// cannot establish production security, and alternate names are NOT
	// an authorization mechanism for a mainnet.
	normalized := strings.ToLower(strings.TrimSpace(chainID))
	if normalized == "" {
		return ErrUnrecognizedNetworkMode
	}
	// Network identifiers may be dotted or underscored as well as dashed.
	// Treat separators as insignificant for mainnet/production guard words:
	// "main_net", "main.net" and "pro_duction" are NOT V2 devnets.
	compact := strings.NewReplacer("-", "", "_", "", ".", "", "/", "", ":", "").Replace(normalized)
	if strings.Contains(compact, "mainnet") || strings.Contains(compact, "production") {
		return ErrMainnetRequiresPQC
	}
	// A V3-shaped chain ID must never fall back to P-256 V2 handlers.
	// The previous "-" only check accidentally accepted "zephyr_v3_lab"
	// and "zephyr.v3.test". Require an entire version token separated
	// by any supported identifier separator, with no case-sensitive path.
	for _, token := range strings.FieldsFunc(normalized, func(r rune) bool {
		switch r {
		case '-', '_', '.', '/', ':':
			return true
		default:
			return false
		}
	}) {
		if token == "v3" {
			return ErrV3CannotUseV2
		}
	}
	return nil
}
