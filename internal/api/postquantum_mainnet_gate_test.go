package api

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/internal/security/launchgate"
)

func TestNewServerRefusesClassicalV2ProductionBeforeStateOrNetwork(t *testing.T) {
	for _, tc := range []struct {
		name, mode, chain, enabled string
	}{
		{"mainnet network mode", "mainnet", "zephyr-devnet", ""},
		{"mainnet-shaped chain ID", "devnet", "zephyr-mainnet-v2", ""},
		{"explicit activation flag", "lab", "zephyr-local", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ZEPHYR_NETWORK_MODE", tc.mode)
			t.Setenv("ZEPHYR_ENABLE_MAINNET", tc.enabled)
			cfg := DefaultConfig()
			cfg.ChainID = tc.chain
			cfg.DataDir = filepath.Join(t.TempDir(), "no-state-on-refusal")
			server, err := NewServerWithConfig(cfg)
			if server != nil {
				server.Close()
				t.Fatal("classical V2 unexpectedly started a production-shaped node")
			}
			if !errors.Is(err, launchgate.ErrMainnetRequiresPQC) {
				t.Fatalf("want explicit PQ release refusal, got %v", err)
			}
			if _, err := os.Stat(cfg.DataDir); !os.IsNotExist(err) {
				t.Fatalf("production refusal created state directory: %v", err)
			}
		})
	}
}
