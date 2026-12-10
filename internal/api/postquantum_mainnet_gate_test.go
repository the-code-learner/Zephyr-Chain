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

func TestNewServerRefusesV3ChainDowngradeToV2Signatures(t *testing.T) {
	t.Setenv("ZEPHYR_NETWORK_MODE", "testnet")
	t.Setenv("ZEPHYR_ENABLE_MAINNET", "")
	cfg := DefaultConfig()
	cfg.ChainID = "zephyr-v3-testnet"
	cfg.DataDir = filepath.Join(t.TempDir(), "no-v3-state")
	server, err := NewServerWithConfig(cfg)
	if server != nil {
		server.Close()
		t.Fatal("V2 handler illegally accepted a V3 chain ID")
	}
	if !errors.Is(err, launchgate.ErrV3CannotUseV2) {
		t.Fatalf("want V3 signed-protocol boundary, got %v", err)
	}
	if _, err := os.Stat(cfg.DataDir); !os.IsNotExist(err) {
		t.Fatalf("V3 refusal wrote legacy ledger state: %v", err)
	}
}
