//go:build linux

package pqwire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Explicit disposable LAB fixture only. The authority and voter keys are
// generated on this runner, not independently controlled production keys.
func TestV3WANOriginalRunnerMaterialFixture(t *testing.T) {
	dir := os.Getenv("ZEPHYR_WAN_LAB_FIXTURE_DIR")
	if dir == "" {
		t.Skip("explicit disposable WAN lab fixture directory required")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatal("private lab fixture directory required")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("empty lab fixture directory required")
	}
	f := testV3OnlyChain(t)
	g := f.genesis
	history := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	if _, _, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts); err != nil {
		t.Fatal("lab genesis verification", err)
	}
	write := func(name string, raw []byte) {
		t.Helper()
		file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal("exclusive lab fixture creation", err)
		}
		n, err := file.Write(raw)
		closeErr := file.Close()
		if err != nil || closeErr != nil || n != len(raw) {
			t.Fatal("lab fixture write refused")
		}
	}
	pin, err := json.Marshal(g.pin)
	if err != nil {
		t.Fatal(err)
	}
	publicHistory, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	seed := f.validatorA[0].Bytes()
	defer clear(seed)
	write("voter.seed", seed)
	write("genesis.json", pin)
	write("history.json", publicHistory)
	write("voter.pub", f.validatorA[0].PublicKey().Bytes())
	t.Log("ZAR3_WAN_DISPOSABLE_LAB_GENESIS_CREATED; NOT INDEPENDENT CUSTODY")
}
