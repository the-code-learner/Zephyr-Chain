//go:build linux

package pqwire

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestV3AnchoredFloorUnixChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_UNIX_FLOOR_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(os.Getenv("ZEPHYR_UNIX_FLOOR_PIN"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: os.Getenv("ZEPHYR_UNIX_FLOOR_SOCKET"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if os.Chmod(listener.Addr().String(), 0o600) != nil {
		t.Fatal("socket permissions")
	}
	store := NewExperimentalLocalAnchoredFloorStore(dir)
	if _, err := store.Load(context.Background(), r.GenesisPin, r.Journal.ValidatorPublicKey); err != nil {
		t.Fatal(err)
	}
	fmt.Println("ZSF3_READY")
	for {
		c, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		_ = ServeExperimentalAnchoredFloorUnixConn(context.Background(), c, store, r.GenesisPin, r.Journal.ValidatorPublicKey, uint32(os.Getuid()))
	}
}

func TestV3AnchoredFloorUnixServiceRestart(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	key := f.validatorA[0]
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, start, root)
	if err != nil {
		t.Fatal(err)
	}
	floorDir, signerDir := t.TempDir(), t.TempDir()
	if os.Chmod(floorDir, 0o700) != nil || os.Chmod(signerDir, 0o700) != nil ||
		ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, r, h, false) != nil ||
		ProvisionExperimentalAnchoredValidator(signerDir, r, h) != nil {
		t.Fatal("separate provisioning")
	}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(t.TempDir(), "pin")
	if os.WriteFile(pinPath, raw, 0o600) != nil {
		t.Fatal("write public pin")
	}
	// Use a short private directory because Linux Unix path length is
	// bounded. Only the test controls this pathname and child process.
	socketDir, err := os.MkdirTemp("", "zsf3-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDir)
	socket := filepath.Join(socketDir, "floor.sock")
	var child *exec.Cmd
	stop := func() {
		if child != nil {
			_ = child.Process.Kill()
			_ = child.Wait()
			child = nil
		}
	}
	defer stop()
	launch := func() {
		t.Helper()
		child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3AnchoredFloorUnixChild$")
		child.Env = append(os.Environ(), "ZEPHYR_UNIX_FLOOR_DIR="+floorDir, "ZEPHYR_UNIX_FLOOR_PIN="+pinPath, "ZEPHYR_UNIX_FLOOR_SOCKET="+socket)
		out, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			child = nil
			t.Fatal(err)
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil || line != "ZSF3_READY\n" {
			t.Fatal("floor service failed to start", err)
		}
	}
	launch()
	uid := uint32(os.Getuid())
	store := NewExperimentalUnixAnchoredFloorStore(socket, g.pin, key.PublicKey().Bytes(), uid)
	wrongUID := NewExperimentalUnixAnchoredFloorStore(socket, g.pin, key.PublicKey().Bytes(), uid^1)
	if _, err := wrongUID.Load(ctx, g.pin, key.PublicKey().Bytes()); err == nil {
		t.Fatal("incorrect server UID accepted")
	}
	v, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, signerDir, r, store)
	if err != nil {
		t.Fatal(err)
	}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal}
	prevoted, vote, err := v.SignHandoverPrevote(ctx, key, h, c)
	if err != nil || vote.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrevote) != nil {
		t.Fatal("IPC-backed prevote", err)
	}
	stop()
	if _, err := store.Load(ctx, g.pin, key.PublicKey().Bytes()); err == nil {
		t.Fatal("dead service accepted")
	}
	// The trusted operator removes only the dead service socket, not
	// its floor file. Restart uses the same durable record.
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	launch()
	if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, signerDir, r, store); err == nil {
		t.Fatal("stale pin reopened")
	}
	v, err = OpenExperimentalAnchoredValidatorWithFloor(ctx, signerDir, prevoted, store)
	if err != nil {
		t.Fatal("restart lost exact floor", err)
	}
	locked, evidence, err := v.SignHandoverPrecommit(ctx, key, h, c, block.Executed.Phases.PrevoteQC)
	if err != nil || locked.Journal.Revision != 3 || !locked.Journal.State.Locked ||
		evidence.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrecommit) != nil ||
		verifyAnchoredFloor(ctx, store, locked) != nil {
		t.Fatal("IPC-backed precommit after service restart", err)
	}
	t.Log("ZSA3_UNIX_FLOOR_SERVICE_RESTART_PASS")
}
