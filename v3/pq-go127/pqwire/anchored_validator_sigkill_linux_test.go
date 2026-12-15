//go:build linux

package pqwire

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The child has only the independently retained PUBLIC journal record.
// It holds the actual local journal lock until the parent sends SIGKILL.
func TestV3AnchoredSIGKILLChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_ZSA3_KILL_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(os.Getenv("ZEPHYR_ZSA3_KILL_FLOOR"))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil || !expected.Journal.State.Locked || !expected.Journal.State.HasPrecommit {
		t.Fatal("expected independently retained precommit", err)
	}
	err = withLocalValidatorLock(dir, func() error {
		current, err := readAnchoredValidator(dir)
		if err != nil || !equalAnchoredValidator(current, expected) {
			return ErrExperimentalFencing
		}
		if _, err := fmt.Fprintln(os.Stdout, "ZSA3_LOCK_HELD"); err != nil {
			return err
		}
		// The parent keeps the pipe open and never sends bytes.
		var b [1]byte
		_, err = os.Stdin.Read(b[:])
		return err
	})
	t.Fatal("child unexpectedly left critical section", err)
}

// Exercise a real process death with the stable lock held after a
// verified durable PRECOMMIT. No mock lock or private key in the child.
// It must not be possible to open a second handle while it owns the
// lock, and recovery must preserve the exact record and both digests.
func testAnchoredSIGKILLRecovery(t *testing.T, dir string, floor ExperimentalAnchoredValidatorRecord) {
	t.Helper()
	raw, err := floor.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	floorPath := filepath.Join(t.TempDir(), "independent.zsa3")
	if err := os.WriteFile(floorPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3AnchoredSIGKILLChild$")
	cmd.Env = append(os.Environ(), "ZEPHYR_ZSA3_KILL_DIR="+dir, "ZEPHYR_ZSA3_KILL_FLOOR="+floorPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "ZSA3_LOCK_HELD\n" {
		t.Fatal("child did not acquire exact record lock", err)
	}
	if _, err := OpenExperimentalAnchoredValidator(dir, floor); err == nil {
		t.Fatal("opened journal while distinct process owned lock")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatal("child did not exit from SIGKILL", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("unexpected child termination", status)
	}
	if ctx.Err() != nil {
		t.Fatal("recovery fixture exceeded deadline", ctx.Err())
	}
	if _, err := OpenExperimentalAnchoredValidator(dir, floor); err != nil {
		t.Fatal("kernel lock not released or exact floor lost", err)
	}
	current, err := readAnchoredValidator(dir)
	if err != nil || !equalAnchoredValidator(current, floor) || !current.Journal.State.Locked {
		t.Fatal("SIGKILL changed persisted precommit", err)
	}
	t.Log("ZSA3_SIGKILL_LOCK_RECOVERY_PASS", floor.Journal.State.Height, floor.Journal.Revision)
}
