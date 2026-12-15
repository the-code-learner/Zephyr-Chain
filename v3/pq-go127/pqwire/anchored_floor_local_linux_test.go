//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestV3LocalAnchoredFloorCASChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_FLOOR_CAS_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	old, err := os.ReadFile(os.Getenv("ZEPHYR_FLOOR_CAS_OLD"))
	if err != nil {
		t.Fatal(err)
	}
	next, err := os.ReadFile(os.Getenv("ZEPHYR_FLOOR_CAS_NEXT"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseExperimentalAnchoredValidatorRecord(old)
	if err != nil {
		t.Fatal(err)
	}
	// No private key and no access to the signer's directory.
	err = NewExperimentalLocalAnchoredFloorStore(dir).CompareAndSwap(context.Background(), r.GenesisPin, r.Journal.ValidatorPublicKey, old, next)
	if err == nil {
		os.Exit(0)
	}
	os.Exit(3)
}

func TestV3LocalAnchoredFloorDurableCAS(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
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
	dir, signerDir := t.TempDir(), t.TempDir()
	if os.Chmod(dir, 0o700) != nil || os.Chmod(signerDir, 0o700) != nil {
		t.Fatal("directory mode")
	}
	store := NewExperimentalLocalAnchoredFloorStore(dir)
	if _, err := store.Load(ctx, r.GenesisPin, r.Journal.ValidatorPublicKey); err == nil {
		t.Fatal("missing floor implicitly initialized")
	}
	if ProvisionLocalExperimentalAnchoredFloor(ctx, dir, r, h, false) != nil ||
		ProvisionLocalExperimentalAnchoredFloor(ctx, dir, r, h, false) == nil {
		t.Fatal("one-time enrollment")
	}
	if ProvisionExperimentalAnchoredValidator(dir, r, h) == nil ||
		ProvisionExperimentalLocalValidatorJournal(dir, r.Journal) == nil {
		t.Fatal("floor directory accepted signer provisioning")
	}
	if ProvisionExperimentalAnchoredValidator(signerDir, r, h) != nil ||
		ProvisionLocalExperimentalAnchoredFloor(ctx, signerDir, r, h, false) == nil {
		t.Fatal("signer directory role")
	}
	v, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, signerDir, r, store)
	if err != nil {
		t.Fatal(err)
	}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal}
	next, vote, err := v.SignHandoverPrevote(ctx, key, h, c)
	if err != nil || vote.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrevote) != nil ||
		verifyAnchoredFloor(ctx, NewExperimentalLocalAnchoredFloorStore(dir), next) != nil {
		t.Fatal("real vote did not persist exact independent floor", err)
	}

	// Build two distinct canonical round-advance reservations in the
	// same journal lineage. These are storage test inputs, not votes.
	oldRaw, err := next.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldPath := write("old.zsa3", oldRaw)
	var paths [2]string
	var expected [2][]byte
	for i := range paths {
		target := c.Proposal.Target
		target[0] ^= byte(i + 1)
		state, err := AuthorizeExperimentalPrevoteIntent(next.Journal.State, c.Proposal.Round+1, target)
		if err != nil {
			t.Fatal("candidate reservation", err)
		}
		succ := next
		succ.Journal, err = experimentalNextJournal(next.Journal, state)
		if err != nil {
			t.Fatal(err)
		}
		succ.PreviousDigest = next.Digest
		succ.Digest, err = succ.commitment()
		if err != nil {
			t.Fatal(err)
		}
		expected[i], err = succ.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		paths[i] = write("next.zsa3", expected[i])
	}
	deadline, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var cmds [2]*exec.Cmd
	for i := range cmds {
		cmds[i] = exec.CommandContext(deadline, os.Args[0], "-test.run=^TestV3LocalAnchoredFloorCASChild$")
		cmds[i].Env = append(os.Environ(), "ZEPHYR_FLOOR_CAS_DIR="+dir, "ZEPHYR_FLOOR_CAS_OLD="+oldPath, "ZEPHYR_FLOOR_CAS_NEXT="+paths[i])
		if err := cmds[i].Start(); err != nil {
			if i != 0 {
				_ = cmds[0].Process.Kill()
				_ = cmds[0].Wait()
			}
			t.Fatal(err)
		}
	}
	winner := -1
	for i, cmd := range cmds {
		err := cmd.Wait()
		if err == nil {
			if winner != -1 {
				t.Fatal("two processes committed competing CAS")
			}
			winner = i
		} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 3 {
			t.Fatal("unexpected child failure", err)
		}
	}
	if winner == -1 || deadline.Err() != nil {
		t.Fatal("no successful CAS")
	}
	reopened := NewExperimentalLocalAnchoredFloorStore(dir)
	got, err := reopened.Load(ctx, r.GenesisPin, r.Journal.ValidatorPublicKey)
	if err != nil || !bytes.Equal(got, expected[winner]) ||
		reopened.CompareAndSwap(ctx, r.GenesisPin, r.Journal.ValidatorPublicKey, oldRaw, expected[1-winner]) == nil {
		t.Fatal("durable CAS lost or old revision reused", err)
	}
	foreign := r.GenesisPin
	foreign.ChainID[0] ^= 1
	if _, err := reopened.Load(ctx, foreign, r.Journal.ValidatorPublicKey); err == nil {
		t.Fatal("foreign genesis namespace accepted")
	}
	t.Log("ZSA3_LOCAL_DURABLE_FLOOR_MULTIPROCESS_PASS")
}
