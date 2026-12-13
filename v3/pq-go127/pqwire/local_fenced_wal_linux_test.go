//go:build linux

package pqwire

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func testLocalWALPins(p10, p11 ExperimentalFencedHeightEvidence) map[uint64]ExperimentalLocalHeightPins {
	return map[uint64]ExperimentalLocalHeightPins{
		p10.Tip.Height: {
			Parent: p10.Parent, ParentStateRoot: p10.ParentStateRoot,
			Tip: p10.Tip, TipStateRoot: p10.TipStateRoot,
		},
		p11.Tip.Height: {
			Parent: p11.Parent, ParentStateRoot: p11.ParentStateRoot,
			Tip: p11.Tip, TipStateRoot: p11.TipStateRoot,
		},
	}
}

// A profile with individually well-formed H10 and H11 checkpoints can
// still be unsafe if the H11 parent does not equal the actual H10 tip.
// The original key must never be permitted to sign a different history
// merely because that history was preprovisioned in the same local file.
func TestV3LocalWALRejectsDisconnectedTrustedHeightAncestry(t *testing.T) {
	f, _, signer, _, _, p10, p11 := testVerifiedCandidateFixture(t)
	genesis, err := NewExperimentalSigningJournalGenesis(
		signer.publicKey, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	good := testLocalWALPins(p10, p11)
	if _, err := experimentalLocalPinsDigest(genesis, good); err != nil {
		t.Fatalf("authentic contiguous H10-H11 trusted profile refused: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(map[uint64]ExperimentalLocalHeightPins)
	}{
		{"forked H11 parent hash", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[11]
			p.Parent.BlockHash[0] ^= 0x80
			pins[11] = p
		}},
		{"forked H11 parent state", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[11]
			p.ParentStateRoot[0] ^= 0x80
			pins[11] = p
		}},
		{"forked H11 committee", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[11]
			p.Parent.ActiveRosterRoot[0] ^= 0x80
			p.Tip.ActiveRosterRoot = p.Parent.ActiveRosterRoot
			pins[11] = p
		}},
		{"unauthorized H11 epoch", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[11]
			p.Parent.ActiveEpoch++
			p.Tip.ActiveEpoch++
			pins[11] = p
		}},
		{"unauthorized initial epoch", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[10]
			p.Parent.ActiveEpoch++
			p.Tip.ActiveEpoch++
			pins[10] = p
		}},
		{"skipped H11", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[11]
			delete(pins, 11)
			p.Parent.Height = 11
			p.Tip.Height = 12
			pins[12] = p
		}},
		{"unexpected earlier height", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[10]
			p.Parent.Height = 8
			p.Tip.Height = 9
			pins[9] = p
		}},
		{"extra disconnected later height", func(pins map[uint64]ExperimentalLocalHeightPins) {
			p := pins[11]
			p.Parent.Height = 13
			p.Tip.Height = 14
			pins[14] = p
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pins := testLocalWALPins(p10, p11)
			tc.mutate(pins)
			if _, err := experimentalLocalPinsDigest(genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
				t.Fatalf("disconnected operator-provisioned ancestry accepted: %v", err)
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := ProvisionExperimentalLocalWAL(dir, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
				t.Fatalf("unsafe trusted profile persisted to a new WAL: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, experimentalLocalWALName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unsafe profile created a signing journal: %v", err)
			}
		})
	}
}

// A process holding flock on an orphaned journal inode could otherwise
// continue signing after a renamed/recreated validator.zlw3 acquired a
// completely independent lock. Test real Linux pathname/inode drift AFTER
// the original signed WAL has already been opened.
func TestV3LocalWALRejectsLiveJournalPathAndInodeSubstitution(t *testing.T) {
	f, _, original, c10, _, p10, p11 := testVerifiedCandidateFixture(t)
	genesis, err := NewExperimentalSigningJournalGenesis(
		original.publicKey, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	pins := testLocalWALPins(p10, p11)
	tests := []struct {
		name   string
		mutate func(t *testing.T, dir, file string)
	}{
		{"unlinked WAL", func(t *testing.T, _, file string) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}},
		{"same path replaced by copied valid WAL", func(t *testing.T, _, file string) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(file, file+".orphan"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory inode replaced with copied valid WAL", func(t *testing.T, dir, file string) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(dir, dir+".orphan"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"WAL path changed to symlink", func(t *testing.T, _, file string) {
			if err := os.Rename(file, file+".orphan"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(file+".orphan", file); err != nil {
				t.Fatal(err)
			}
		}},
		{"live WAL hardlink created", func(t *testing.T, _, file string) {
			if err := os.Link(file, file+".other"); err != nil {
				t.Fatal(err)
			}
		}},
		{"live WAL made world readable", func(t *testing.T, _, file string) {
			if err := os.Chmod(file, 0644); err != nil {
				t.Fatal(err)
			}
		}},
		{"live directory made world accessible", func(t *testing.T, dir, _ string) {
			if err := os.Chmod(dir, 0755); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "protected")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			wal, err := ProvisionExperimentalLocalWAL(dir, genesis, pins)
			if err != nil {
				t.Fatal(err)
			}
			defer wal.Close()
			ctx := context.Background()
			if _, err := wal.Load(ctx, original.publicKey); err != nil {
				t.Fatalf("original WAL was not usable before attack: %v", err)
			}
			signer, err := NewExperimentalVerifiedCandidateSigner(
				f.validatorA[0], wal, f.network, 7, 10)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, experimentalLocalWALName)
			tc.mutate(t, dir, file)
			if _, err := wal.Load(ctx, original.publicKey); !errors.Is(err, ErrExperimentalLocalWAL) {
				t.Fatalf("orphaned or substituted live path exposed signing history: %v", err)
			}
			if _, err := signer.SignVerifiedPrevote(ctx, c10); !errors.Is(err, ErrExperimentalProposalAdmission) {
				t.Fatalf("original-key signer still signed after live journal substitution: %v", err)
			}
		})
	}
}

func TestV3LocalWALRealMLDSASignerCrashRestartH10H11(t *testing.T) {
	f, _, original, c10, c11, p10, p11 := testVerifiedCandidateFixture(t)
	ctx := context.Background()
	pins := testLocalWALPins(p10, p11)
	genesis, err := NewExperimentalSigningJournalGenesis(
		original.publicKey, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// GitHub's test TempDir may inherit 0755; the WAL never silently
	// relaxes its 0700 owner-only directory requirement.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	wal, err := ProvisionExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProvisionExperimentalLocalWAL(dir, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("re-provision erased previous signed identity: %v", err)
	}
	s10, err := NewExperimentalVerifiedCandidateSigner(f.validatorA[0], wal, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	phases10 := testExecutedVerifiedCandidateTwoPhase(t, s10, c10, f.validatorA)
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}

	// A new process opening the same on-disk file must inherit every
	// reserved signature, rather than silently making a fresh genesis.
	restarted, err := OpenExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := restarted.Load(ctx, original.publicKey)
	if err != nil || entry.Revision != 3 || !entry.State.HasPrecommit ||
		entry.State.LastPrecommitTarget != c10.Proposal.Target {
		t.Fatalf("restarted signer lost H10 PRECOMMIT protection: %v", err)
	}
	stale, err := NewExperimentalVerifiedCandidateSigner(f.validatorA[0], restarted, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stale.SignVerifiedPrevote(ctx, c10); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("restart repeated same-round H10 PREVOTE: %v", err)
	}
	if _, err := stale.SignVerifiedPrecommit(ctx, c10, phases10.PrevoteQC); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("restart repeated H10 PRECOMMIT: %v", err)
	}
	p10.Block.Phases = phases10
	s11, err := stale.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p10)
	if err != nil || s11.height != 11 {
		t.Fatalf("persisted H10 executed height advance failed: %v", err)
	}
	if _, err := stale.SignVerifiedPrevote(ctx, c10); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("old signing instance bypassed durable H11 fence: %v", err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart again at the NEW height: both the height and ZSJ3 revision
	// floor must survive a fresh handle and fresh verified signer.
	h11, err := OpenExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	defer h11.Close()
	s11, err = NewExperimentalVerifiedCandidateSigner(f.validatorA[0], h11, f.network, 7, 11)
	if err != nil {
		t.Fatal(err)
	}
	entry, err = h11.Load(ctx, original.publicKey)
	if err != nil || entry.Revision != 4 || entry.State.Height != 11 || entry.State.Locked {
		t.Fatalf("reopening at H11 reset signed H10 high water: %v", err)
	}
	phases11 := testExecutedVerifiedCandidateTwoPhase(t, s11, c11, f.validatorA)
	p11.Block.Phases = phases11
	s12, err := s11.AdvanceOnVerifiedExecutedPhaseCandidate(ctx, p11)
	if err != nil || s12.height != 12 {
		t.Fatalf("durable H11 to H12 transition failed: %v", err)
	}
	entry, err = h11.Load(ctx, original.publicKey)
	if err != nil || entry.Revision != 7 || entry.State.Height != 12 ||
		entry.PreviousDigest == ([32]byte{}) || entry.State.HasPrecommit {
		t.Fatalf("two heights did not persist one chained ZSJ3 history: %v", err)
	}
	if _, err := s11.SignVerifiedPrevote(ctx, c11); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("old H11 signer bypassed restarted H12 floor: %v", err)
	}
	if err := h11.CompareAndSwap(ctx, original.publicKey, entry.Revision, entry.Digest, entry); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("raw unverified CAS bypassed proof-aware signer: %v", err)
	}
}

// The fixture contains PUBLIC signed proposal, execution inputs, and
// independent LOCAL pin profile; it NEVER transports a private key.
type localWALProcessFixture struct {
	Genesis   ExperimentalSigningJournalEntry
	Pins      map[uint64]ExperimentalLocalHeightPins
	Candidate ExperimentalProposedCandidate
}

func TestV3LocalWALSubprocessCAS(t *testing.T) {
	path := os.Getenv("ZEPHYR_V3_LOCAL_WAL_CHILD")
	dir := os.Getenv("ZEPHYR_V3_LOCAL_WAL_DIRECTORY")
	if path == "" || dir == "" {
		t.Skip("only invoked by cross-process local WAL regression")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture localWALProcessFixture
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("missing public pinned proposal")
	}
	wal, err := OpenExperimentalLocalWAL(dir, fixture.Genesis, fixture.Pins)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	ctx := context.Background()
	current, err := wal.Load(ctx, fixture.Genesis.ValidatorPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	target, err := VerifyPinnedExperimentalCandidateForPrevote(fixture.Candidate)
	if err != nil {
		t.Fatal(err)
	}
	nextState, err := AuthorizeExperimentalPrevoteIntent(
		current.State, fixture.Candidate.Proposal.Round, target)
	if err != nil {
		t.Fatal(err)
	}
	next, err := experimentalNextJournal(current, nextState)
	if err != nil {
		t.Fatal(err)
	}
	err = wal.CompareAndSwapVerifiedCandidatePhase(
		ctx, fixture.Genesis.ValidatorPublicKey, current.Revision, current.Digest, next,
		PurposePrevote, fixture.Candidate, nil)
	if err != nil {
		if !errors.Is(err, ErrExperimentalLocalWAL) {
			t.Fatalf("unexpected CAS: %v", err)
		}
		t.Log("CAS_REJECTED")
		return
	}
	t.Log("CAS_SUCCESS")
	// Only the explicit SIGKILL harness enters this mode. Print after the
	// proof-aware WAL CAS has fsync'd and read back its new revision, then
	// hold the child process alive so the parent can kill its real PID.
	if os.Getenv("ZEPHYR_V3_LOCAL_WAL_CRASH_AFTER_CAS") == "1" {
		fmt.Fprintln(os.Stdout, "V3_WAL_DURABLE_CAS_BEFORE_SIGKILL")
		time.Sleep(time.Hour)
	}
}

func TestV3LocalWALTwoIndependentOSProcessesRaceSingleOriginalKey(t *testing.T) {
	f, _, s, c10, _, p10, p11 := testVerifiedCandidateFixture(t)
	pins := testLocalWALPins(p10, p11)
	genesis, err := NewExperimentalSigningJournalGenesis(s.publicKey, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := experimentalLocalPinsDigest(genesis, pins); err != nil {
		t.Fatalf("invalid preprovisioned test anchor profile: genesis=%+v H10=%+v H11=%+v: %v",
			genesis.State, pins[10], pins[11], err)
	}
	dir := t.TempDir()
	// GitHub's test TempDir may inherit 0755; the WAL never silently
	// relaxes its 0700 owner-only directory requirement.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	w, err := ProvisionExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	fixture := localWALProcessFixture{Genesis: genesis, Pins: pins, Candidate: c10}
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "public-fixture.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	outputs := make([]string, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestV3LocalWALSubprocessCAS$", "-test.v")
			cmd.Env = append(os.Environ(),
				"ZEPHYR_V3_LOCAL_WAL_CHILD="+path,
				"ZEPHYR_V3_LOCAL_WAL_DIRECTORY="+dir)
			out, err := cmd.CombinedOutput()
			outputs[i], errs[i] = string(out), err
		}(i)
	}
	wg.Wait()
	winners, losers := 0, 0
	for i := range outputs {
		if errs[i] != nil {
			t.Fatalf("cross-process child %d failed: %v %s", i, errs[i], outputs[i])
		}
		if strings.Contains(outputs[i], "CAS_SUCCESS") {
			winners++
		}
		if strings.Contains(outputs[i], "CAS_REJECTED") {
			losers++
		}
	}
	if winners != 1 || losers != 1 {
		t.Fatalf("flock allowed ambiguous multi-process reservation: winners=%d losers=%d: %v", winners, losers, outputs)
	}
	restart, err := OpenExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	defer restart.Close()
	entry, err := restart.Load(context.Background(), genesis.ValidatorPublicKey)
	if err != nil || entry.Revision != 2 || !entry.State.HasPrevote {
		t.Fatalf("cross-process fsync state was not durable: %v", err)
	}
	// The signer must not re-sign a vote already reserved by another OS
	// process—even if the proposal and ML-DSA private key are identical.
	after, err := NewExperimentalVerifiedCandidateSigner(f.validatorA[0], restart, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.SignVerifiedPrevote(context.Background(), c10); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("second process duplicated first PREVOTE: %v", err)
	}
}

// A real Linux SIGKILL immediately after a source-pinned proof-aware
// reservation must leave the original key's PREVOTE intent burned.
// Merely Close/Open on one PID is not evidence that the kernel releases
// locks and that the on-disk fsync'd reservation survives process death.
func TestV3LocalWALRealSIGKILLAfterFsyncedReservation(t *testing.T) {
	f, _, original, c10, _, p10, p11 := testVerifiedCandidateFixture(t)
	genesis, err := NewExperimentalSigningJournalGenesis(
		original.publicKey, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	pins := testLocalWALPins(p10, p11)
	root := t.TempDir()
	dir := filepath.Join(root, "protected")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	wal, err := ProvisionExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	fixture := localWALProcessFixture{Genesis: genesis, Pins: pins, Candidate: c10}
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "public-fixture.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0],
		"-test.run=^TestV3LocalWALSubprocessCAS$", "-test.v")
	cmd.Env = append(os.Environ(),
		"ZEPHYR_V3_LOCAL_WAL_CHILD="+path,
		"ZEPHYR_V3_LOCAL_WAL_DIRECTORY="+dir,
		"ZEPHYR_V3_LOCAL_WAL_CRASH_AFTER_CAS=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The child prints this only AFTER CAS+fsync+verified readback, not
	// when its proposal merely validates or it acquires a lock.
	seenDurable := false
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "V3_WAL_DURABLE_CAS_BEFORE_SIGKILL") {
			seenDurable = true
			break
		}
	}
	if !seenDurable {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child did not durably reserve before SIGKILL: %v %s", scanner.Err(), stderr.String())
	}
	if err := cmd.Process.Kill(); err != nil {
		_ = cmd.Wait()
		t.Fatalf("failed to SIGKILL actual CAS child PID: %v", err)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || ctx.Err() != nil {
		t.Fatalf("expected operator SIGKILL, not clean/timeout exit: %v %v", err, ctx.Err())
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("child was not killed by SIGKILL: %v", status)
	}

	// A second independent OS process has died. Re-open the protected
	// signer from scratch; the durable reservation must still be there.
	restarted, err := OpenExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatalf("SIGKILL lost original on-disk WAL: %v", err)
	}
	defer restarted.Close()
	entry, err := restarted.Load(context.Background(), original.publicKey)
	if err != nil || entry.Revision != 2 || !entry.State.HasPrevote ||
		entry.State.LastPrevoteTarget != c10.Proposal.Target {
		t.Fatalf("SIGKILL rolled back fsync'd original PREVOTE reservation: %v", err)
	}
	signer, err := NewExperimentalVerifiedCandidateSigner(
		f.validatorA[0], restarted, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignVerifiedPrevote(context.Background(), c10); !errors.Is(err, ErrExperimentalProposalAdmission) {
		t.Fatalf("crash-restarted original ML-DSA key duplicated spent PREVOTE: %v", err)
	}
}

func TestV3LocalWALRefusesPinSwapTruncationSymlinksAndReset(t *testing.T) {
	f, _, s, c10, _, p10, p11 := testVerifiedCandidateFixture(t)
	pins := testLocalWALPins(p10, p11)
	genesis, err := NewExperimentalSigningJournalGenesis(s.publicKey, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// GitHub's test TempDir may inherit 0755; the WAL never silently
	// relaxes its 0700 owner-only directory requirement.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalWAL(dir, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("missing file was silently reprovisioned: %v", err)
	}
	wal, err := ProvisionExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	wrong := testLocalWALPins(p10, p11)
	pin := wrong[10]
	pin.TipStateRoot[0] ^= 1
	wrong[10] = pin
	if _, err := OpenExperimentalLocalWAL(dir, genesis, wrong); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("operator pins silently replaced on restart: %v", err)
	}
	badDir := t.TempDir()
	if err := os.Chmod(badDir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ProvisionExperimentalLocalWAL(badDir, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("world-readable signing directory accepted: %v", err)
	}
	dirLink := filepath.Join(t.TempDir(), "signer-dir-link")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalWAL(dirLink, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("signer directory symlink accepted: %v", err)
	}
	realFile := filepath.Join(dir, experimentalLocalWALName)
	if err := os.Chmod(realFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalWAL(dir, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("world-readable WAL file accepted: %v", err)
	}
	if err := os.Chmod(realFile, 0600); err != nil {
		t.Fatal(err)
	}
	wal, err = OpenExperimentalLocalWAL(dir, genesis, pins)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewExperimentalVerifiedCandidateSigner(f.validatorA[0], wal, f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignVerifiedPrevote(context.Background(), c10); err != nil {
		t.Fatal(err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	fh, err := os.OpenFile(realFile, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.Write([]byte{0xaa}); err != nil {
		t.Fatal(err)
	}
	if err := fh.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExperimentalLocalWAL(dir, genesis, pins); !errors.Is(err, ErrExperimentalLocalWAL) {
		t.Fatalf("partial crash-tail WAL incorrectly repaired or accepted: %v", err)
	}
	// Restoring a historical VM image remains UNDETECTABLE using local WAL
	// alone. Do not make a misleading positive anti-snapshot assertion.
}
