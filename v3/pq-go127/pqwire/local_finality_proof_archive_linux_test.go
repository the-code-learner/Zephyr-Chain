//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type testFinalArchiveInput struct {
	Pin    ExperimentalGenesisPin
	Proofs []ExperimentalFinalityProof
}

func TestV3FinalityArchiveWriterChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_FINAL_ARCHIVE_TEST_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	var input testFinalArchiveInput
	if json.NewDecoder(os.Stdin).Decode(&input) != nil || len(input.Proofs) != 2 {
		t.Fatal("public fixture")
	}
	for _, proof := range input.Proofs {
		if RetainExperimentalLocalFinalityProof(dir, input.Pin, proof) != nil {
			t.Fatal("retain finality proof")
		}
	}
	if json.NewEncoder(os.Stdout).Encode(os.Getpid()) != nil {
		t.Fatal("durable publication readiness")
	}
	// Parent retains stdin until a genuine SIGKILL.
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestV3FinalityArchiveReaderChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_FINAL_ARCHIVE_TEST_READ_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	var input struct {
		Pin  ExperimentalGenesisPin
		Tips []ExperimentalCheckpoint
	}
	if json.NewDecoder(os.Stdin).Decode(&input) != nil || len(input.Tips) != 2 {
		t.Fatal("public read pins")
	}
	var proofs []ExperimentalFinalityProof
	for _, tip := range input.Tips {
		proof, err := ReadExperimentalLocalFinalityProof(dir, input.Pin, tip)
		if err != nil {
			t.Fatal(err)
		}
		proofs = append(proofs, proof)
	}
	if json.NewEncoder(os.Stdout).Encode(testFinalArchiveInput{Pin: input.Pin, Proofs: proofs}) != nil {
		t.Fatal("verified readback")
	}
}

func TestV3FinalityArchiveSurvivesProcessDeath(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	parent, _, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	history := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	accounts := f.accounts
	input := testFinalArchiveInput{Pin: g.pin}
	for height := uint64(1); height <= 2; height++ {
		tx, err := SignExperimentalTransfer(f.walletKeys[0], g.network, 0, height, height, 1, f.walletKeys[1].PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		block, tip, nextAccounts, root := testMakeExecutedBlock(t, parent, f.rosterA, f.validatorA, accounts, []ExperimentalTransfer{tx}, nil)
		// The phase-only fixture has its own genuine round-two QCs.
		// Use genuine proposal evidence for the same scheduled round.
		candidate := testSignScheduledV3Proposal(t, block.Signed.Header, f.rosterA, f.validatorA, 2)
		// Construct fresh phase certificates for the ordinary block.
		target, err := block.Signed.Header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		build := func(p Purpose) ExperimentalPhaseCertificate {
			t.Helper()
			var votes []Evidence
			for i := 0; i < 3; i++ {
				vote, err := SignExperimental(f.validatorA[i], p, g.network, 0, height, 2, target)
				if err != nil {
					t.Fatal(err)
				}
				votes = append(votes, vote)
			}
			q, err := BuildExperimentalPhaseCertificate(p, g.network, 0, height, 2, target, parent.ActiveRosterRoot, f.rosterA, votes)
			if err != nil {
				t.Fatal(err)
			}
			return q
		}
		history.Blocks = append(history.Blocks, ExperimentalV3OnlyProposedBlock{
			Executed: ExperimentalPhaseOnlyExecutedBlock{Header: block.Signed.Header, Transfers: block.Transfers,
				Phases: ExperimentalTwoPhaseCommit{PrevoteQC: build(PurposePrevote), PrecommitQC: build(PurposePrecommit)}},
			Proposal: candidate,
		})
		proof := ExperimentalFinalityProof{History: history, Tip: tip, Root: root}
		proof.History.Blocks = cloneV3OnlyProposed(history.Blocks)
		if verifyExperimentalFinalityProof(g.pin, proof) != nil {
			t.Fatal("invalid fixture")
		}
		input.Proofs = append(input.Proofs, proof)
		parent, accounts = tip, nextAccounts
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	writer := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3FinalityArchiveWriterChild$")
	writer.Env = append(os.Environ(), "ZEPHYR_FINAL_ARCHIVE_TEST_DIR="+dir)
	in, err := writer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := writer.StdoutPipe()
	if err != nil || writer.Start() != nil {
		t.Fatal("writer startup", err)
	}
	defer func() {
		_ = writer.Process.Kill()
		_ = writer.Wait()
	}()
	if json.NewEncoder(in).Encode(input) != nil {
		t.Fatal("write public fixture")
	}
	var pid int
	if err := json.NewDecoder(out).Decode(&pid); err != nil || pid != writer.Process.Pid || pid == os.Getpid() {
		remaining, _ := io.ReadAll(out)
		t.Fatal("writer readiness", err, string(remaining))
	}
	if writer.Process.Kill() != nil {
		t.Fatal("kill writer")
	}
	err = writer.Wait()
	status, ok := writer.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("writer not SIGKILLed", err)
	}
	reader := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3FinalityArchiveReaderChild$")
	reader.Env = append(os.Environ(), "ZEPHYR_FINAL_ARCHIVE_TEST_READ_DIR="+dir)
	pins := struct {
		Pin  ExperimentalGenesisPin
		Tips []ExperimentalCheckpoint
	}{g.pin, []ExperimentalCheckpoint{input.Proofs[0].Tip, input.Proofs[1].Tip}}
	raw, err := json.Marshal(pins)
	if err != nil {
		t.Fatal(err)
	}
	reader.Stdin = bytes.NewReader(raw)
	// The Go test runner may print PASS after the JSON response.
	output, err := reader.Output()
	if err != nil {
		t.Fatal("fresh reader", err)
	}
	var recovered testFinalArchiveInput
	if json.NewDecoder(bytes.NewReader(output)).Decode(&recovered) != nil || len(recovered.Proofs) != 2 {
		t.Fatal("fresh reader output")
	}
	want, _ := json.Marshal(input)
	got, _ := json.Marshal(recovered)
	if !bytes.Equal(want, got) {
		t.Fatal("archive changed proofs")
	}
	// The second height must store only one new block, not a second
	// genesis or a copy of the preceding block.
	genesis := input.Proofs[0].History
	genesis.Blocks = nil
	genesisWire, _ := json.Marshal(genesis)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		t.Fatal("expected genesis, two blocks and stable lock only", err)
	}
	storedGenesis, err := os.ReadFile(filepath.Join(dir, experimentalFinalityGenesisFile))
	if err != nil || !bytes.Equal(storedGenesis, genesisWire) {
		t.Fatal("genesis stored more than once or modified", err)
	}
	for i, proof := range input.Proofs {
		want, _ := json.Marshal(proof.History.Blocks[i])
		stored, err := os.ReadFile(experimentalFinalityProofPath(dir, proof.Tip.Height))
		if err != nil || !bytes.Equal(stored, want) {
			t.Fatal("nonincremental block record", i, err)
		}
	}
	// A proposer whose first publication is H2 can bootstrap the
	// exact verified prefix, without requiring the H1 proposer.
	bootstrap := t.TempDir()
	if os.Chmod(bootstrap, 0o700) != nil || RetainExperimentalLocalFinalityProof(bootstrap, g.pin, input.Proofs[1]) != nil {
		t.Fatal("verified prefix bootstrap")
	}
	if _, err := ReadExperimentalLocalFinalityProof(bootstrap, g.pin, input.Proofs[0].Tip); err != nil {
		t.Fatal("bootstrapped first height unavailable", err)
	}
	first := input.Proofs[0]
	wrong := first.Tip
	wrong.BlockHash[0] ^= 1
	if _, err := ReadExperimentalLocalFinalityProof(dir, g.pin, wrong); err == nil {
		t.Fatal("wrong checkpoint accepted")
	}
	wrongPin := g.pin
	wrongPin.ReleaseDigest[0] ^= 1
	if _, err := ReadExperimentalLocalFinalityProof(dir, wrongPin, first.Tip); err == nil {
		t.Fatal("wrong genesis pin accepted")
	}
	if RetainExperimentalLocalFinalityProof(dir, g.pin, first) == nil {
		t.Fatal("existing height overwritten")
	}
	corrupt := first
	corrupt.History.Blocks = cloneV3OnlyProposed(first.History.Blocks)
	corrupt.History.Blocks[0].Executed.Phases.PrecommitQC.Signers[0].Signature[0] ^= 1
	encoded, err := json.Marshal(corrupt.History.Blocks[0])
	if err != nil || os.WriteFile(experimentalFinalityProofPath(dir, first.Tip.Height), encoded, 0o600) != nil {
		t.Fatal("corrupt fixture")
	}
	if _, err := ReadExperimentalLocalFinalityProof(dir, g.pin, first.Tip); err == nil {
		t.Fatal("corrupt QC accepted after reopen")
	}
	if _, err := ReadExperimentalLocalFinalityProof(dir, g.pin, input.Proofs[1].Tip); err == nil {
		t.Fatal("corrupt predecessor bypassed by H2")
	}
	// A missing predecessor must likewise fail closed, and a retain
	// request must not silently fill a hole before an existing block.
	if os.Remove(experimentalFinalityProofPath(bootstrap, 1)) != nil {
		t.Fatal("missing-prefix fixture")
	}
	if _, err := ReadExperimentalLocalFinalityProof(bootstrap, g.pin, input.Proofs[1].Tip); err == nil {
		t.Fatal("missing predecessor accepted")
	}
	if RetainExperimentalLocalFinalityProof(bootstrap, g.pin, input.Proofs[1]) == nil {
		t.Fatal("archive hole silently repaired")
	}
	legacy := t.TempDir()
	if os.Chmod(legacy, 0o700) != nil || os.WriteFile(filepath.Join(legacy, "final-00000000000000000001.json"), []byte("{}"), 0o600) != nil {
		t.Fatal("old format fixture")
	}
	if RetainExperimentalLocalFinalityProof(legacy, g.pin, first) == nil {
		t.Fatal("old snapshot format implicitly migrated")
	}
	t.Log("ZFP3_INCREMENTAL_ARCHIVE_SIGKILL_PREFIX_INTEGRITY_PASS")
}
