//go:build linux

package pqwire

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestV3OnlyCompactWalletStoreRestartChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_COMPACT_STORE_TEST_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(os.Getenv("ZEPHYR_COMPACT_STORE_TEST_FLOOR"))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := parseCompactWalletRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadExperimentalCompactWalletStore(dir, expected); err != nil || got != expected {
		t.Fatal("restart did not recover exact separately supplied floor")
	}
}

func TestV3OnlyCompactWalletStoreConcurrentCASAndRestore(t *testing.T) {
	f := testV3OnlyChain(t)
	key := f.walletKeys[0].PublicKey().Bytes()
	derive := func(x testV3OnlyChainFixture) (ExperimentalCompactCheckpoint, ExperimentalCompactAccountProof, ExperimentalCompactCheckpointCertificate) {
		t.Helper()
		d, path, err := DerivePinnedExperimentalV3OnlyCompactAccount(
			x.genesis.cert, x.genesis.pin, x.genesis.council, x.rosterA,
			x.accounts, x.proposed, x.tip, x.tipStateRoot, key,
		)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := d.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		cert := ExperimentalCompactCheckpointCertificate{DescriptorCommitment: digest}
		for i := 0; i < 3; i++ {
			a, err := SignPinnedExperimentalCompactCheckpointApproval(
				x.genesis.authorities[i], uint16(i), x.genesis.cert, x.genesis.pin,
				x.genesis.council, x.rosterA, x.accounts, x.proposed, x.tip, x.tipStateRoot, d,
			)
			if err != nil {
				t.Fatal(err)
			}
			cert.Approvals = append(cert.Approvals, a)
		}
		return d, path, cert
	}
	old, oldPath, oldCert := derive(f)
	accounts, err := verifiedExperimentalV3OnlyAccounts(
		f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
		f.accounts, f.proposed, f.tip, f.tipStateRoot,
	)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := testSignNextWalletTransfer(f, f.walletKeys[0], f.walletKeys[2].PublicKey().Bytes(), 13)
	if err != nil {
		t.Fatal(err)
	}
	signed, tip, _, root := testMakeExecutedBlock(
		t, f.tip, f.rosterB, f.validatorB, accounts, []ExperimentalTransfer{tx}, nil,
	)
	h := signed.Signed.Header
	f.proposed = append(f.proposed, ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{
			Header: h, Transfers: signed.Transfers,
			Phases: testTwoPhaseProof(t, h, f.rosterB, f.validatorB, 2),
		},
		Proposal: testSignScheduledV3Proposal(t, h, f.rosterB, f.validatorB, 2),
	})
	f.tip, f.tipStateRoot = tip, root
	next, path, nextCert := derive(f)
	link := ExperimentalCompactContinuityCertificate{
		PreviousCommitment: oldCert.DescriptorCommitment, NextCommitment: nextCert.DescriptorCommitment,
	}
	for i := 0; i < 3; i++ {
		a, err := SignPinnedExperimentalCompactContinuityApproval(
			f.genesis.authorities[i], uint16(i), f.genesis.cert, f.genesis.pin, f.genesis.council,
			f.rosterA, f.accounts, f.proposed, old, next, link.PreviousCommitment, link.NextCommitment,
		)
		if err != nil {
			t.Fatal(err)
		}
		link.Approvals = append(link.Approvals, a)
	}
	floor, err := NewExperimentalCompactWalletRecord(f.genesis.pin, key, old, link.PreviousCommitment)
	if err != nil {
		t.Fatal(err)
	}
	// Native Go receipt is created only after complete certified compact
	// continuity and account verification. The optional public test fixture
	// is consumed by the separate native WebCrypto/SQLite workflow step.
	verifier, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	verifierPin := sha256.Sum256(verifier.PublicKey().Bytes())
	now := uint64(time.Now().Unix())
	sign := func(pin [32]byte, p ExperimentalCompactAccountProof) (ExperimentalCompactWalletCASReceipt, error) {
		return SignPinnedExperimentalCompactWalletCASReceipt(
			verifier, pin, now, now+240, floor, link.NextCommitment, f.genesis.pin, f.genesis.council, key,
			old, next, oldCert, nextCert, link, p,
		)
	}
	receipt, err := sign(verifierPin, path)
	if err != nil || receipt.OldHex != hex.EncodeToString(compactWalletRecordBytes(floor)) {
		t.Fatal("valid certified transition did not produce remote receipt")
	}
	nextRecord, err := nextCompactWalletRecord(floor, next, link.NextCommitment)
	if err != nil || receipt.NextHex != hex.EncodeToString(compactWalletRecordBytes(nextRecord)) {
		t.Fatal("remote receipt does not bind exact next record")
	}
	badRemotePath := path
	badRemotePath.Nonce++
	if r, err := sign(verifierPin, badRemotePath); err == nil || r != (ExperimentalCompactWalletCASReceipt{}) {
		t.Fatal("invalid proof yielded remote authorization")
	}
	if r, err := sign([32]byte{1}, path); err == nil || r != (ExperimentalCompactWalletCASReceipt{}) {
		t.Fatal("foreign verifier pin accepted")
	}
	if name := os.Getenv("ZEPHYR_COMPACT_WALLET_GO_INTEROP_FILE"); name != "" {
		publicFixture := struct {
			Receipt ExperimentalCompactWalletCASReceipt `json:"receipt"`
			Pin     string                              `json:"verifierSHA256"`
		}{receipt, hex.EncodeToString(verifierPin[:])}
		raw, err := json.Marshal(publicFixture)
		if err != nil || os.WriteFile(name, raw, 0o600) != nil {
			t.Fatal("cannot export disposable public interop fixture")
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	provision := func() error {
		return ProvisionExperimentalCompactWalletStore(dir, floor, f.genesis.pin, f.genesis.council, key, old, oldCert, oldPath)
	}
	if _, err := ReadExperimentalCompactWalletStore(dir, floor); err == nil {
		t.Fatal("missing record silently initialized")
	}
	if err := provision(); err != nil {
		t.Fatal(err)
	}
	if err := provision(); err == nil {
		t.Fatal("duplicate provisioning accepted")
	}
	state := filepath.Join(dir, compactWalletStateName)
	saved, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	advance := func(p ExperimentalCompactAccountProof) (ExperimentalCompactWalletRecord, ExperimentalVerifiedAccount, error) {
		return AdvanceExperimentalCompactWalletStore(
			dir, floor, link.NextCommitment, f.genesis.pin, f.genesis.council, key,
			old, next, oldCert, nextCert, link, p,
		)
	}
	bad := path
	bad.Nonce++
	if r, a, err := advance(bad); err == nil || r != (ExperimentalCompactWalletRecord{}) || a != (ExperimentalVerifiedAccount{}) {
		t.Fatal("invalid proof released state")
	}
	if got, err := ReadExperimentalCompactWalletStore(dir, floor); err != nil || got != floor {
		t.Fatal("invalid proof modified floor")
	}
	const workers = 8
	type result struct {
		record  ExperimentalCompactWalletRecord
		account ExperimentalVerifiedAccount
		err     error
	}
	results := make(chan result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, a, err := advance(path)
			results <- result{r, a, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	var confirmed ExperimentalCompactWalletRecord
	for r := range results {
		if r.err == nil {
			winners++
			confirmed = r.record
			if r.account != (ExperimentalVerifiedAccount{Exists: true, Balance: 80, Nonce: 2}) {
				t.Fatal("incorrect durable readback")
			}
		} else if r.record != (ExperimentalCompactWalletRecord{}) || r.account != (ExperimentalVerifiedAccount{}) {
			t.Fatal("losing writer released state")
		}
	}
	if winners != 1 || confirmed.Revision != 2 || confirmed.Height != 3 || confirmed.PreviousDigest != floor.Digest {
		t.Fatal("exactly one CAS must win")
	}
	if _, err := ReadExperimentalCompactWalletStore(dir, floor); err == nil {
		t.Fatal("old external floor accepted as current")
	}
	// Real separate process reads the synced record using a separately
	// supplied fixture floor file. This is not a power-loss simulation.
	floorFile := filepath.Join(t.TempDir(), "independent-floor.zcw3")
	if err := os.WriteFile(floorFile, append(confirmed.payload(), confirmed.Digest[:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestV3OnlyCompactWalletStoreRestartChild$")
	cmd.Env = append(os.Environ(), "ZEPHYR_COMPACT_STORE_TEST_DIR="+dir, "ZEPHYR_COMPACT_STORE_TEST_FLOOR="+floorFile)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("separate process recovery failed: %v %s", err, output)
	}
	// Restore old bytes, retaining the independently supplied new floor.
	if err := os.WriteFile(state, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := ReadExperimentalCompactWalletStore(dir, confirmed); err == nil || r != (ExperimentalCompactWalletRecord{}) {
		t.Fatal("restored old disk record accepted against new floor")
	}
	if err := provision(); err == nil {
		t.Fatal("restored record permitted reset")
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(floorFile, state); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadExperimentalCompactWalletStore(dir, confirmed); err == nil {
		t.Fatal("symlinked state accepted")
	}
}
