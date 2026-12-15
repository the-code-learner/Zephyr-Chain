//go:build linux

package pqwire

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type testHybridQuorumFloor struct {
	runtime *ExperimentalStrictValidatorRuntime
	store   *ExperimentalHybridAnchoredFloorStore
	disk    *ExperimentalLocalAnchoredFloorStore
	pid     int
}

func startTestHybridQuorumFloor(t *testing.T, ctx context.Context, key *mldsa.PrivateKey, r ExperimentalAnchoredValidatorRecord, h ExperimentalValidatorHistory, pending bool) testHybridQuorumFloor {
	t.Helper()
	dir, floorDir := t.TempDir(), t.TempDir()
	if os.Chmod(dir, 0o700) != nil || os.Chmod(floorDir, 0o700) != nil ||
		ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, r, h, pending) != nil {
		t.Fatal("floor enrollment")
	}
	var err error
	if pending {
		err = ProvisionExperimentalPendingAnchoredValidator(dir, r, h)
	} else {
		err = ProvisionExperimentalAnchoredValidator(dir, r, h)
	}
	if err != nil {
		t.Fatal(err)
	}
	client, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(t.TempDir(), "public-pin")
	if os.WriteFile(pinPath, raw, 0o600) != nil {
		t.Fatal("public pin")
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3HybridFloorLostAckChild$")
	child.Env = append(os.Environ(), "ZEPHYR_HYBRID_FLOOR_DIR="+floorDir, "ZEPHYR_HYBRID_FLOOR_PIN="+pinPath,
		"ZEPHYR_HYBRID_FLOOR_CLIENT="+base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()), "ZEPHYR_HYBRID_FLOOR_NORMAL=1")
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	var ready testHybridFloorProcessReady
	if err := json.NewDecoder(out).Decode(&ready); err != nil || ready.PID != child.Process.Pid || ready.PID == os.Getpid() {
		t.Fatal("separate floor process readiness", err)
	}
	cert, err := x509.ParseCertificate(ready.Cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	store, err := NewExperimentalHybridAnchoredFloorStore(ready.Addr, "localhost", roots, r.GenesisPin, r.Journal.ValidatorPublicKey, client, ready.Key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	return testHybridQuorumFloor{runtime: v, store: store, disk: NewExperimentalLocalAnchoredFloorStore(floorDir), pid: ready.PID}
}

// Actual two-phase certificates come only from the strict runtime's
// authenticated TCP floor-backed signatures, never the fixture QCs.
// Five different child PIDs own the floor services; the coordinator
// still owns the five disposable validator keys in this lab.
func TestV3HybridFloorStrictRuntimeHandoverQuorums(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	roster := append([]Validator(nil), f.rosterB...)
	keys := append([]*mldsa.PrivateKey(nil), f.validatorB...)
	roster[2].PublicKey = f.validatorA[0].PublicKey().Bytes()
	keys[2] = f.validatorA[0]
	start, startRoot, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _ := testSignedTransition(t, g.network, 0, 2, f.rosterA, f.validatorA, roster, []int{0, 1, 2})
	signed, tip, accounts, root := testMakeExecutedBlock(t, start, f.rosterA, f.validatorA, f.accounts, f.proposed[0].Executed.Transfers, &tr)
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	c := ExperimentalUncommittedV3Proposal{Header: signed.Signed.Header, Transfers: signed.Transfers, Transition: &tr,
		Proposal: testSignScheduledV3Proposal(t, signed.Signed.Header, f.rosterA, f.validatorA, 2)}
	var old, next [3]testHybridQuorumFloor
	pids := make(map[int]bool)
	startNode := func(key *mldsa.PrivateKey, parent ExperimentalCheckpoint, stateRoot [32]byte, pending bool) testHybridQuorumFloor {
		t.Helper()
		r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, parent, stateRoot)
		if err != nil {
			t.Fatal(err)
		}
		node := startTestHybridQuorumFloor(t, ctx, key, r, h, pending)
		if pids[node.pid] {
			t.Fatal("reused floor service PID")
		}
		pids[node.pid] = true
		return node
	}
	for i := range old {
		old[i] = startNode(f.validatorA[i], start, startRoot, false)
	}
	build := func(phase Purpose, header ExperimentalBlockHeader, roster []Validator, votes []Evidence) ExperimentalPhaseCertificate {
		t.Helper()
		target, err := header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildExperimentalPhaseCertificate(phase, header.Network, header.Epoch, header.Height, 2, target, header.RosterRoot, roster, votes[:2]); err == nil {
			t.Fatal("two of four incorrectly formed quorum")
		}
		q, err := BuildExperimentalPhaseCertificate(phase, header.Network, header.Epoch, header.Height, 2, target, header.RosterRoot, roster, votes)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	phase := func(nodes [3]testHybridQuorumFloor, proposal ExperimentalUncommittedV3Proposal, purpose Purpose, qc *ExperimentalPhaseCertificate, mode ExperimentalAnchoredMode) []Evidence {
		t.Helper()
		votes := make([]Evidence, 0, len(nodes))
		for _, node := range nodes {
			r, e, err := node.runtime.VoteAdmitted(ctx, h, proposal, purpose, qc, mode)
			if err != nil || verifyAnchoredFloor(ctx, node.store, r) != nil || verifyAnchoredFloor(ctx, node.disk, r) != nil {
				t.Fatal("runtime vote without exact durable remote floor", err)
			}
			votes = append(votes, e)
		}
		return votes
	}
	pv := build(PurposePrevote, c.Header, f.rosterA, phase(old, c, PurposePrevote, nil, ExperimentalAnchoredHandover))
	pc := build(PurposePrecommit, c.Header, f.rosterA, phase(old, c, PurposePrecommit, &pv, ExperimentalAnchoredHandover))
	h.Blocks = []ExperimentalV3OnlyProposedBlock{{
		Executed: ExperimentalPhaseOnlyExecutedBlock{Header: c.Header, Transfers: c.Transfers, Transition: &tr,
			Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv, PrecommitQC: pc}},
		Proposal: c.Proposal,
	}}
	before, stopped := old[0].runtime.Snapshot()
	if stopped {
		t.Fatal("retained runtime stopped")
	}
	advanced, err := old[0].runtime.Advance(ctx, h, tip, root, ExperimentalAnchoredHandover)
	if err != nil || advanced.Journal.Revision != 4 || advanced.PreviousDigest != before.Digest ||
		verifyAnchoredFloor(ctx, old[0].store, advanced) != nil {
		t.Fatal("retained validator handover", err)
	}
	for i := 1; i < len(old); i++ {
		prior, _ := old[i].runtime.Snapshot()
		if r, err := old[i].runtime.Advance(ctx, h, tip, root, ExperimentalAnchoredHandover); err == nil || r.Journal.Revision != 0 ||
			verifyAnchoredFloor(ctx, old[i].store, prior) != nil {
			t.Fatal("removed identity advanced")
		}
	}
	next[2] = old[0]
	for i := 0; i < 2; i++ {
		next[i] = startNode(keys[i], tip, root, true)
	}
	second, tip2, _, root2 := testMakeExecutedBlock(t, tip, roster, keys, accounts, f.proposed[1].Executed.Transfers, nil)
	c2 := ExperimentalUncommittedV3Proposal{Header: second.Signed.Header, Transfers: second.Transfers,
		Proposal: testSignScheduledV3Proposal(t, second.Signed.Header, roster, keys, 2)}
	pv2 := build(PurposePrevote, c2.Header, roster, phase(next, c2, PurposePrevote, nil, ExperimentalAnchoredActivation))
	pc2 := build(PurposePrecommit, c2.Header, roster, phase(next, c2, PurposePrecommit, &pv2, ExperimentalAnchoredActivation))
	h.Blocks = append(h.Blocks, ExperimentalV3OnlyProposedBlock{
		Executed: ExperimentalPhaseOnlyExecutedBlock{Header: c2.Header, Transfers: c2.Transfers,
			Phases: ExperimentalTwoPhaseCommit{PrevoteQC: pv2, PrecommitQC: pc2}},
		Proposal: c2.Proposal,
	})
	if VerifyPinnedExperimentalV3OnlyChain(g.cert, g.pin, g.council, f.rosterA, f.accounts, h.Blocks, tip2, root2) != nil {
		t.Fatal("actual runtime quorum chain did not verify")
	}
	for i, node := range next {
		final, err := node.runtime.Advance(ctx, h, tip2, root2, ExperimentalAnchoredActivation)
		want := uint64(4)
		if i == 2 {
			want = 7
		}
		if err != nil || final.Journal.Revision != want || final.Journal.State.Height != 3 || final.Journal.State.Epoch != 1 ||
			verifyAnchoredFloor(ctx, node.store, final) != nil || verifyAnchoredFloor(ctx, node.disk, final) != nil {
			t.Fatal("H3 advancement", i, err)
		}
	}
	if len(pids) != 5 {
		t.Fatal("expected five separate floor service processes")
	}
	t.Log("ZSA3_FIVE_HYBRID_FLOORS_REAL_H1_H2_QUORUM_PASS")
}
