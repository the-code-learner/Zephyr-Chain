package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// This test runs four distinct REAL OS signer processes, each holding only
// its own ephemeral ML-DSA-65 private key. Every voting/round-advance RPC
// passes fresh TLS1.3 X25519MLKEM768 and mutually exporter-bound ML-DSA
// admission. All PIDs still share ONE GitHub host and ONE controller:
// this is not a WAN network, hardware custody, or mainnet finality.
func TestV3HybridFourPIDBatchTimeoutCatchupAndExecutedVote(t *testing.T) {
	var children [4]hybridQuorumProcess
	var roster [4]pqwire.Validator
	pids := make(map[int]bool, 4)
	keys := make(map[string]bool, 4)
	for i := range children {
		children[i] = startHybridVerifiedQuorumChild(t)
		c := children[i]
		if c.id.Production || pids[c.id.PID] || keys[string(c.id.PublicKey)] {
			t.Fatal("duplicate/production isolated ML-DSA validator identity")
		}
		pids[c.id.PID], keys[string(c.id.PublicKey)] = true, true
		roster[i] = pqwire.Validator{
			PublicKey: append([]byte(nil), c.id.PublicKey...), Power: 1,
		}
	}
	network := [32]byte{0x75, 0x33, 0x99}
	root, err := pqwire.RosterCommitment(network, 0, roster[:])
	if err != nil {
		t.Fatal(err)
	}
	users := make([]*mldsa.PrivateKey, 2)
	accounts := make([]pqwire.ExperimentalAccount, len(users))
	for i := range users {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		users[i] = key
		accounts[i] = pqwire.ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(), Balance: uint64(70 + 20*i),
		}
	}
	parentRoot, err := pqwire.ExperimentalAccountsRoot(network, accounts)
	if err != nil {
		t.Fatal(err)
	}
	// Source-only startup pins; they are NOT independently certified genesis.
	parent := pqwire.ExperimentalCheckpoint{
		Network: network, Height: 0, BlockHash: [32]byte{0x4a, 0x91},
		ActiveEpoch: 0, ActiveRosterRoot: root,
	}
	for _, child := range children {
		status, raw := hybridQuorumPost(t, child, "/verified/configure",
			hybridVerifiedConfig{Parent: parent, Accounts: accounts, Roster: roster[:]})
		var state hybridVerifiedStatus
		if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
			state.Height != 1 || state.Round != 0 || state.Revision != 1 ||
			state.ParentStateRoot != parentRoot || state.ActiveRosterRoot != root {
			t.Fatalf("child %d did not pin local parent and ledger: %d %q",
				child.id.PID, status, raw)
		}
	}

	// Three independently keyed signers progress 0->1->2->3 using actual
	// ML-DSA timeout QCs. The fourth remains at round ZERO the entire time.
	var qcs [][]byte
	for round := uint64(0); round < 3; round++ {
		target, err := pqwire.ExperimentalRoundTimeoutTarget(parent, parentRoot, round)
		if err != nil {
			t.Fatal(err)
		}
		votes := make([]pqwire.Evidence, 0, 3)
		for _, child := range children[:3] {
			status, raw := hybridQuorumPost(t, child, "/verified/timeout",
				hybridVerifiedTimeoutRequest{Round: round})
			if status != http.StatusOK {
				t.Fatalf("live PID %d refused round %d signing: %d", child.id.PID, round, status)
			}
			var reply signedReply
			if json.Unmarshal(raw, &reply) != nil {
				t.Fatal("malformed remote timeout signature packet")
			}
			e, err := pqwire.ParseBinary(reply.Evidence)
			if err != nil || e.Purpose != pqwire.PurposeRoundTimeout ||
				e.Network != network || e.Round != round || e.Height != 1 ||
				e.Target != target || !bytes.Equal(e.PublicKey, child.id.PublicKey) ||
				e.VerifyCryptographic(network, 0, pqwire.PurposeRoundTimeout) != nil {
				t.Fatalf("real remote ML-DSA timeout signature not pinned: %v", err)
			}
			votes = append(votes, e)
		}
		if _, err := pqwire.BuildExperimentalRoundTimeoutCertificate(
			parent, parentRoot, round, roster[:], votes[:2],
		); err == nil {
			t.Fatal("2/4 remote timeout signatures passed weighted quorum")
		}
		qc, err := pqwire.BuildExperimentalRoundTimeoutCertificate(
			parent, parentRoot, round, roster[:], votes,
		)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := qc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		qcs = append(qcs, raw)
		for _, child := range children[:3] {
			status, raw := hybridQuorumPost(t, child, "/verified/enter-round",
				hybridVerifiedEnterRoundRequest{TimeoutQC: qcs[len(qcs)-1]})
			var state hybridVerifiedStatus
			if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
				state.Round != round+1 || state.Height != 1 {
				t.Fatalf("live signer %d refused verified timeout H1/R%d: %d %q",
					child.id.PID, round, status, raw)
			}
		}
	}
	lagger := children[3]
	batch := func(from, to uint64, proofs [][]byte) (int, hybridVerifiedStatus) {
		t.Helper()
		status, raw := hybridQuorumPost(t, lagger,
			"/verified/enter-round-batch",
			hybridVerifiedEnterRoundBatchRequest{
				FromRound: from, ToRound: to, TimeoutQCs: proofs,
			})
		var state hybridVerifiedStatus
		if status == http.StatusOK && json.Unmarshal(raw, &state) != nil {
			t.Fatal("successful round catchup did not return valid status")
		}
		return status, state
	}
	cloneQC := func() [][]byte {
		out := make([][]byte, len(qcs))
		for i := range qcs {
			out[i] = append([]byte(nil), qcs[i]...)
		}
		return out
	}
	if status, _ := hybridQuorumPost(t, lagger, "/verified/timeout",
		hybridVerifiedTimeoutRequest{Round: 2}); status == http.StatusOK {
		t.Fatal("lagging signer signed timeout beyond its local round floor")
	}
	cases := []struct {
		name  string
		from  uint64
		to    uint64
		proof [][]byte
	}{
		{"missing middle QC", 0, 3, [][]byte{qcs[0], qcs[2]}},
		{"wrong starting highwater", 1, 4, cloneQC()},
		{"replay starting in future", 2, 5, cloneQC()},
		{"wrong ending span", 0, 4, cloneQC()},
		{"zero-length transition", 0, 0, nil},
	}
	duplicate := cloneQC()
	duplicate[1] = append([]byte(nil), duplicate[0]...)
	cases = append(cases, struct {
		name  string
		from  uint64
		to    uint64
		proof [][]byte
	}{"duplicate genuine QC", 0, 3, duplicate})
	reordered := cloneQC()
	reordered[0], reordered[2] = reordered[2], reordered[0]
	cases = append(cases, struct {
		name  string
		from  uint64
		to    uint64
		proof [][]byte
	}{"reordered genuine QCs", 0, 3, reordered})
	tampered := cloneQC()
	tampered[1][60] ^= 0x80 // ZTC3 authenticated timeout target
	cases = append(cases, struct {
		name  string
		from  uint64
		to    uint64
		proof [][]byte
	}{"tampered signed parent target", 0, 3, tampered})
	underQC, err := pqwire.ParseExperimentalRoundTimeoutCertificate(qcs[1])
	if err != nil {
		t.Fatal(err)
	}
	underQC.Signers = underQC.Signers[:2]
	underBytes, err := underQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	under := cloneQC()
	under[1] = underBytes
	cases = append(cases, struct {
		name  string
		from  uint64
		to    uint64
		proof [][]byte
	}{"genuine only 2/4", 0, 3, under})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, _ := batch(tc.from, tc.to, tc.proof); status == http.StatusOK {
				t.Fatal("incomplete or forged real remote timeout sequence advanced signer")
			}
			status, raw := hybridQuorumPost(t, lagger, "/verified/status", struct{}{})
			var state hybridVerifiedStatus
			if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
				state.Round != 0 || state.Height != 1 || state.Revision != 1 {
				t.Fatal("rejected batch partially mutated one-pid signer round highwater")
			}
		})
	}
	status, resumed := batch(0, 3, cloneQC())
	if status != http.StatusOK || resumed.Production || resumed.Height != 1 ||
		resumed.Round != 3 || resumed.Revision != 1 ||
		resumed.ParentBlockHash != parent.BlockHash ||
		resumed.ParentStateRoot != parentRoot ||
		resumed.ActiveRosterRoot != root {
		t.Fatalf("valid exact three-round ML-DSA batch was not atomic: %d %+v", status, resumed)
	}
	if status, _ := batch(0, 3, cloneQC()); status == http.StatusOK {
		t.Fatal("replayed cross-session batch advanced signer twice")
	}
	if status, _ := hybridQuorumPost(t, lagger, "/verified/timeout",
		hybridVerifiedTimeoutRequest{Round: 0}); status == http.StatusOK {
		t.Fatal("old-round signer intent reactivated after authenticated catchup")
	}

	// The recovered original PID can now join actual *conditional* signed
	// PREVOTE and PRECOMMIT at the new round. No coordinator-forged votes.
	transfers := make([]pqwire.ExperimentalTransfer, 1)
	transfers[0], err = pqwire.SignExperimentalTransfer(
		users[0], network, 0, 1, 1, 6, users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, stateRoot, err := pqwire.ExecuteExperimentalTransfers(
		network, 0, 1, accounts, transfers,
	)
	if err != nil {
		t.Fatal(err)
	}
	bodyRoot, err := pqwire.ExperimentalTransfersRoot(network, 0, 1, transfers)
	if err != nil {
		t.Fatal(err)
	}
	header := pqwire.ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 1, ParentHash: parent.BlockHash,
		RosterRoot: root, StateRoot: stateRoot, TransfersRoot: bodyRoot,
	}
	expectedProposer, err := pqwire.ExperimentalScheduledProposer(
		network, 0, 1, 3, root, roster[:],
	)
	if err != nil {
		t.Fatal(err)
	}
	var proposer *hybridQuorumProcess
	for i := range children {
		if bytes.Equal(children[i].id.PublicKey, expectedProposer) {
			proposer = &children[i]
			break
		}
	}
	if proposer == nil {
		t.Fatal("no real scheduled proposer in verified experimental roster")
	}
	candidate := hybridVerifiedObtainProposal(
		t, *proposer, 3, parent, parentRoot, accounts, roster[:], header, transfers,
	)
	phase := hybridVerifiedGatherQuorums(t, children[:3], roster[:], candidate)
	if err := pqwire.VerifyPinnedExperimentalTwoPhaseCommit(
		phase, header, root, roster[:],
	); err != nil {
		t.Fatal(err)
	}
	// Unlike an offline certificate, this fourth original process was
	// barred from round 3 until it verified the complete timeout chain.
	status, raw := hybridQuorumPost(t, lagger, "/verified/prevote",
		hybridVerifiedPhaseRequest{Candidate: candidate})
	if status != http.StatusOK {
		t.Fatalf("batch-recovered signer refused executed PREVOTE: %d %q", status, raw)
	}
	var reply signedReply
	if json.Unmarshal(raw, &reply) != nil {
		t.Fatal("malformed recovered PREVOTE response")
	}
	lateVote, err := pqwire.ParseBinary(reply.Evidence)
	if err != nil || lateVote.VerifyCryptographic(network, 0, pqwire.PurposePrevote) != nil ||
		!bytes.Equal(lateVote.PublicKey, lagger.id.PublicKey) || lateVote.Round != 3 {
		t.Fatalf("wrong key or phase after recovered round: %v", err)
	}
	preQC, err := phase.PrevoteQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	status, raw = hybridQuorumPost(t, lagger, "/verified/precommit",
		hybridVerifiedPhaseRequest{Candidate: candidate, PrevoteQC: preQC})
	if status != http.StatusOK || json.Unmarshal(raw, &reply) != nil {
		t.Fatalf("recovered process refused authentic 3/4 prevote polka: %d", status)
	}
	lateCommit, err := pqwire.ParseBinary(reply.Evidence)
	if err != nil || lateCommit.VerifyCryptographic(network, 0, pqwire.PurposePrecommit) != nil ||
		!bytes.Equal(lateCommit.PublicKey, lagger.id.PublicKey) || lateCommit.Round != 3 {
		t.Fatalf("wrong key or PRECOMMIT after real verified PREVOTE QC: %v", err)
	}
	tip, _ := hybridVerifiedTip(t, parent, header)
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		parent, parentRoot, accounts, roster[:],
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{{
			Header: header, Transfers: transfers, Phases: phase,
		}}, tip, stateRoot,
	); err != nil {
		t.Fatalf("rejoined signer plus 3/4 real executed phase QC invalid: %v", err)
	}
	t.Log("V3 LOCAL ONLY: four distinct hybrid-TLS/ML-DSA PIDs, 3/4 signed timeouts at R0,R1,R2, original fourth catches up atomically R0->R3, verifies actual executed H1 and conditionally signs PREVOTE/PRECOMMIT; no WAN, remote custody or mainnet")
}
