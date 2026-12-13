package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Real four OS processes, independently generated ML-DSA-65 private
// keys, TLS1.3/X25519MLKEM768 transport, exact peer-role FIPS204
// exporter admission, and two full executed heights H1 and H2.
// All processes share ONE ephemeral GitHub Actions runner. This is
// NOT an independently operated network or production BFT finality.
func TestV3FourHybridPIDsVerifyExecutedProposalAndFenceTwoHeights(t *testing.T) {
	runV3FourHybridPIDsVerifiedTwoHeights(t, nil)
}

// An optional Linux-only adversarial hook can interrupt the same genuine
// three surviving original ML-DSA PIDs after signed/executed proposal
// admission, and return already signed PREVOTEs to be reused in the real
// 3/4 QC when the exact original stopped process rejoins. Production is
// NOT authorized by this source-only research harness.
func runV3FourHybridPIDsVerifiedTwoHeights(
	t *testing.T,
	quorumLoss func(*testing.T, []hybridQuorumProcess, []pqwire.Validator,
		pqwire.ExperimentalProposedCandidate) []pqwire.Evidence,
) {
	var children [4]hybridQuorumProcess
	var roster [4]pqwire.Validator
	pids := make(map[int]bool)
	keys := make(map[string]bool)
	for i := range children {
		children[i] = startHybridVerifiedQuorumChild(t)
		c := children[i]
		if pids[c.id.PID] || keys[string(c.id.PublicKey)] || c.id.Production {
			t.Fatal("duplicate/production validator PID or FIPS204 identity")
		}
		pids[c.id.PID] = true
		keys[string(c.id.PublicKey)] = true
		roster[i] = pqwire.Validator{
			PublicKey: append([]byte(nil), c.id.PublicKey...), Power: 1,
		}
	}
	network, chain := [32]byte{0xc3, 0x11}, [32]byte{0xa4, 0x11}
	users := make([]*mldsa.PrivateKey, 2)
	accounts := make([]pqwire.ExperimentalAccount, 2)
	for i := range users {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		users[i] = key
		accounts[i] = pqwire.ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(), Balance: uint64(80 + i*20),
		}
	}
	authorities := make([]*mldsa.PrivateKey, 4)
	for i := range authorities {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		authorities[i] = key
	}
	sort.Slice(authorities, func(i, j int) bool {
		return bytes.Compare(authorities[i].PublicKey().Bytes(),
			authorities[j].PublicKey().Bytes()) < 0
	})
	council := make([][]byte, 4)
	for i, k := range authorities {
		council[i] = k.PublicKey().Bytes()
	}
	manifest, err := pqwire.NewExperimentalGenesisManifest(
		chain, network, [32]byte{0xd1}, [32]byte{0xd2},
		accounts, roster[:], council,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	pin := pqwire.ExperimentalGenesisPin{
		ChainID: chain, Network: network,
		ManifestCommitment:   digest,
		AuthorityCouncilRoot: manifest.AuthorityCouncilRoot,
		ReleaseDigest:        manifest.ReleaseDigest,
		ProtocolPolicyDigest: manifest.ProtocolPolicyDigest,
	}
	cert := pqwire.ExperimentalGenesisCertificate{Manifest: manifest}
	for i := 0; i < 3; i++ {
		approval, err := pqwire.SignExperimentalGenesisApproval(
			authorities[i], manifest, uint16(i),
		)
		if err != nil {
			t.Fatal(err)
		}
		cert.Approvals = append(cert.Approvals, approval)
	}
	parent, parentRoot, err := pqwire.VerifyPinnedExperimentalGenesis(
		cert, pin, council, roster[:], accounts,
	)
	if err != nil {
		t.Fatalf("real 3/4 FIPS204 lab genesis refused: %v", err)
	}

	config := hybridVerifiedConfig{
		Parent: parent, Accounts: accounts, Roster: roster[:],
	}
	for _, child := range children {
		status, raw := hybridQuorumPost(t, child, "/verified/configure", config)
		var proof hybridVerifiedStatus
		if status != http.StatusOK || json.Unmarshal(raw, &proof) != nil ||
			proof.Production || proof.Height != 1 || proof.Revision != 1 ||
			proof.ParentBlockHash != parent.BlockHash ||
			proof.ParentStateRoot != parentRoot ||
			proof.ActiveRosterRoot != parent.ActiveRosterRoot {
			t.Fatalf("child %d did not pin verified-only H0 lab genesis: %d %q",
				child.id.PID, status, raw)
		}
		// In verified-only mode, raw hash-only vote/configure paths
		// MUST NOT be dispatched even after real mutual TLS admission.
		if status, _ := hybridQuorumPost(t, child, "/prevote",
			phaseRequest{Round: 2, Target: [32]byte{0xff}}); status == http.StatusOK {
			t.Fatal("unverified raw-target PREVOTE endpoint exposed by child")
		}
		if status, _ := hybridQuorumPost(t, child, "/configure",
			signerConfig{Network: network, Height: 1, Roster: roster[:]}); status == http.StatusOK {
			t.Fatal("legacy configure could overwrite trusted V3 genesis pins")
		}
	}

	// Kill a genuine independent OS signer before the first block.
	// 3/4 can still certify both phases at H1 and H2.
	killed := children[3]
	if err := killed.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = killed.cmd.Wait()
	killed.cancel()
	if conn, err := net.DialTimeout(
		"tcp", killed.id.Addr, 200*time.Millisecond,
	); err == nil {
		conn.Close()
		t.Fatal("SIGKILLed validator still accepted TCP")
	}

	tx1, err := pqwire.SignExperimentalTransfer(
		users[0], network, 0, 1, 1, 9, users[1].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	nextAccounts, root1, err := pqwire.ExecuteExperimentalTransfers(
		network, 0, 1, accounts, []pqwire.ExperimentalTransfer{tx1},
	)
	if err != nil {
		t.Fatal(err)
	}
	body1, err := pqwire.ExperimentalTransfersRoot(
		network, 0, 1, []pqwire.ExperimentalTransfer{tx1},
	)
	if err != nil {
		t.Fatal(err)
	}
	h1 := pqwire.ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 1,
		ParentHash: parent.BlockHash, RosterRoot: parent.ActiveRosterRoot,
		StateRoot: root1, TransfersRoot: body1,
	}
	round1, proposer1 := hybridVerifiedAvailableProposer(
		t, network, 0, 1, roster[:], children[:3],
	)
	// No child may sign a later-round proposal/vote before obtaining
	// a genuine 3/4 FIPS204, parent-pinned ZTC3 timeout certificate.
	hybridVerifiedEnterRounds(t, children[:3], roster[:], parent, parentRoot, round1)
	candidate1 := hybridVerifiedObtainProposal(
		t, proposer1, round1, parent, parentRoot,
		accounts, roster[:], h1, []pqwire.ExperimentalTransfer{tx1},
	)

	// A valid scheduled proposer must NOT sign a falsely executed
	// state root, even if the request uses the real local pin.
	falseState := hybridVerifiedProposalRequest{
		Parent: parent, ParentStateRoot: parentRoot,
		Header: h1, Transfers: []pqwire.ExperimentalTransfer{tx1},
		Round: round1,
	}
	falseState.Header.StateRoot[0] ^= 0x55
	if status, _ := hybridQuorumPost(
		t, proposer1, "/verified/propose", falseState,
	); status == http.StatusOK {
		t.Fatal("proposer signed genuine ML-DSA header over false executed state")
	}
	// The phase authorizer must never trust the parent/root copied from
	// an untrusted request, nor a forged proposal signature.
	hostile := candidate1
	hostile.ParentStateRoot[0] ^= 1
	if status, _ := hybridQuorumPost(t, children[0],
		"/verified/prevote", hybridVerifiedPhaseRequest{Candidate: hostile}); status == http.StatusOK {
		t.Fatal("independent PID accepted attacker-provided parent root")
	}
	hostile = candidate1
	hostile.Proposal.Signature = append([]byte(nil), hostile.Proposal.Signature...)
	hostile.Proposal.Signature[0] ^= 0x40
	if status, _ := hybridQuorumPost(t, children[0],
		"/verified/prevote", hybridVerifiedPhaseRequest{Candidate: hostile}); status == http.StatusOK {
		t.Fatal("independent PID accepted forged scheduled proposer")
	}
	if status, _ := hybridQuorumPost(t, children[0],
		"/verified/precommit", hybridVerifiedPhaseRequest{Candidate: candidate1}); status == http.StatusOK {
		t.Fatal("verified signer accepted PRECOMMIT without genuine PREVOTE quorum")
	}

	var receivedBeforeRejoin []pqwire.Evidence
	if quorumLoss != nil {
		receivedBeforeRejoin = quorumLoss(t, children[:3], roster[:], candidate1)
	}
	phase1 := hybridVerifiedGatherQuorumsWithInitialPrevotes(
		t, children[:3], roster[:], candidate1, receivedBeforeRejoin,
	)
	tip1, target1 := hybridVerifiedTip(t, parent, h1)
	proof1 := pqwire.ExperimentalFencedHeightEvidence{
		Parent: parent, ParentStateRoot: parentRoot,
		ParentAccounts: accounts, ActiveRoster: roster[:],
		Block: pqwire.ExperimentalPhaseOnlyExecutedBlock{
			Header: h1, Transfers: []pqwire.ExperimentalTransfer{tx1},
			Phases: phase1,
		},
		Tip: tip1, TipStateRoot: root1,
	}
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		parent, parentRoot, accounts, roster[:],
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{proof1.Block},
		tip1, root1,
	); err != nil {
		t.Fatalf("three genuinely signed H1 phase QCs did not verify execution: %v", err)
	}
	// Child must refuse a single-phase or two-vote remote-height
	// advancement, independent of how the coordinator labels its tip.
	under := proof1
	under.Block.Phases.PrecommitQC.Signers = append(
		[]pqwire.IndexedVote(nil), phase1.PrecommitQC.Signers[:2]...,
	)
	if status, _ := hybridQuorumPost(t, children[0],
		"/verified/advance", hybridVerifiedAdvanceRequest{Proof: under}); status == http.StatusOK {
		t.Fatal("2/4 signed PRECOMMIT advanced child to H2")
	}
	hybridVerifiedAdvanceAll(t, children[:3], proof1, 2, 4)
	if status, _ := hybridQuorumPost(t, children[0],
		"/verified/prevote", hybridVerifiedPhaseRequest{Candidate: candidate1}); status == http.StatusOK {
		t.Fatal("stale signed H1 proposal escaped H2 journal height floor")
	}
	if status, _ := hybridQuorumPost(t, children[0],
		"/verified/configure", config); status == http.StatusOK {
		t.Fatal("replayed genesis configuration reset H2 signer and old locks")
	}

	// H2 is genuinely different: a distinct signed transfer changes
	// the executed state root; children independently retain H1 state.
	tx2, err := pqwire.SignExperimentalTransfer(
		users[1], network, 0, 2, 1, 3, users[0].PublicKey().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	accounts2, root2, err := pqwire.ExecuteExperimentalTransfers(
		network, 0, 2, nextAccounts, []pqwire.ExperimentalTransfer{tx2},
	)
	if err != nil {
		t.Fatal(err)
	}
	body2, err := pqwire.ExperimentalTransfersRoot(
		network, 0, 2, []pqwire.ExperimentalTransfer{tx2},
	)
	if err != nil {
		t.Fatal(err)
	}
	h2 := pqwire.ExperimentalBlockHeader{
		Network: network, Epoch: 0, Height: 2,
		ParentHash: target1, RosterRoot: parent.ActiveRosterRoot,
		StateRoot: root2, TransfersRoot: body2,
	}
	round2, proposer2 := hybridVerifiedAvailableProposer(
		t, network, 0, 2, roster[:], children[:3],
	)
	hybridVerifiedEnterRounds(t, children[:3], roster[:], tip1, root1, round2)
	candidate2 := hybridVerifiedObtainProposal(
		t, proposer2, round2, tip1, root1,
		nextAccounts, roster[:], h2, []pqwire.ExperimentalTransfer{tx2},
	)
	// H2 cannot pretend that the H0 account snapshot is still active,
	// even with a valid scheduled proposer signature.
	hostile2 := candidate2
	hostile2.ParentAccounts = accounts
	if status, _ := hybridQuorumPost(t, children[1],
		"/verified/prevote", hybridVerifiedPhaseRequest{Candidate: hostile2}); status == http.StatusOK {
		t.Fatal("child silently rolled back account state at H2")
	}
	phase2 := hybridVerifiedGatherQuorums(
		t, children[:3], roster[:], candidate2,
	)
	tip2, _ := hybridVerifiedTip(t, tip1, h2)
	proof2 := pqwire.ExperimentalFencedHeightEvidence{
		Parent: tip1, ParentStateRoot: root1,
		ParentAccounts: nextAccounts, ActiveRoster: roster[:],
		Block: pqwire.ExperimentalPhaseOnlyExecutedBlock{
			Header: h2, Transfers: []pqwire.ExperimentalTransfer{tx2},
			Phases: phase2,
		},
		Tip: tip2, TipStateRoot: root2,
	}
	if err := pqwire.VerifyPinnedExperimentalPhaseOnlyExecutedChain(
		parent, parentRoot, accounts, roster[:],
		[]pqwire.ExperimentalPhaseOnlyExecutedBlock{proof1.Block, proof2.Block},
		tip2, root2,
	); err != nil {
		t.Fatalf("complete H0->H2 ML-DSA executed ancestry did not verify: %v", err)
	}
	hybridVerifiedAdvanceAll(t, children[:3], proof2, 3, 7)
	for _, child := range children[:3] {
		status, raw := hybridQuorumPost(t, child,
			"/verified/status", struct{}{})
		var state hybridVerifiedStatus
		if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
			state.Production || state.Height != 3 || state.Revision != 7 ||
			state.ParentBlockHash != tip2.BlockHash ||
			state.ParentStateRoot != root2 {
			t.Fatalf("child %d reverted signed H1/H2 state: %d %q", child.id.PID, status, raw)
		}
		if status, _ := hybridQuorumPost(t, child,
			"/verified/advance", hybridVerifiedAdvanceRequest{Proof: proof1}); status == http.StatusOK {
			t.Fatal("old H1 signed commit replayed over H3")
		}
	}
	if accounts2[0].Balance != 74 || accounts2[1].Balance != 106 ||
		accounts2[0].Nonce != 1 || accounts2[1].Nonce != 1 {
		t.Fatalf("incorrect genuine two-height account state: %+v", accounts2)
	}
	t.Logf("V3 LOCAL TEST ONLY: 4 distinct PID private FIPS204 keys, H0 3/4 genesis, TLS1.3 hybrid ML-KEM+exporter-bound mutual ML-DSA, SIGKILL one, real scheduled proposal and signed transaction execution inside 3 PIDs, 3/4 PREVOTE/PRECOMMIT H1+H2, H3 journal revision 7, NO-GO")
}

func hybridVerifiedEnterRounds(
	t *testing.T, alive []hybridQuorumProcess,
	roster []pqwire.Validator,
	parent pqwire.ExperimentalCheckpoint, parentRoot [32]byte,
	toRound uint64,
) {
	t.Helper()
	if toRound == 0 || toRound > 63 {
		t.Fatal("invalid source-only round transition test target")
	}
	for round := uint64(0); round < toRound; round++ {
		target, err := pqwire.ExperimentalRoundTimeoutTarget(parent, parentRoot, round)
		if err != nil {
			t.Fatal(err)
		}
		votes := make([]pqwire.Evidence, 0, len(alive))
		for _, child := range alive {
			status, raw := hybridQuorumPost(t, child,
				"/verified/timeout", hybridVerifiedTimeoutRequest{Round: round})
			if status != http.StatusOK {
				t.Fatalf("child %d refused authentic H%d/R%d timeout: %d %q",
					child.id.PID, parent.Height+1, round, status, raw)
			}
			e := hybridVerifiedDecodeEvidence(t, raw,
				pqwire.PurposeRoundTimeout, child,
				pqwire.ExperimentalBlockHeader{
					Network: parent.Network, Epoch: parent.ActiveEpoch,
					Height: parent.Height + 1,
				}, round, target)
			votes = append(votes, e)
		}
		if _, err := pqwire.BuildExperimentalRoundTimeoutCertificate(
			parent, parentRoot, round, roster, votes[:2],
		); err == nil {
			t.Fatal("2/4 signed timeouts falsely granted later-round admission")
		}
		qc, err := pqwire.BuildExperimentalRoundTimeoutCertificate(
			parent, parentRoot, round, roster, votes,
		)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := qc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		// First child may NOT enter round+1 on 2/4 or a tampered
		// parent-pinned target, even with three real signature blobs.
		if round == 0 {
			missing := qc
			missing.Signers = qc.Signers[:2]
			bad, err := missing.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if status, _ := hybridQuorumPost(t, alive[0],
				"/verified/enter-round", hybridVerifiedEnterRoundRequest{TimeoutQC: bad}); status == http.StatusOK {
				t.Fatal("child advanced round on 2/4 timeout votes")
			}
			forged := qc
			forged.Target[0] ^= 0x80
			bad, err = forged.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if status, _ := hybridQuorumPost(t, alive[0],
				"/verified/enter-round", hybridVerifiedEnterRoundRequest{TimeoutQC: bad}); status == http.StatusOK {
				t.Fatal("child accepted forged timeout target despite pinned checkpoint")
			}
		}
		for _, child := range alive {
			status, raw := hybridQuorumPost(t, child,
				"/verified/enter-round", hybridVerifiedEnterRoundRequest{TimeoutQC: encoded})
			var state hybridVerifiedStatus
			if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
				state.Production || state.Round != round+1 ||
				state.Height != parent.Height+1 ||
				state.ParentBlockHash != parent.BlockHash ||
				state.ParentStateRoot != parentRoot {
				t.Fatalf("child %d did not independently verify ZTC3 H%d/R%d: %d %q",
					child.id.PID, parent.Height+1, round, status, raw)
			}
		}
		if status, _ := hybridQuorumPost(t, alive[0],
			"/verified/enter-round", hybridVerifiedEnterRoundRequest{TimeoutQC: encoded}); status == http.StatusOK {
			t.Fatal("replayed ZTC3 certificate advanced a child twice")
		}
		if status, _ := hybridQuorumPost(t, alive[0],
			"/verified/timeout", hybridVerifiedTimeoutRequest{Round: round}); status == http.StatusOK {
			t.Fatal("stale timeout signed after local round floor advanced")
		}
	}
}

func hybridVerifiedAvailableProposer(
	t *testing.T, network [32]byte, epoch, height uint64,
	roster []pqwire.Validator, alive []hybridQuorumProcess,
) (uint64, hybridQuorumProcess) {
	t.Helper()
	root, err := pqwire.RosterCommitment(network, epoch, roster)
	if err != nil {
		t.Fatal(err)
	}
	for round := uint64(1); round < 64; round++ {
		proposer, err := pqwire.ExperimentalScheduledProposer(
			network, epoch, height, round, root, roster,
		)
		if err != nil {
			t.Fatal(err)
		}
		for _, child := range alive {
			if bytes.Equal(child.id.PublicKey, proposer) {
				return round, child
			}
		}
	}
	t.Fatal("could not select a live experimental scheduled proposer")
	return 0, hybridQuorumProcess{}
}

func hybridVerifiedObtainProposal(
	t *testing.T, proposer hybridQuorumProcess, round uint64,
	parent pqwire.ExperimentalCheckpoint, parentRoot [32]byte,
	accounts []pqwire.ExperimentalAccount, roster []pqwire.Validator,
	header pqwire.ExperimentalBlockHeader,
	transfers []pqwire.ExperimentalTransfer,
) pqwire.ExperimentalProposedCandidate {
	t.Helper()
	status, raw := hybridQuorumPost(t, proposer,
		"/verified/propose", hybridVerifiedProposalRequest{
			Parent: parent, ParentStateRoot: parentRoot,
			Header: header, Transfers: transfers, Round: round,
		})
	if status != http.StatusOK {
		t.Fatalf("real scheduled proposer PID %d refused executed H%d: %d %q",
			proposer.id.PID, header.Height, status, raw)
	}
	var reply signedReply
	if json.Unmarshal(raw, &reply) != nil {
		t.Fatal("signed proposer produced invalid JSON")
	}
	e, err := pqwire.ParseBinary(reply.Evidence)
	if err != nil || e.Purpose != pqwire.PurposeProposal ||
		e.VerifyCryptographic(header.Network, header.Epoch, pqwire.PurposeProposal) != nil {
		t.Fatalf("child did not provide authentic scheduled ML-DSA proposal: %v", err)
	}
	candidate := pqwire.ExperimentalProposedCandidate{
		Parent: parent, ParentStateRoot: parentRoot,
		ParentAccounts: accounts, ActiveRoster: roster,
		Header: header, Transfers: transfers, Proposal: e,
	}
	if _, err := pqwire.VerifyPinnedExperimentalCandidateForPrevote(candidate); err != nil {
		t.Fatalf("proposed H%d failed independently checked execution: %v", header.Height, err)
	}
	return candidate
}

func hybridVerifiedGatherQuorums(
	t *testing.T, alive []hybridQuorumProcess,
	roster []pqwire.Validator,
	candidate pqwire.ExperimentalProposedCandidate,
) pqwire.ExperimentalTwoPhaseCommit {
	t.Helper()
	return hybridVerifiedGatherQuorumsWithInitialPrevotes(t, alive, roster, candidate, nil)
}

// Preserve the exact already signed PREVOTEs collected from two genuine
// network signers during a 2/4 outage. A retry of their reservation would
// itself be equivocation/refused, so never synthesize replacement votes.
func hybridVerifiedGatherQuorumsWithInitialPrevotes(
	t *testing.T, alive []hybridQuorumProcess,
	roster []pqwire.Validator,
	candidate pqwire.ExperimentalProposedCandidate,
	initial []pqwire.Evidence,
) pqwire.ExperimentalTwoPhaseCommit {
	t.Helper()
	h := candidate.Header
	target, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	if len(initial) > len(alive) {
		t.Fatal("more pre-existing original votes than authenticated signer PIDs")
	}
	prevotes := make([]pqwire.Evidence, 0, len(alive))
	for i, child := range alive {
		if i < len(initial) {
			e := initial[i]
			if !bytes.Equal(e.PublicKey, child.id.PublicKey) ||
				e.Purpose != pqwire.PurposePrevote ||
				e.Network != h.Network || e.Epoch != h.Epoch ||
				e.Height != h.Height || e.Round != candidate.Proposal.Round ||
				e.Target != target ||
				e.VerifyCryptographic(h.Network, h.Epoch, pqwire.PurposePrevote) != nil {
				t.Fatalf("replayed, forged or stale outage PREVOTE from original PID %d",
					child.id.PID)
			}
			prevotes = append(prevotes, e)
			continue
		}
		status, raw := hybridQuorumPost(
			t, child, "/verified/prevote",
			hybridVerifiedPhaseRequest{Candidate: candidate},
		)
		if status != http.StatusOK {
			t.Fatalf("child %d rejected independently executed H%d PREVOTE: %d %q",
				child.id.PID, h.Height, status, raw)
		}
		prevotes = append(prevotes, hybridVerifiedDecodeEvidence(t, raw,
			pqwire.PurposePrevote, child, h, candidate.Proposal.Round, target))
	}
	if _, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, h.Network, h.Epoch, h.Height,
		candidate.Proposal.Round, target, h.RosterRoot, roster,
		prevotes[:2],
	); err == nil {
		t.Fatal("two of four PREVOTEs incorrectly met genuine phase power quorum")
	}
	preQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, h.Network, h.Epoch, h.Height,
		candidate.Proposal.Round, target, h.RosterRoot, roster,
		prevotes,
	)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := preQC.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	commits := make([]pqwire.Evidence, 0, len(alive))
	for _, child := range alive {
		status, raw := hybridQuorumPost(t, child,
			"/verified/precommit", hybridVerifiedPhaseRequest{
				Candidate: candidate, PrevoteQC: encoded,
			})
		if status != http.StatusOK {
			t.Fatalf("child %d rejected independently executed H%d PRECOMMIT: %d %q",
				child.id.PID, h.Height, status, raw)
		}
		commits = append(commits, hybridVerifiedDecodeEvidence(t, raw,
			pqwire.PurposePrecommit, child, h, candidate.Proposal.Round, target))
	}
	commitQC, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrecommit, h.Network, h.Epoch, h.Height,
		candidate.Proposal.Round, target, h.RosterRoot, roster,
		commits,
	)
	if err != nil {
		t.Fatal(err)
	}
	return pqwire.ExperimentalTwoPhaseCommit{
		PrevoteQC: preQC, PrecommitQC: commitQC,
	}
}

func hybridVerifiedDecodeEvidence(
	t *testing.T, raw []byte, phase pqwire.Purpose, child hybridQuorumProcess,
	h pqwire.ExperimentalBlockHeader, round uint64, target [32]byte,
) pqwire.Evidence {
	t.Helper()
	var reply signedReply
	if json.Unmarshal(raw, &reply) != nil {
		t.Fatal("child returned invalid signed response envelope")
	}
	e, err := pqwire.ParseBinary(reply.Evidence)
	if err != nil || !bytes.Equal(e.PublicKey, child.id.PublicKey) ||
		e.Purpose != phase || e.Height != h.Height || e.Round != round ||
		e.Target != target ||
		e.VerifyCryptographic(h.Network, h.Epoch, phase) != nil {
		t.Fatalf("remote PID %d emitted invalid independent FIPS204 vote: %v",
			child.id.PID, err)
	}
	return e
}

func hybridVerifiedTip(
	t *testing.T, parent pqwire.ExperimentalCheckpoint,
	h pqwire.ExperimentalBlockHeader,
) (pqwire.ExperimentalCheckpoint, [32]byte) {
	t.Helper()
	hash, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	tip := parent
	tip.Height = h.Height
	tip.BlockHash = hash
	return tip, hash
}

func hybridVerifiedAdvanceAll(
	t *testing.T, alive []hybridQuorumProcess,
	proof pqwire.ExperimentalFencedHeightEvidence,
	wantHeight, wantRevision uint64,
) {
	t.Helper()
	for _, child := range alive {
		status, raw := hybridQuorumPost(t, child, "/verified/advance",
			hybridVerifiedAdvanceRequest{Proof: proof})
		var state hybridVerifiedStatus
		if status != http.StatusOK || json.Unmarshal(raw, &state) != nil ||
			state.Production || state.Height != wantHeight ||
			state.Revision != wantRevision ||
			state.ParentBlockHash != proof.Tip.BlockHash ||
			state.ParentStateRoot != proof.TipStateRoot ||
			state.ActiveRosterRoot != proof.Tip.ActiveRosterRoot {
			t.Fatalf("child %d did not independently verify/fence H%d: %d %q",
				child.id.PID, proof.Tip.Height, status, raw)
		}
	}
}
