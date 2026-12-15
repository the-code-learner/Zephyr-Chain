package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

type testExecutedCLIInput struct {
	genesis testCLIInput
	tip     []byte
	proof   []byte
}

func testSignExecutedPhaseBlock(
	t *testing.T, f testCLIInput, header pqwire.ExperimentalBlockHeader,
	transfers []pqwire.ExperimentalTransfer,
) pqwire.ExperimentalV3OnlyProposedBlock {
	t.Helper()
	target, err := header.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	const round = uint64(2)
	quorums := pqwire.ExperimentalTwoPhaseCommit{}
	for _, phase := range []pqwire.Purpose{pqwire.PurposePrevote, pqwire.PurposePrecommit} {
		var votes []pqwire.Evidence
		// 2 + 3 + 4 = 9 of 10 total weighted validator power (>2/3).
		for _, i := range []int{1, 2, 3} {
			vote, err := pqwire.SignExperimental(
				f.validators[i], phase, header.Network, header.Epoch,
				header.Height, round, target,
			)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, vote)
		}
		qc, err := pqwire.BuildExperimentalPhaseCertificate(
			phase, header.Network, header.Epoch, header.Height,
			round, target, header.RosterRoot, f.roster, votes,
		)
		if err != nil {
			t.Fatal(err)
		}
		if phase == pqwire.PurposePrevote {
			quorums.PrevoteQC = qc
		} else {
			quorums.PrecommitQC = qc
		}
	}
	selected, err := pqwire.ExperimentalScheduledProposer(
		header.Network, header.Epoch, header.Height, round,
		header.RosterRoot, f.roster,
	)
	if err != nil {
		t.Fatal(err)
	}
	var proposer *mldsa.PrivateKey
	for _, key := range f.validators {
		if bytes.Equal(key.PublicKey().Bytes(), selected) {
			proposer = key
		}
	}
	if proposer == nil {
		t.Fatal("original genesis validator is not scheduled proposer")
	}
	proposal, err := pqwire.SignExperimental(
		proposer, pqwire.PurposeProposal, header.Network, header.Epoch,
		header.Height, round, target,
	)
	if err != nil {
		t.Fatal(err)
	}
	return pqwire.ExperimentalV3OnlyProposedBlock{
		Executed: pqwire.ExperimentalPhaseOnlyExecutedBlock{
			Header: header, Transfers: transfers, Phases: quorums,
		},
		Proposal: proposal,
	}
}

func testBuildExecutedCLIProof(t *testing.T) testExecutedCLIInput {
	t.Helper()
	f := testSignedV3CLIInput(t)
	var p pinDocument
	if err := json.Unmarshal(f.pin, &p); err != nil {
		t.Fatal(err)
	}
	pin, err := parsePin(p)
	if err != nil {
		t.Fatal(err)
	}
	council := make([][]byte, len(f.council))
	for i, k := range f.council {
		council[i] = k.PublicKey().Bytes()
	}
	parent, initialRoot, err := pqwire.VerifyPinnedExperimentalGenesis(
		f.cert, pin, council, f.roster, f.ledger,
	)
	if err != nil {
		t.Fatal(err)
	}
	if initialRoot == ([32]byte{}) || parent.Height != 0 {
		t.Fatal("unsigned parent genesis was accepted")
	}
	ledger := f.ledger
	blocks := make([]pqwire.ExperimentalV3OnlyProposedBlock, 0, 2)
	var finalRoot [32]byte
	for height := uint64(1); height <= 2; height++ {
		from, to, amount, nonce := 0, 1, uint64(9), uint64(1)
		if height == 2 {
			from, to, amount, nonce = 1, 2, 3, 1
		}
		tx, err := pqwire.SignExperimentalTransfer(
			f.accountKeys[from], f.network, parent.ActiveEpoch,
			height, nonce, amount, f.accountKeys[to].PublicKey().Bytes(),
		)
		if err != nil {
			t.Fatal(err)
		}
		transfers := []pqwire.ExperimentalTransfer{tx}
		next, stateRoot, err := pqwire.ExecuteExperimentalTransfers(
			f.network, parent.ActiveEpoch, height, ledger, transfers,
		)
		if err != nil {
			t.Fatal(err)
		}
		body, err := pqwire.ExperimentalTransfersRoot(
			f.network, parent.ActiveEpoch, height, transfers,
		)
		if err != nil {
			t.Fatal(err)
		}
		header := pqwire.ExperimentalBlockHeader{
			Network: f.network, Epoch: parent.ActiveEpoch, Height: height,
			ParentHash: parent.BlockHash,
			StateRoot:  stateRoot, TransfersRoot: body,
			RosterRoot: parent.ActiveRosterRoot,
		}
		block := testSignExecutedPhaseBlock(t, f, header, transfers)
		blocks = append(blocks, block)
		target, err := header.Commitment()
		if err != nil {
			t.Fatal(err)
		}
		parent.Height = height
		parent.BlockHash = target
		ledger = next
		finalRoot = stateRoot
	}
	tip, err := json.Marshal(executedTipDocument{
		Network:          hex.EncodeToString(parent.Network[:]),
		Height:           parent.Height,
		BlockHash:        hex.EncodeToString(parent.BlockHash[:]),
		ActiveEpoch:      parent.ActiveEpoch,
		ActiveRosterRoot: hex.EncodeToString(parent.ActiveRosterRoot[:]),
		AccountRoot:      hex.EncodeToString(finalRoot[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := json.Marshal(executedBlocksDocument{Blocks: blocks})
	if err != nil {
		t.Fatal(err)
	}
	return testExecutedCLIInput{genesis: f, tip: tip, proof: proof}
}

func testRunExecutedCLI(
	t *testing.T, f testCLIInput, tip, proof []byte, extra ...string,
) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	paths := map[string][]byte{
		"genesis-pin.json":       f.pin,
		"genesis-inventory.json": f.inventory,
		"genesis.zgc3":           f.proof,
		"operator-terminal.json": tip,
		"executed-blocks.json":   proof,
	}
	for name, content := range paths {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	args := []string{
		"-trusted-pin", filepath.Join(dir, "genesis-pin.json"),
		"-inventory", filepath.Join(dir, "genesis-inventory.json"),
		"-certificate", filepath.Join(dir, "genesis.zgc3"),
		"-trusted-tip", filepath.Join(dir, "operator-terminal.json"),
		"-executed-chain", filepath.Join(dir, "executed-blocks.json"),
	}
	code := run(append(args, extra...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestV3ReadOnlyOriginalMLDSATwoHeightExecutionAndBothPhaseQuorums(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	code, stdout, stderr := testRunExecutedCLI(t, f.genesis, f.tip, f.proof)
	if code != 0 {
		t.Fatalf("genuine two-height proposer+signed transfer+3/4 two-phase lineage refused: %s", stderr)
	}
	var result executedChainSuccessDocument
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	if result.VerifiedTipHeight != 2 || result.VerifiedBlockCount != 2 ||
		!result.ExecutedTransfersVerified ||
		!result.PrevotePrecommitQCsVerified ||
		!result.AuthorizedProposersVerified ||
		!result.GenesisCouncilSignaturesVerified ||
		!result.ExternalTipPinMatched ||
		result.ExecutedBFTFinalityVerified ||
		result.IndependentOperatorCustodyVerified ||
		result.ProductionPostQuantumHTTPSVerified ||
		result.MainnetAuthorized ||
		result.Protocol != "zephyr/v3/ML-DSA-65/experimental/verify-executed-chain-only" {
		t.Fatalf("untrue or incomplete V3-only public verification flags: %+v", result)
	}
	if strings.Contains(stdout, "private_key") || strings.Contains(stdout, "\"Signature\":") {
		t.Fatal("read-only executed proof output leaked private material or signatures")
	}
}

func TestV3ReadOnlyExecutedTwoHeightRejectsMaliciousInputsWithoutPartialSuccess(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	reject := func(name string, tip, proof []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			code, stdout, _ := testRunExecutedCLI(t, f.genesis, tip, proof)
			if code == 0 || stdout != "" {
				t.Fatalf("malicious executed V3 chain accepted or printed success: code=%d stdout=%q", code, stdout)
			}
		})
	}
	editProof := func(change func(*executedBlocksDocument)) []byte {
		t.Helper()
		var p executedBlocksDocument
		if err := json.Unmarshal(f.proof, &p); err != nil {
			t.Fatal(err)
		}
		change(&p)
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	editTip := func(change func(*executedTipDocument)) []byte {
		t.Helper()
		var p executedTipDocument
		if err := json.Unmarshal(f.tip, &p); err != nil {
			t.Fatal(err)
		}
		change(&p)
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	reject("wrong independent final block hash",
		editTip(func(p *executedTipDocument) { p.BlockHash = strings.Repeat("a", 64) }), f.proof)
	reject("wrong independent final state root",
		editTip(func(p *executedTipDocument) { p.AccountRoot = strings.Repeat("b", 64) }), f.proof)
	reject("wrong independent terminal roster",
		editTip(func(p *executedTipDocument) { p.ActiveRosterRoot = strings.Repeat("c", 64) }), f.proof)
	reject("wrong independent terminal network",
		editTip(func(p *executedTipDocument) { p.Network = strings.Repeat("d", 64) }), f.proof)
	reject("wrong operator terminal height",
		editTip(func(p *executedTipDocument) { p.Height = 3 }), f.proof)
	reject("unknown field in trusted operator terminal",
		append(append([]byte(nil), f.tip[:len(f.tip)-1]...), []byte(`,"auto_go_mainnet":true}`)...), f.proof)
	reject("empty untrusted proof", f.tip, []byte(`{"blocks":[]}`))
	reject("hostile third height not independently authorized", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks = append(p.Blocks, p.Blocks[1]) }))
	reject("truncated signed history", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks = p.Blocks[:1] }))
	reject("reordered executed H1 and H2", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[0], p.Blocks[1] = p.Blocks[1], p.Blocks[0] }))
	reject("signed transfer amount tampered", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[0].Executed.Transfers[0].Amount++ }))
	reject("signed transfer replay nonce tampered", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[1].Executed.Transfers[0].Nonce++ }))
	reject("signed body dropped after QC", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[0].Executed.Transfers = nil }))
	reject("fake post-execution state root", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[0].Executed.Header.StateRoot[0] ^= 0x7f }))
	reject("real QC phase reflection", f.tip,
		editProof(func(p *executedBlocksDocument) {
			p.Blocks[0].Executed.Phases.PrecommitQC = p.Blocks[0].Executed.Phases.PrevoteQC
		}))
	reject("insufficient 2/4 weighted phase quorum", f.tip,
		editProof(func(p *executedBlocksDocument) {
			// The fixture has voting powers 1,2,3,4. A random pair of
			// original three signed members can have 7/10, which IS enough
			// for >2/3. Explicitly retain only power-2 + power-3.
			ordered := append([]pqwire.Validator(nil), f.genesis.roster...)
			sort.Slice(ordered, func(i, j int) bool {
				return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
			})
			qc := &p.Blocks[0].Executed.Phases.PrecommitQC
			var two []pqwire.IndexedVote
			for _, vote := range qc.Signers {
				key := ordered[int(vote.Index)].PublicKey
				if bytes.Equal(key, f.genesis.validators[1].PublicKey().Bytes()) ||
					bytes.Equal(key, f.genesis.validators[2].PublicKey().Bytes()) {
					two = append(two, vote)
				}
			}
			if len(two) != 2 {
				t.Fatal("fixture did not retain exactly power-2 and power-3 signers")
			}
			qc.Signers = two // 5/10 power, genuinely below >2/3.
		}))
	reject("genuine phase signature flipped", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[1].Executed.Phases.PrevoteQC.Signers[0].Signature[0] ^= 0x08 }))
	reject("unscheduled forged proposer", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[0].Proposal.Signature[0] ^= 0x80 }))
	reject("changed signed header height", f.tip,
		editProof(func(p *executedBlocksDocument) { p.Blocks[0].Executed.Header.Height++ }))
	reject("unknown peer V2 injection", f.tip,
		append(append([]byte(nil), f.proof[:len(f.proof)-1]...), []byte(`,"v2_chain":true}`)...))
	reject("duplicate top-level blocks JSON key", f.tip,
		[]byte(strings.Replace(string(f.proof), `"blocks":`, `"blocks":[],"blocks":`, 1)))
	reject("missing or oversized executed file", f.tip, bytes.Repeat([]byte("X"), maxExecutedChainJSONBytes+1))
}

func TestV3ReadOnlyExecutedProofTrustedTipCannotAliasOrDowngradeToEquivocation(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	dir := t.TempDir()
	pin := filepath.Join(dir, "genesis.json")
	inventory := filepath.Join(dir, "inventory.json")
	cert := filepath.Join(dir, "genesis.zgc3")
	tip := filepath.Join(dir, "tip.json")
	proof := filepath.Join(dir, "blocks.json")
	for path, b := range map[string][]byte{
		pin: f.genesis.pin, inventory: f.genesis.inventory,
		cert: f.genesis.proof, tip: f.tip, proof: f.proof,
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{
		"-trusted-pin", pin, "-inventory", inventory,
		"-certificate", cert, "-trusted-tip", tip, "-executed-chain", proof,
	}
	refuse := func(name string, args []string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := run(args, &out, &stderr); code == 0 || out.Len() != 0 {
				t.Fatalf("unsafe trust alias or alternative mode accepted: code=%d stdout=%q", code, out.String())
			}
		})
	}
	refuse("missing independent tip", append(append([]string(nil), args[:6]...), args[8:]...))
	refuse("missing evidence file", append([]string(nil), args[:len(args)-2]...))
	refuse("public proof cannot be its own trusted terminal", append(
		append([]string(nil), args[:len(args)-3]...), proof,
		"-executed-chain", proof,
	))
	refuse("no equivocation mixed with executed chain", append(
		append([]string(nil), args...), "-equivocation-proof", proof,
		"-equivocation-purpose", "prevote", "-equivocation-round", "0",
	))
	if err := os.Chmod(tip, 0o666); err != nil {
		t.Fatal(err)
	}
	refuse("group or world writable independent terminal pin", args)
	if err := os.Chmod(tip, 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "linked-tip.json")
	if err := os.Symlink(tip, linked); err == nil {
		x := append([]string(nil), args...)
		x[7] = linked
		refuse("symlinked independent terminal pin", x)
	}
	// Hard-linking a protected final tip to the untrusted proof is refused
	// by inode identity before attempting any expensive ML-DSA verification.
	hardAlias := filepath.Join(dir, "proof-hardlink.json")
	if err := os.Link(proof, hardAlias); err == nil {
		x := append([]string(nil), args...)
		x[7] = hardAlias
		refuse("same-inode tip and proof hardlink", x)
	}
}

func TestV3ReadOnlyCLIWalletAccountAfterTwoExecutedHeights(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	for i, want := range []struct{ balance, nonce string }{{"91", "1"}, {"115", "1"}, {"121", "0"}} {
		key := f.genesis.accountKeys[i].PublicKey().Bytes()
		code, stdout, stderr := testRunExecutedCLI(t, f.genesis, f.tip, f.proof, "-account-key-b64", base64.StdEncoding.EncodeToString(key))
		if code != 0 {
			t.Fatalf("verified wallet state refused: %s", stderr)
		}
		var report executedChainSuccessDocument
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(key)
		if report.VerifiedAccount == nil || !report.VerifiedAccount.Exists ||
			report.VerifiedAccount.Balance != want.balance || report.VerifiedAccount.Nonce != want.nonce ||
			report.VerifiedAccount.PublicKeySHA256 != hex.EncodeToString(digest[:]) ||
			report.VerifiedTipHeight != 2 || !report.ExternalTipPinMatched || report.MainnetAuthorized || report.ExecutedBFTFinalityVerified {
			t.Fatalf("unexpected historical account readback: %+v", report.VerifiedAccount)
		}
	}
	// A syntactically valid but unknown PQ account has no balance or nonce.
	unknown, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := testRunExecutedCLI(t, f.genesis, f.tip, f.proof, "-account-key-b64", base64.StdEncoding.EncodeToString(unknown.PublicKey().Bytes()))
	if code != 0 {
		t.Fatalf("unknown account historical absence proof refused: %s", stderr)
	}
	var result executedChainSuccessDocument
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	if result.VerifiedAccount == nil || result.VerifiedAccount.Exists || strings.Contains(stdout, "balance_atomic_units") || strings.Contains(stdout, `"nonce"`) {
		t.Fatalf("absence incorrectly converted into balance: %s", stdout)
	}
	code, stdout, _ = testRunExecutedCLI(t, f.genesis, f.tip, f.proof)
	if code != 0 || strings.Contains(stdout, "verified_account") {
		t.Fatal("existing no-query report changed")
	}
}

func TestV3ReadOnlyCLIWalletRejectsPartialProofAndClassicalKey(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	key := base64.StdEncoding.EncodeToString(f.genesis.accountKeys[0].PublicKey().Bytes())
	var proof executedBlocksDocument
	if err := json.Unmarshal(f.proof, &proof); err != nil {
		t.Fatal(err)
	}
	// Valid execution and both QCs must still fail if the final proposer is forged.
	proof.Blocks[1].Proposal.Signature[0] ^= 1
	forged, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key   string
		proof []byte
	}{
		{key, forged},
		{"", f.proof},
		{base64.StdEncoding.EncodeToString(make([]byte, 65)), f.proof},
		{key + "\n", f.proof},
		{key, []byte(`{"blocks":[]}`)},
	} {
		code, stdout, _ := testRunExecutedCLI(t, f.genesis, f.tip, tc.proof, "-account-key-b64", tc.key)
		if code == 0 || stdout != "" {
			t.Fatal("unverified account result escaped")
		}
	}
}

func TestV3ReadOnlyCLIWalletTransferReceipt(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	var p executedBlocksDocument
	if err := json.Unmarshal(f.proof, &p); err != nil {
		t.Fatal(err)
	}
	tx := p.Blocks[0].Executed.Transfers[0]
	digest, err := tx.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	query := hex.EncodeToString(digest[:])
	code, stdout, stderr := testRunExecutedCLI(t, f.genesis, f.tip, f.proof, "-transfer-commitment-hex", query)
	if code != 0 {
		t.Fatalf("verified transfer refused: %s", stderr)
	}
	var report executedChainSuccessDocument
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatal(err)
	}
	r := report.VerifiedTransfer
	sig := sha256.Sum256(tx.Signature)
	block := p.Blocks[0].Proposal.Target
	if r == nil || !r.Found || r.Commitment != query || r.SignatureSHA256 != hex.EncodeToString(sig[:]) ||
		r.BlockHash != hex.EncodeToString(block[:]) || r.Height != "1" || r.Epoch != "0" ||
		r.Index != "0" || r.Amount != "9" || r.Nonce != "1" ||
		r.SenderAtTip == nil || r.SenderAtTip.Balance != "91" || r.SenderAtTip.Nonce != "1" ||
		r.RecipientAtTip == nil || r.RecipientAtTip.Balance != "115" || r.RecipientAtTip.Nonce != "1" ||
		report.VerifiedAccount != nil || !report.ExternalTipPinMatched || report.MainnetAuthorized || report.ExecutedBFTFinalityVerified {
		t.Fatal("incorrect historical receipt or trust flags")
	}
	missing := sha256.Sum256([]byte("unknown transfer"))
	code, stdout, stderr = testRunExecutedCLI(t, f.genesis, f.tip, f.proof, "-transfer-commitment-hex", hex.EncodeToString(missing[:]))
	if code != 0 {
		t.Fatalf("valid bounded absence refused: %s", stderr)
	}
	if strings.Contains(stdout, "signature_sha256") || strings.Contains(stdout, "sender_at_verified_tip") ||
		!strings.Contains(stdout, `"found_in_verified_history": false`) {
		t.Fatal("absence contained inclusion-only fields")
	}
	p.Blocks[1].Proposal.Signature[0] ^= 1
	forged, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		proof []byte
		args  []string
	}{
		{forged, []string{"-transfer-commitment-hex", query}},
		{forged, []string{"-transfer-commitment-hex", hex.EncodeToString(missing[:])}},
		{f.proof, []string{"-transfer-commitment-hex", ""}},
		{f.proof, []string{"-transfer-commitment-hex", strings.Repeat("0", 64)}},
		{f.proof, []string{"-transfer-commitment-hex", strings.Repeat("A", 64)}},
		{f.proof, []string{"-transfer-commitment-hex", query, "-account-key-b64", base64.StdEncoding.EncodeToString(tx.From)}},
	} {
		code, stdout, _ := testRunExecutedCLI(t, f.genesis, f.tip, tc.proof, tc.args...)
		if code == 0 || stdout != "" {
			t.Fatal("invalid receipt request or history emitted output")
		}
	}
}

func TestV3ReadOnlyCLIWalletDerivedCompactCheckpoint(t *testing.T) {
	f := testBuildExecutedCLIProof(t)
	key := f.genesis.accountKeys[1].PublicKey().Bytes()
	arg := base64.StdEncoding.EncodeToString(key)
	code, stdout, stderr := testRunExecutedCLI(t, f.genesis, f.tip, f.proof, "-compact-account-key-b64", arg)
	if code != 0 {
		t.Fatalf("derived compact export refused: %s", stderr)
	}
	var r executedChainSuccessDocument
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}
	d := r.CompactAccount
	if d == nil || !d.FullHistoryVerified || d.CompactRootInSignedHeader ||
		d.IndependentCompactPinVerified || d.MainnetAuthorized || r.MainnetAuthorized ||
		d.Balance != "115" || d.Nonce != "1" || d.TipHeight != "2" ||
		d.Count != 3 || len(d.Siblings) != 2 || d.CompactRoot == d.LinearRoot ||
		d.LinearRoot != r.VerifiedTipStateRoot || d.TipBlockHash != r.VerifiedTipBlockHash ||
		r.VerifiedAccount != nil || r.VerifiedTransfer != nil {
		t.Fatal("misrepresented derived compact export")
	}
	// Reconstruct the consumer-side descriptor and proof from the public
	// document; compare it to pins from the separately verified full history.
	var gp pinDocument
	var tip executedTipDocument
	if json.Unmarshal(f.genesis.pin, &gp) != nil || json.Unmarshal(f.tip, &tip) != nil {
		t.Fatal("fixture pins unavailable")
	}
	pin, err := parsePin(gp)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(s string) [32]byte {
		v, err := parseHexDigest(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	checkpoint := pqwire.ExperimentalCheckpoint{
		Network: pin.Network, Height: tip.Height, ActiveEpoch: tip.ActiveEpoch,
		BlockHash: decode(tip.BlockHash), ActiveRosterRoot: decode(tip.ActiveRosterRoot),
	}
	descriptor := pqwire.ExperimentalCompactCheckpoint{
		GenesisPin: pin, Tip: checkpoint, LinearStateRoot: decode(tip.AccountRoot),
		CompactRoot: decode(d.CompactRoot), AccountCount: d.Count,
	}
	path := pqwire.ExperimentalCompactAccountProof{
		Count: d.Count, Index: d.Index, Balance: 115, Nonce: 1,
	}
	for _, sibling := range d.Siblings {
		path.Siblings = append(path.Siblings, decode(sibling))
	}
	// Test fixture only: the digest was exported after full verification.
	// An actual compact-only client must obtain it from independent trust.
	got, err := pqwire.VerifyPinnedExperimentalV3OnlyCompactAccount(
		pin, checkpoint, decode(tip.AccountRoot), decode(d.DescriptorCommitment), descriptor, key, path,
	)
	if err != nil || got != (pqwire.ExperimentalVerifiedAccount{Exists: true, Balance: 115, Nonce: 1}) {
		t.Fatal("derived compact export cannot be independently read")
	}
	var p executedBlocksDocument
	if json.Unmarshal(f.proof, &p) != nil {
		t.Fatal("fixture missing")
	}
	p.Blocks[1].Proposal.Signature[0] ^= 1
	forged, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		proof []byte
		args  []string
	}{
		{forged, []string{"-compact-account-key-b64", arg}},
		{f.proof, []string{"-compact-account-key-b64", ""}},
		{f.proof, []string{"-compact-account-key-b64", base64.StdEncoding.EncodeToString(unknown.PublicKey().Bytes())}},
		{f.proof, []string{"-compact-account-key-b64", arg, "-account-key-b64", arg}},
		{f.proof, []string{"-compact-account-key-b64", arg, "-transfer-commitment-hex", strings.Repeat("a", 64)}},
	} {
		code, stdout, _ := testRunExecutedCLI(t, f.genesis, f.tip, tc.proof, tc.args...)
		if code == 0 || stdout != "" {
			t.Fatal("invalid compact request emitted output")
		}
	}
}
