package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// ONLY a separate, human-governed operator may create this approval.
// Source GitHub artifacts and the Fly peer MUST NOT generate or trust it.
// The independent operator MUST verify every checkpoint and requester
// fingerprint against independently reviewed records before signing.
// The CLI checks syntax and cryptography, NOT independent governance.
type offlineH2OperatorApproval struct {
	Protocol          string
	SourceSHA         string
	RunID             string
	Attempt           string
	GHRequesterSHA256 string
	H0BlockHash       string
	H0RosterRoot      string
	H0StateRoot       string
	H1BlockHash       string
	H1StateRoot       string
	H2BlockHash       string
	H2StateRoot       string
}

const offlineOperatorApprovalProtocol = "zephyr/v3/gh-fly/offline-operator-reviewed-H0-H1-H2/1"

func readOfflineOwnerFile(path string, max int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || max <= 0 {
		return nil, rejected
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return nil, rejected
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() ||
		before.Mode().Perm() != 0600 || before.Size() < 1 ||
		before.Size() > int64(max) {
		return nil, rejected
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, rejected
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, rejected
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(raw) == 0 || len(raw) > max {
		return nil, rejected
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) ||
		after.Mode().Perm() != 0600 {
		return nil, rejected
	}
	return raw, nil
}

func decodeOfflineH2Hex(raw string) ([32]byte, error) {
	if len(raw) != 64 {
		return [32]byte{}, rejected
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != raw {
		return [32]byte{}, rejected
	}
	var v [32]byte
	copy(v[:], b)
	if v == ([32]byte{}) {
		return [32]byte{}, rejected
	}
	return v, nil
}

func offlineOperatorH2Values(s scope, raw []byte) (operatorTwoHeightPinValues, error) {
	fail := func() (operatorTwoHeightPinValues, error) {
		return operatorTwoHeightPinValues{}, rejected
	}
	if !s.ok() || len(raw) == 0 || len(raw) > 4096 ||
		rejectAmbiguousBridgeJSON(raw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var input offlineH2OperatorApproval
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF ||
		input.Protocol != offlineOperatorApprovalProtocol ||
		input.SourceSHA != s.SHA || input.RunID != s.Run || input.Attempt != s.Attempt {
		return fail()
	}
	requester, err := decodeOfflineH2Hex(input.GHRequesterSHA256)
	if err != nil {
		return fail()
	}
	h0, err := decodeOfflineH2Hex(input.H0BlockHash)
	if err != nil {
		return fail()
	}
	roster, err := decodeOfflineH2Hex(input.H0RosterRoot)
	if err != nil {
		return fail()
	}
	h0State, err := decodeOfflineH2Hex(input.H0StateRoot)
	if err != nil {
		return fail()
	}
	h1, err := decodeOfflineH2Hex(input.H1BlockHash)
	if err != nil {
		return fail()
	}
	h1State, err := decodeOfflineH2Hex(input.H1StateRoot)
	if err != nil {
		return fail()
	}
	h2, err := decodeOfflineH2Hex(input.H2BlockHash)
	if err != nil || h1 == h2 {
		return fail()
	}
	h2State, err := decodeOfflineH2Hex(input.H2StateRoot)
	if err != nil || h2State != h1State {
		// This SOURCE-ONLY experimental H2 must contain zero transfers.
		// Do not permit a signed administrative state rollback/jump.
		return fail()
	}
	originalNetwork, err := pqwire.OriginalGHRunnerSourceNetwork(s.SHA, s.Run, s.Attempt)
	if err != nil {
		return fail()
	}
	return operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
		GHRequesterSHA256: requester,
		H0: pqwire.ExperimentalCheckpoint{
			Network: originalNetwork, Height: 0, ActiveEpoch: 0,
			BlockHash: h0, ActiveRosterRoot: roster,
		},
		H0StateRoot: h0State, H1BlockHash: h1, H1StateRoot: h1State,
		H2BlockHash: h2, H2StateRoot: h2State,
	}, nil
}

// readOfflineOriginalH2Packet re-executes the full ORIGINAL four-key
// signed H1 wallet transfer and H2 empty-body continuity against the
// independently supplied H0, H1 and H2 operator-approved targets.
// GH public artifacts are evidence to CHECK, never the trusted pin source.
// No operator private key is read or used if this verification fails.
func readOfflineOriginalH2Packet(
	s scope, pins operatorTwoHeightPinValues, publicPath string,
) (*pqwire.GHRunnerExecutedTwoHeightBundle, error) {
	fail := func() (*pqwire.GHRunnerExecutedTwoHeightBundle, error) {
		return nil, rejected
	}
	raw, err := readOfflineOwnerFile(publicPath, maxOriginalExecutedTwoHeightTransportBytes)
	if err != nil || rejectAmbiguousBridgeJSON(raw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var packet pqwire.GHRunnerExecutedTwoHeightBundle
	if d.Decode(&packet) != nil || d.Decode(new(any)) != io.EOF {
		return fail()
	}
	_, err = pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		packet, pins.H0, pins.H0StateRoot,
		pins.H1BlockHash, pins.H1StateRoot,
		pins.H2BlockHash, pins.H2StateRoot,
		s.SHA, s.Run, s.Attempt,
	)
	if err != nil {
		return fail()
	}
	return &packet, nil
}

// signOfflineOperatorH2Approval only runs on a separately operated, non-CI
// Linux operator workstation. It NEVER generates a signing key, never sends
// an operator private seed to GitHub/Cloudflare/Fly, and never opens WAN.
// Output is PUBLIC signed approval. The expected public-key fingerprint
// must be enrolled into Fly provider administration independently of it.
func signOfflineOperatorH2Approval(s scope, approvalPath, publicPacketPath, keyPath, outPath string) (string, error) {
	fail := func() (string, error) { return "", rejected }
	if !s.ok() || os.Getenv("GITHUB_ACTIONS") == "true" ||
		os.Getenv("CI") == "true" ||
		approvalPath == keyPath || publicPacketPath == approvalPath ||
		publicPacketPath == keyPath || outPath == publicPacketPath ||
		outPath == approvalPath || outPath == keyPath ||
		!filepath.IsAbs(outPath) || filepath.Clean(outPath) != outPath {
		return fail()
	}
	outputDir, err := os.Lstat(filepath.Dir(outPath))
	if err != nil || !outputDir.IsDir() || outputDir.Mode().Perm() != 0700 {
		return fail()
	}
	if _, err := os.Lstat(outPath); !os.IsNotExist(err) {
		return fail()
	}
	approval, err := readOfflineOwnerFile(approvalPath, 4096)
	if err != nil {
		return fail()
	}
	values, err := offlineOperatorH2Values(s, approval)
	if err != nil {
		return fail()
	}
	// The authenticated human-reviewed targets are installed only as
	// EXPECTATIONS, not chosen from the source packet. Cryptographic
	// execution and source-run replay checks happen before the operator
	// key is even opened.
	original, err := readOfflineOriginalH2Packet(s, values, publicPacketPath)
	if err != nil {
		return fail()
	}
	seed, err := readOfflineOwnerFile(keyPath, 4096)
	if err != nil {
		return fail()
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	// Best effort: clear the temporary Go-owned seed byte slice immediately.
	for i := range seed {
		seed[i] = 0
	}
	if err != nil {
		return fail()
	}
	pub := key.PublicKey().Bytes()
	fingerprint := sha256.Sum256(pub)
	if fingerprint == values.GHRequesterSHA256 {
		return fail()
	}
	// A genuine operator key must not also be any of the four original
	// consensus validators. The signed boots were authenticated above.
	for _, boot := range original.H1.Boots {
		if sha256.Sum256(boot.PublicKey) == fingerprint {
			return fail()
		}
	}
	target, err := operatorTwoHeightPinTarget(values)
	if err != nil {
		return fail()
	}
	witness, err := pqwire.SignExperimental(key,
		pqwire.PurposeWitness, s.network(), 0, 2, 0, target)
	if err != nil {
		return fail()
	}
	wire, err := witness.MarshalBinary()
	if err != nil {
		return fail()
	}
	signed := signedOperatorTwoHeightPins{
		Values: values, OperatorKey: pub, SignedWitness: wire,
	}
	// Reverify the exact same separately anchored shape the remote Fly
	// process will demand, before creating any public output at all.
	preflight := scope{
		SHA: s.SHA, Run: s.Run, Attempt: s.Attempt,
		PinnedGHKeyHash:      values.GHRequesterSHA256,
		RequireGHRunnerPolka: true,
	}
	verified, err := enrollOriginalTwoHeightOperatorPins(preflight, fingerprint, signed)
	if err != nil || !verified.OperatorPinEnrollmentVerified ||
		!verified.RequireExecutedH2 {
		return fail()
	}
	// Reuse the exact remote Fly Go H1/H2 admission check, including
	// the operator-vs-validator collision guard, before any public
	// operator witness is exported.
	if _, err := verifyOriginalExecutedTwoHeightBridgeProof(verified, original); err != nil {
		return fail()
	}
	encoded, err := json.Marshal(signed)
	if err != nil || len(encoded) > maxSourceRunOperatorEnrollmentBytes {
		return fail()
	}
	file, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fail()
	}
	if n, err := file.Write(append(encoded, '\n')); err != nil || n != len(encoded)+1 {
		file.Close()
		os.Remove(outPath)
		return fail()
	}
	if file.Sync() != nil || file.Close() != nil {
		os.Remove(outPath)
		return fail()
	}
	return fmt.Sprintf("%x", fingerprint), nil
}
