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
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func TestV3GHFlyOfflineOperatorH2RealOriginalExecutedApprovalAndHostileInputs(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	bundle, approved, _ := testOriginalExecutedH1H2TLSFixture(t, s)
	operator, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Go's test temp directory permissions can be 0755; the actual
	// offline operator contract MUST refuse that unsafe parent.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("cannot create genuine private operator signing directory:", err)
	}
	approvalPath := filepath.Join(dir, "human-reviewed-h0-h1-h2.json")
	keyPath := filepath.Join(dir, "offline-independent-operator-private.key")
	publicPath := filepath.Join(dir, "untrusted-original-gh-H1-H2-public.json")
	out := filepath.Join(dir, "public-operator-signed-enrollment.json")
	authority := sha256.Sum256(operator.PublicKey().Bytes())
	approval := offlineH2OperatorApproval{
		Protocol:  offlineOperatorApprovalProtocol,
		SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
		GHRequesterSHA256: hex.EncodeToString(approved.PinnedGHKeyHash[:]),
		H0BlockHash:       hex.EncodeToString(approved.ExecutedParentPin.BlockHash[:]),
		H0RosterRoot:      hex.EncodeToString(approved.ExecutedParentPin.ActiveRosterRoot[:]),
		H0StateRoot:       hex.EncodeToString(approved.ExecutedParentStateRoot[:]),
		H1BlockHash:       hex.EncodeToString(approved.ExecutedTipBlockHash[:]),
		H1StateRoot:       hex.EncodeToString(approved.ExecutedTipStateRoot[:]),
		H2BlockHash:       hex.EncodeToString(approved.ExecutedH2BlockHash[:]),
		H2StateRoot:       hex.EncodeToString(approved.ExecutedH2StateRoot[:]),
	}
	rawApproval, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(bundle)
	if err != nil || len(public) > maxOriginalExecutedTwoHeightTransportBytes {
		t.Fatal("invalid authentic full original H1/H2 public evidence", err)
	}
	if os.WriteFile(approvalPath, rawApproval, 0600) != nil ||
		os.WriteFile(publicPath, public, 0600) != nil ||
		os.WriteFile(keyPath, operator.Bytes(), 0600) != nil {
		t.Fatal("cannot create simulated, test-only offline operator input")
	}
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("CI", "")
	if got, e := offlineOperatorH2Values(s, rawApproval); e != nil ||
		got.H1BlockHash != approved.ExecutedTipBlockHash {
		t.Fatalf("offline reviewed approval decode, before signing, rejected: %v", e)
	}
	if _, e := readOfflineOwnerFile(approvalPath, 4096); e != nil {
		dirInfo, dirErr := os.Lstat(filepath.Dir(approvalPath))
		fileInfo, fileErr := os.Lstat(approvalPath)
		if dirErr != nil || fileErr != nil {
			t.Fatalf("offline approval pathname or directory stat failed: dir=%v file=%v read=%v", dirErr, fileErr, e)
		}
		t.Fatalf("offline reviewed approval owner-only file rejected: %v; dir perm=%04o dir isDir=%v; file perm=%04o isRegular=%v size=%d rawSize=%d clean=%v abs=%v",
			e, dirInfo.Mode().Perm(), dirInfo.IsDir(), fileInfo.Mode().Perm(), fileInfo.Mode().IsRegular(),
			fileInfo.Size(), len(rawApproval), filepath.Clean(approvalPath) == approvalPath, filepath.IsAbs(approvalPath))
	}
	if _, e := readOfflineOwnerFile(keyPath, 4096); e != nil {
		t.Fatalf("offline independent key owner-only file rejected: %v", e)
	}
	args := []string{
		"-mode=offline-operator-sign-h2", "-sha=" + s.SHA,
		"-run=" + s.Run, "-attempt=" + s.Attempt,
		"-approval-file=" + approvalPath,
		"-operator-key-file=" + keyPath,
		"-polka-file=" + publicPath, "-out=" + out,
	}
	var stdout, stderr bytes.Buffer
	runApproval := func(t *testing.T, wantSuccess bool) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		code := run(args, &stdout, &stderr)
		if wantSuccess && (code != 0 ||
			strings.TrimSpace(stdout.String()) != hex.EncodeToString(authority[:])) {
			t.Fatalf("independent reviewed offline ML-DSA operator approval failed: exit=%d, stderr=%s", code, stderr.String())
		}
		if !wantSuccess && (code == 0 || stdout.Len() != 0) {
			t.Fatalf("untrusted operator context signed an H0/H1/H2 approval: code=%d stdout=%q", code, stdout.String())
		}
	}
	runApproval(t, true)
	fi, err := os.Lstat(out)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		t.Fatal("offline public approval file not exclusively 0600")
	}
	raw, err := os.ReadFile(out)
	if err != nil || bytes.Contains(raw, []byte("BEGIN PRIVATE KEY")) ||
		bytes.Contains(raw, operator.Bytes()) {
		t.Fatal("offline operator private key escaped to signed public enrollment")
	}
	initial := scope{
		SHA: s.SHA, Run: s.Run, Attempt: s.Attempt,
		PinnedGHKeyHash: approved.PinnedGHKeyHash, RequireGHRunnerPolka: true,
	}
	trusted, err := parseProviderOperatorEnrollment(initial,
		hex.EncodeToString(authority[:]), base64.StdEncoding.EncodeToString(bytes.TrimSpace(raw)))
	if err != nil || !trusted.OperatorPinEnrollmentVerified ||
		!trusted.RequireExecutedH2 || !trusted.RequireExecutedProof ||
		trusted.OperatorPinAuthoritySHA256 != authority ||
		trusted.ExecutedParentPin != approved.ExecutedParentPin ||
		trusted.ExecutedParentStateRoot != approved.ExecutedParentStateRoot ||
		trusted.ExecutedTipBlockHash != approved.ExecutedTipBlockHash ||
		trusted.ExecutedTipStateRoot != approved.ExecutedTipStateRoot ||
		trusted.ExecutedH2BlockHash != approved.ExecutedH2BlockHash ||
		trusted.ExecutedH2StateRoot != approved.ExecutedH2StateRoot {
		t.Fatalf("Fly failed to verify signed operator's independently anchored public fingerprint: %v", err)
	}
	if _, err := parseProviderOperatorEnrollment(initial, strings.Repeat("b", 64),
		base64.StdEncoding.EncodeToString(bytes.TrimSpace(raw))); err == nil {
		t.Fatal("Fly accepted a public signed approval with a different provider trust anchor")
	}
	// Existing destination, even the same bytes, must NEVER be replaced.
	runApproval(t, false)
	if os.Remove(out) != nil {
		t.Fatal("remove approved output")
	}
	refusePublic := func(name string, modified []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if os.WriteFile(publicPath, modified, 0600) != nil {
				t.Fatal("alter source public packet")
			}
			defer func() {
				if os.WriteFile(publicPath, public, 0600) != nil {
					t.Error("failed to restore public source packet")
				}
			}()
			runApproval(t, false)
			if _, e := os.Lstat(out); !os.IsNotExist(e) {
				t.Fatal("signed H0/H1/H2 approval despite unauthenticated original GH evidence")
			}
		})
	}
	alterH1 := bundle
	alterH1.H1.Prevotes = append([][]byte(nil), bundle.H1.Prevotes...)
	alterH1.H1.Prevotes[0] = append([]byte(nil), bundle.H1.Prevotes[0]...)
	alterH1.H1.Prevotes[0][len(alterH1.H1.Prevotes[0])-1] ^= 1
	alterH1JSON, err := json.Marshal(alterH1)
	if err != nil {
		t.Fatal(err)
	}
	refusePublic("original H1 PREVOTE signature corrupted", alterH1JSON)
	alterH2 := bundle
	alterH2.H2Precommits = append([][]byte(nil), bundle.H2Precommits...)
	alterH2.H2Precommits[0] = append([]byte(nil), bundle.H2Precommits[0]...)
	alterH2.H2Precommits[0][len(alterH2.H2Precommits[0])-1] ^= 1
	alterH2JSON, err := json.Marshal(alterH2)
	if err != nil {
		t.Fatal(err)
	}
	refusePublic("original H2 PRECOMMIT signature corrupted", alterH2JSON)
	alterTransfer := bundle
	alterTransfer.H1.Candidate.Transfers = append([]pqwire.ExperimentalTransfer(nil), bundle.H1.Candidate.Transfers...)
	alterTransfer.H1.Candidate.Transfers[0].Amount++
	alterTransferJSON, err := json.Marshal(alterTransfer)
	if err != nil {
		t.Fatal(err)
	}
	refusePublic("H1 signed wallet transfer altered", alterTransferJSON)
	alterSource := bundle
	alterSource.H1.SourceSHA = strings.Repeat("b", 40)
	alterSourceJSON, err := json.Marshal(alterSource)
	if err != nil {
		t.Fatal(err)
	}
	refusePublic("authentic original signature packet replayed under foreign SHA", alterSourceJSON)
	refusePublic("trailing second source packet", append(append([]byte(nil), public...), public...))
	refusePublic("ambiguous duplicate H1 source", bytes.Replace(
		public, []byte(`"H1":`), []byte(`"H1":null,"H1":`), 1))
	t.Run("source packet missing", func(t *testing.T) {
		if os.Remove(publicPath) != nil {
			t.Fatal("remove source packet")
		}
		defer func() {
			if os.WriteFile(publicPath, public, 0600) != nil {
				t.Error("restore original public evidence")
			}
		}()
		runApproval(t, false)
	})
	t.Run("source packet 0644", func(t *testing.T) {
		if os.Chmod(publicPath, 0644) != nil {
			t.Fatal("chmod source")
		}
		defer os.Chmod(publicPath, 0600)
		runApproval(t, false)
	})
	t.Run("no public packet argument", func(t *testing.T) {
		original := args[6]
		args[6] = ""
		defer func() { args[6] = original }()
		runApproval(t, false)
	})
	t.Run("source packet symlink", func(t *testing.T) {
		linked := filepath.Join(dir, "source-symlink.json")
		if os.Symlink(publicPath, linked) != nil {
			t.Fatal("symlink source")
		}
		original := args[6]
		args[6] = "-polka-file=" + linked
		defer func() { args[6] = original }()
		runApproval(t, false)
	})
	// Restore original full public proof; no earlier rejection can
	// become persistent when the independently reviewed input is valid.
	if _, err := readOfflineOriginalH2Packet(s,
		operatorTwoHeightPinValues{
			Protocol:  twoHeightPinEnrollmentProtocol,
			SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
			GHRequesterSHA256: approved.PinnedGHKeyHash,
			H0:                approved.ExecutedParentPin, H0StateRoot: approved.ExecutedParentStateRoot,
			H1BlockHash: approved.ExecutedTipBlockHash, H1StateRoot: approved.ExecutedTipStateRoot,
			H2BlockHash: approved.ExecutedH2BlockHash, H2StateRoot: approved.ExecutedH2StateRoot,
		}, publicPath); err != nil {
		t.Fatalf("authentic original source packet failed recovery preflight: %v", err)
	}
	refuse := func(name string, changed offlineH2OperatorApproval) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			altered, e := json.Marshal(changed)
			if e != nil || os.WriteFile(approvalPath, altered, 0600) != nil {
				t.Fatal("change public operator input")
			}
			runApproval(t, false)
			if _, e := os.Lstat(out); !os.IsNotExist(e) {
				t.Fatal("operator signer created output for untrusted H0/H1/H2 context")
			}
		})
	}
	bad := approval
	bad.Protocol = "different-approval-protocol"
	refuse("foreign approval protocol", bad)
	bad = approval
	bad.SourceSHA = strings.Repeat("b", 40)
	refuse("different original SHA", bad)
	bad = approval
	bad.RunID = "12346"
	refuse("different source run", bad)
	bad = approval
	bad.Attempt = "2"
	refuse("replayed run attempt", bad)
	bad = approval
	bad.H0BlockHash = strings.Repeat("0", 64)
	refuse("unreviewed zero genesis H0", bad)
	bad = approval
	bad.H0RosterRoot = strings.ToUpper(bad.H0RosterRoot)
	refuse("noncanonical roster commitment", bad)
	bad = approval
	bad.H1BlockHash = bad.H2BlockHash
	refuse("identical H1 H2 block target", bad)
	bad = approval
	bad.H2StateRoot = bad.H0StateRoot
	refuse("unauthorized H2 state rollback", bad)
	bad = approval
	bad.GHRequesterSHA256 = hex.EncodeToString(authority[:])
	refuse("operator tries to be the original requester", bad)
	bad = approval
	bad.H0BlockHash = bad.H2BlockHash
	refuse("nonzero operator-approved H0 replaced by authentic H2", bad)
	bad = approval
	bad.H0RosterRoot = bad.H2BlockHash
	refuse("nonzero operator-approved original roster replaced", bad)
	bad = approval
	bad.H1StateRoot = bad.H0StateRoot
	bad.H2StateRoot = bad.H0StateRoot
	refuse("matching but incorrect H1 and H2 state roots", bad)
	bad = approval
	bad.H1BlockHash = bad.H0BlockHash
	refuse("nonzero operator-approved H1 target replaced", bad)
	if os.WriteFile(approvalPath, rawApproval, 0600) != nil {
		t.Fatal("restore")
	}
	t.Run("duplicate JSON field", func(t *testing.T) {
		altered := bytes.Replace(rawApproval, []byte(`"Protocol":`), []byte(`"Protocol":null,"Protocol":`), 1)
		if os.WriteFile(approvalPath, altered, 0600) != nil {
			t.Fatal("bad fixture")
		}
		runApproval(t, false)
	})
	t.Run("unexpected operator override", func(t *testing.T) {
		altered := bytes.Replace(rawApproval, []byte(`"Protocol":`), []byte(`"SelfAuthorized":true,"Protocol":`), 1)
		if os.WriteFile(approvalPath, altered, 0600) != nil {
			t.Fatal("bad fixture")
		}
		runApproval(t, false)
	})
	if os.WriteFile(approvalPath, rawApproval, 0600) != nil {
		t.Fatal("restore")
	}
	t.Run("reject GitHub runner as operator", func(t *testing.T) {
		t.Setenv("GITHUB_ACTIONS", "true")
		runApproval(t, false)
	})
	t.Run("reject hosted CI impersonating operator", func(t *testing.T) {
		t.Setenv("CI", "true")
		runApproval(t, false)
	})
	t.Run("reject weak 0644 offline seed", func(t *testing.T) {
		if os.Chmod(keyPath, 0644) != nil {
			t.Fatal("chmod")
		}
		defer os.Chmod(keyPath, 0600)
		runApproval(t, false)
	})
	t.Run("reject symlinked offline approval", func(t *testing.T) {
		linked := filepath.Join(dir, "public-symlink.json")
		if os.Symlink(approvalPath, linked) != nil {
			t.Fatal("link")
		}
		original := args[4]
		args[4] = "-approval-file=" + linked
		defer func() { args[4] = original }()
		runApproval(t, false)
	})
	t.Run("reject symlinked independent operator key", func(t *testing.T) {
		linked := filepath.Join(dir, "key-symlink")
		if os.Symlink(keyPath, linked) != nil {
			t.Fatal("link")
		}
		original := args[5]
		args[5] = "-operator-key-file=" + linked
		defer func() { args[5] = original }()
		runApproval(t, false)
	})
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("unsafe or duplicate administrative approval wrote a public artifact")
	}
	runApproval(t, true)
}
