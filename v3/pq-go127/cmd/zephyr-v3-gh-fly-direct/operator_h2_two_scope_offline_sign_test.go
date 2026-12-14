package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func TestV3GHFlyOfflineTwoScopeH2DeploymentPermitOriginalEvidenceAndAdversaries(t *testing.T) {
	source := scope{
		SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1",
		RequireGHRunnerPolka: true,
	}
	packet, pinned, _ := testOriginalExecutedH1H2TLSFixture(t, source)
	source.PinnedGHKeyHash = pinned.PinnedGHKeyHash
	originalRaw, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	deploymentKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	deployment := scope{
		SHA: source.SHA, Run: "67890", Attempt: "1",
		PinnedGHKeyHash: sha256.Sum256(deploymentKey.PublicKey().Bytes()),
	}
	operator, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	operatorPub := operator.PublicKey().Bytes()
	authority := sha256.Sum256(operatorPub)
	pins := operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: source.SHA, RunID: source.Run, Attempt: source.Attempt,
		GHRequesterSHA256: source.PinnedGHKeyHash,
		H0:                pinned.ExecutedParentPin,
		H0StateRoot:       pinned.ExecutedParentStateRoot,
		H1BlockHash:       pinned.ExecutedTipBlockHash,
		H1StateRoot:       pinned.ExecutedTipStateRoot,
		H2BlockHash:       pinned.ExecutedH2BlockHash,
		H2StateRoot:       pinned.ExecutedH2StateRoot,
	}
	pinTarget, err := operatorTwoHeightPinTarget(pins)
	if err != nil {
		t.Fatal(err)
	}
	sourceWitness, err := pqwire.SignExperimental(
		operator, pqwire.PurposeWitness, source.network(), 0, 2, 0, pinTarget,
	)
	if err != nil {
		t.Fatal(err)
	}
	sourceWire, err := sourceWitness.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	enrollmentRaw, err := json.Marshal(signedOperatorTwoHeightPins{
		Values: pins, OperatorKey: operatorPub, SignedWitness: sourceWire,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	enrollmentHash := sha256.Sum256(enrollmentRaw)
	originalHash := sha256.Sum256(originalRaw)
	review := offlineTwoScopeH2Review{
		Protocol:                     offlineTwoScopeH2ReviewProtocol,
		SourceSHA:                    source.SHA,
		SourceRun:                    source.Run,
		SourceAttempt:                source.Attempt,
		SourceRequesterSHA256:        hex.EncodeToString(source.PinnedGHKeyHash[:]),
		DeploymentSHA:                deployment.SHA,
		DeploymentRun:                deployment.Run,
		DeploymentAttempt:            deployment.Attempt,
		DeploymentRequesterSHA256:    hex.EncodeToString(deployment.PinnedGHKeyHash[:]),
		SourceOperatorEnvelopeSHA256: hex.EncodeToString(enrollmentHash[:]),
		SourceOriginalPacketSHA256:   hex.EncodeToString(originalHash[:]),
		OperatorAuthoritySHA256:      hex.EncodeToString(authority[:]),
		ValidFromUnix:                now.Unix() - 3,
		ValidUntilUnix:               now.Unix() + 600,
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("cannot create owner-only independent operator directory")
	}
	reviewPath := filepath.Join(dir, "human-reviewed-source-and-deployment.json")
	enrollmentPath := filepath.Join(dir, "signed-reviewed-original-h0-h1-h2.json")
	packetPath := filepath.Join(dir, "untrusted-original-six-gh-VMs-h1-h2.json")
	keyPath := filepath.Join(dir, "independent-operator-private.key")
	out := filepath.Join(dir, "public-deployment-run-b-ml-dsa-permit.json")
	reviewRaw, err := json.Marshal(review)
	if err != nil ||
		os.WriteFile(reviewPath, reviewRaw, 0600) != nil ||
		os.WriteFile(enrollmentPath, enrollmentRaw, 0600) != nil ||
		os.WriteFile(packetPath, originalRaw, 0600) != nil ||
		os.WriteFile(keyPath, operator.Bytes(), 0600) != nil {
		t.Fatal("could not write original source fixture and human-reviewed permit")
	}
	t.Setenv("CI", "")
	t.Setenv("GITHUB_ACTIONS", "")
	args := []string{
		"-mode=offline-operator-sign-deployment",
		"-sha=" + deployment.SHA,
		"-run=" + deployment.Run,
		"-attempt=" + deployment.Attempt,
		"-approval-file=" + reviewPath,
		"-source-enrollment-file=" + enrollmentPath,
		"-polka-file=" + packetPath,
		"-operator-key-file=" + keyPath,
		"-out=" + out,
	}
	runPermit := func(wantSuccess bool) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if wantSuccess && (code != 0 ||
			strings.TrimSpace(stdout.String()) != hex.EncodeToString(authority[:])) {
			t.Fatalf("real offline dual-run ML-DSA permit signing failed: code=%d error=%s", code, stderr.String())
		}
		if !wantSuccess && (code == 0 || stdout.Len() != 0) {
			t.Fatalf("unsafe independent deployment review was signed: code=%d stdout=%q", code, stdout.String())
		}
	}
	runPermit(true)
	rawPermit, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(out)
	if err != nil || st.Mode().Perm() != 0600 || !st.Mode().IsRegular() ||
		bytes.Contains(rawPermit, operator.Bytes()) {
		t.Fatal("offline public deployment permit leaked operator seed or wrong output permissions")
	}
	permit, err := decodeStrictTwoScopeH2Permit(rawPermit)
	if err != nil {
		t.Fatal(err)
	}
	if permit.Values.ValidUntilUnix != review.ValidUntilUnix ||
		permit.Values.ValidFromUnix != review.ValidFromUnix ||
		permit.Values.SourceOperatorEnvelopeSHA256 != sha256.Sum256(enrollmentRaw) ||
		permit.Values.SourceOriginalPacketSHA256 != sha256.Sum256(originalRaw) ||
		permit.Values.DeploymentRequesterSHA256 != deployment.PinnedGHKeyHash ||
		!bytes.Equal(permit.OperatorKey, operatorPub) {
		t.Fatal("permit omitted independent approved source, requester, expiry or operator binding")
	}
	if _, err := verifyTwoScopeH2ResearchGate(
		source, deployment, authority, enrollmentRaw, &packet,
		rawPermit, now,
	); err != nil {
		t.Fatalf("Fly shared two-scope cryptographic verifier rejected generated real permit: %v", err)
	}
	// The signer must NEVER overwrite an existing permit (even same bytes).
	runPermit(false)
	if os.Remove(out) != nil {
		t.Fatal("remove generated public permit")
	}
	refuseReview := func(name string, changed offlineTwoScopeH2Review) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(changed)
			if err != nil || os.WriteFile(reviewPath, raw, 0600) != nil {
				t.Fatal("change offline review")
			}
			defer os.WriteFile(reviewPath, reviewRaw, 0600)
			runPermit(false)
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("offline signer exported a public permit despite foreign human review")
			}
		})
	}
	changed := review
	changed.SourceRun = "12346"
	refuseReview("source GH run replay", changed)
	changed = review
	changed.SourceAttempt = "2"
	refuseReview("source GH attempt replay", changed)
	changed = review
	changed.DeploymentRun = "67891"
	refuseReview("deployment OIDC GH run swap", changed)
	changed = review
	changed.DeploymentAttempt = "2"
	refuseReview("deployment GH attempt replay", changed)
	changed = review
	changed.DeploymentSHA = strings.Repeat("b", 40)
	refuseReview("different reviewed deployment SHA", changed)
	changed = review
	changed.SourceSHA = strings.Repeat("b", 40)
	refuseReview("different original SHA", changed)
	changed = review
	changed.SourceRequesterSHA256 = review.DeploymentRequesterSHA256
	refuseReview("same source and deployment GH requester", changed)
	changed = review
	changed.DeploymentRequesterSHA256 = review.OperatorAuthoritySHA256
	refuseReview("operator key reused as deployment requester", changed)
	changed = review
	changed.OperatorAuthoritySHA256 = strings.Repeat("b", 64)
	refuseReview("foreign ML-DSA operator authority", changed)
	changed = review
	changed.SourceOperatorEnvelopeSHA256 = strings.Repeat("b", 64)
	refuseReview("different original operator approval hash", changed)
	changed = review
	changed.SourceOriginalPacketSHA256 = strings.Repeat("b", 64)
	refuseReview("different canonical original packet hash", changed)
	changed = review
	changed.ValidFromUnix = now.Unix() + 3600
	changed.ValidUntilUnix = now.Unix() + 4200
	refuseReview("future operator permit", changed)
	changed = review
	changed.ValidFromUnix = now.Unix() - 1800
	changed.ValidUntilUnix = now.Unix() - 60
	refuseReview("expired operator permit", changed)
	changed = review
	changed.ValidUntilUnix = now.Unix() + 1800
	refuseReview("permit exceeds 20-minute authorization window", changed)
	changed = review
	changed.Protocol = "self-authorized-in-GitHub"
	refuseReview("bad human-reviewed authority protocol", changed)
	refuseFile := func(name, path string, altered []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			previous, err := os.ReadFile(path)
			if err != nil || os.WriteFile(path, altered, 0600) != nil {
				t.Fatal("tamper original public input")
			}
			defer os.WriteFile(path, previous, 0600)
			runPermit(false)
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("signed with tampered original evidence")
			}
		})
	}
	refuseFile("original operator signed enrollment changed",
		enrollmentPath, append(append([]byte(nil), enrollmentRaw...), []byte("{}")...))
	refuseFile("duplicate operator enrollment JSON",
		enrollmentPath, bytes.Replace(enrollmentRaw, []byte(`"Values":`), []byte(`"Values":null,"Values":`), 1))
	refuseFile("original public source packet replaced",
		packetPath, append(append([]byte(nil), originalRaw...), []byte("{}")...))
	tampered := packet
	tampered.H2Prevotes = append([][]byte(nil), packet.H2Prevotes...)
	tampered.H2Prevotes[0] = append([]byte(nil), packet.H2Prevotes[0]...)
	tampered.H2Prevotes[0][len(tampered.H2Prevotes[0])-1] ^= 0x11
	tamperedRaw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	// Even when a reviewed packet hash matches a malformed original proof,
	// actual ML-DSA original PREVOTE verification MUST fail before signing.
	t.Run("bad ML-DSA H2 PREVOTE despite independently reviewed matching hash", func(t *testing.T) {
		altered := review
		h := sha256.Sum256(tamperedRaw)
		altered.SourceOriginalPacketSHA256 = hex.EncodeToString(h[:])
		raw, err := json.Marshal(altered)
		if err != nil || os.WriteFile(reviewPath, raw, 0600) != nil ||
			os.WriteFile(packetPath, tamperedRaw, 0600) != nil {
			t.Fatal("create signature tamper")
		}
		defer os.WriteFile(reviewPath, reviewRaw, 0600)
		defer os.WriteFile(packetPath, originalRaw, 0600)
		runPermit(false)
	})
	t.Run("duplicate JSON review key", func(t *testing.T) {
		altered := bytes.Replace(reviewRaw, []byte(`"Protocol":`), []byte(`"Protocol":null,"Protocol":`), 1)
		if os.WriteFile(reviewPath, altered, 0600) != nil {
			t.Fatal("create duplicate review")
		}
		defer os.WriteFile(reviewPath, reviewRaw, 0600)
		runPermit(false)
	})
	t.Run("hosted GitHub Actions cannot sign", func(t *testing.T) {
		t.Setenv("GITHUB_ACTIONS", "true")
		runPermit(false)
	})
	t.Run("CI cannot impersonate independent operator", func(t *testing.T) {
		t.Setenv("CI", "true")
		runPermit(false)
	})
	t.Run("weak operator private key permissions", func(t *testing.T) {
		if os.Chmod(keyPath, 0644) != nil {
			t.Fatal("chmod operator key")
		}
		defer os.Chmod(keyPath, 0600)
		runPermit(false)
	})
	t.Run("weak public source packet permissions", func(t *testing.T) {
		if os.Chmod(packetPath, 0644) != nil {
			t.Fatal("chmod source")
		}
		defer os.Chmod(packetPath, 0600)
		runPermit(false)
	})
	t.Run("symlinked review", func(t *testing.T) {
		link := filepath.Join(dir, "untrusted-review-symlink.json")
		if os.Symlink(reviewPath, link) != nil {
			t.Fatal("symlink")
		}
		before := args[4]
		args[4] = "-approval-file=" + link
		defer func() { args[4] = before }()
		runPermit(false)
	})
	t.Run("missing source signed enrollment", func(t *testing.T) {
		before := args[5]
		args[5] = "-source-enrollment-file=" + filepath.Join(dir, "missing")
		defer func() { args[5] = before }()
		runPermit(false)
	})
	t.Run("missing original public proof", func(t *testing.T) {
		before := args[6]
		args[6] = ""
		defer func() { args[6] = before }()
		runPermit(false)
	})
	t.Run("same hardlinked operator key and packet must be rejected", func(t *testing.T) {
		linked := filepath.Join(dir, "hardlinked-operator-seed")
		if os.Link(keyPath, linked) != nil {
			t.Fatal("hardlink")
		}
		before := args[6]
		args[6] = "-polka-file=" + linked
		defer func() { args[6] = before }()
		runPermit(false)
	})
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("unsafe operator input resulted in a public permit")
	}
	runPermit(true)
}
