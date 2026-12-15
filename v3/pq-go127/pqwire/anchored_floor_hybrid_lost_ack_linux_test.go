//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type testHybridFloorProcessReady struct {
	Addr string
	Key  []byte
	Cert []byte
	PID  int
}

// This child owns only its ephemeral transport responder key and the
// public floor records. It never receives the validator signing key.
// Deliberate fault: commit the first valid CAS, then block before ACK.
func TestV3HybridFloorLostAckChild(t *testing.T) {
	dir := os.Getenv("ZEPHYR_HYBRID_FLOOR_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(os.Getenv("ZEPHYR_HYBRID_FLOOR_PIN"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	client, err := base64.StdEncoding.DecodeString(os.Getenv("ZEPHYR_HYBRID_FLOOR_CLIENT"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	p, err := newExperimentalFloorChannel(r.GenesisPin, r.Journal.ValidatorPublicKey, client, server.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := v3HybridTLSLabCert(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", v3HybridTLSServerConfig(cert, tls.X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	store := NewExperimentalLocalAnchoredFloorStore(dir)
	if _, err := store.Load(context.Background(), r.GenesisPin, r.Journal.ValidatorPublicKey); err != nil {
		t.Fatal(err)
	}
	var journal ExperimentalPeerResponderReservation = NewExperimentalPeerResponderMemoryJournal()
	normal := os.Getenv("ZEPHYR_HYBRID_FLOOR_NORMAL") == "1"
	if normal {
		replayDir := t.TempDir()
		if os.Chmod(replayDir, 0o700) != nil ||
			ProvisionExperimentalLocalFloorResponderJournal(replayDir, r.GenesisPin, r.Journal.ValidatorPublicKey, client, server.PublicKey().Bytes()) != nil {
			t.Fatal("responder reservation provisioning")
		}
		journal, err = OpenExperimentalLocalFloorResponderJournal(replayDir, r.GenesisPin, r.Journal.ValidatorPublicKey, client, server.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
	}
	events := json.NewEncoder(os.Stdout)
	if events.Encode(testHybridFloorProcessReady{Addr: listener.Addr().String(), Key: server.PublicKey().Bytes(), Cert: cert.Certificate[0], PID: os.Getpid()}) != nil {
		t.Fatal("readiness")
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if normal {
			_ = ServeExperimentalAnchoredFloorTLSConn(context.Background(), conn.(*tls.Conn), store, r.GenesisPin, r.Journal.ValidatorPublicKey, client, server, journal)
			continue
		}
		func() {
			c := conn.(*tls.Conn)
			defer c.Close()
			ctx := context.Background()
			done, err := boundFloorTLS(ctx, c)
			if err != nil {
				return
			}
			defer done()
			if p.admitServer(c, server, journal) != nil {
				return
			}
			raw, err := io.ReadAll(io.LimitReader(c, 5+2*anchoredValidatorWireSize+1))
			if err != nil {
				return
			}
			reply, err := applyAnchoredFloorRequest(ctx, store, r.GenesisPin, r.Journal.ValidatorPublicKey, raw)
			if err != nil {
				return
			}
			if raw[4] == 2 && os.Getenv("ZEPHYR_HYBRID_FLOOR_NORMAL") != "1" {
				if events.Encode("CAS_DURABLE_BEFORE_ACK") != nil {
					t.Fatal("fault readiness")
				}
				// Parent retains the pipe and sends a genuine SIGKILL.
				// No ACK bytes or vote key ever cross this boundary.
				_, _ = io.Copy(io.Discard, os.Stdin)
				return
			}
			if floorTLSWrite(c, reply) == nil {
				_ = c.CloseWrite()
			}
		}()
	}
}

func TestV3HybridFloorProcessDeathBeforeAck(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	start, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	key := f.validatorA[0]
	r, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, start, root)
	if err != nil {
		t.Fatal(err)
	}
	dir, floorDir := t.TempDir(), t.TempDir()
	if os.Chmod(dir, 0o700) != nil || os.Chmod(floorDir, 0o700) != nil ||
		ProvisionExperimentalAnchoredValidator(dir, r, h) != nil ||
		ProvisionLocalExperimentalAnchoredFloor(ctx, floorDir, r, h, false) != nil {
		t.Fatal("separate provisioning")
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
		t.Fatal("write public pin")
	}
	var child *exec.Cmd
	var stdin io.WriteCloser
	stop := func() error {
		if child == nil {
			return nil
		}
		_ = child.Process.Kill()
		err := child.Wait()
		_ = stdin.Close()
		child = nil
		return err
	}
	defer func() { _ = stop() }()
	launch := func() (testHybridFloorProcessReady, *json.Decoder) {
		t.Helper()
		child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV3HybridFloorLostAckChild$")
		child.Env = append(os.Environ(), "ZEPHYR_HYBRID_FLOOR_DIR="+floorDir, "ZEPHYR_HYBRID_FLOOR_PIN="+pinPath,
			"ZEPHYR_HYBRID_FLOOR_CLIENT="+base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()), "ZEPHYR_HYBRID_FLOOR_NORMAL=0")
		out, err := child.StdoutPipe()
		if err != nil {
			child = nil
			t.Fatal(err)
		}
		stdin, err = child.StdinPipe()
		if err != nil {
			child = nil
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			child = nil
			t.Fatal(err)
		}
		dec := json.NewDecoder(out)
		var ready testHybridFloorProcessReady
		if err := dec.Decode(&ready); err != nil || ready.PID != child.Process.Pid || ready.PID == os.Getpid() {
			t.Fatal("child readiness", err)
		}
		return ready, dec
	}
	newClient := func(ready testHybridFloorProcessReady, expectedKey []byte) *ExperimentalHybridAnchoredFloorStore {
		t.Helper()
		cert, err := x509.ParseCertificate(ready.Cert)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		store, err := NewExperimentalHybridAnchoredFloorStore(ready.Addr, "localhost", roots, g.pin, key.PublicKey().Bytes(), client, expectedKey)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	ready, events := launch()
	store := newClient(ready, ready.Key)
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal}
	type voteResult struct {
		record ExperimentalAnchoredValidatorRecord
		vote   Evidence
		err    error
	}
	result := make(chan voteResult, 1)
	go func() {
		next, vote, err := v.VoteAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover)
		result <- voteResult{next, vote, err}
	}()
	var event string
	if err := events.Decode(&event); err != nil || event != "CAS_DURABLE_BEFORE_ACK" {
		t.Fatal("CAS was not durably committed before fault", err)
	}
	err = stop()
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatal("child did not die from SIGKILL", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("unexpected child termination", status)
	}
	select {
	case got := <-result:
		if got.err != ErrExperimentalFencing || got.record.Journal.Revision != 0 || len(got.vote.Signature) != 0 {
			t.Fatal("ambiguous commit released evidence", got.err)
		}
	case <-ctx.Done():
		t.Fatal("vote did not fail after service death")
	}
	snapshot, stopped := v.Snapshot()
	current, err := readAnchoredValidator(dir)
	local := NewExperimentalLocalAnchoredFloorStore(floorDir)
	if !stopped || !equalAnchoredValidator(snapshot, r) || err != nil ||
		current.Journal.Revision != 2 || verifyAnchoredFloor(ctx, local, current) != nil {
		t.Fatal("ambiguous reservation not preserved exactly", err)
	}
	if _, e, err := v.VoteAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover); err != ErrExperimentalFencing || len(e.Signature) != 0 {
		t.Fatal("stopped session retried")
	}
	// A replacement service gets a NEW transport identity. An operator
	// can inspect its public record, but the old identity pin must not
	// silently authorize it or reset the previous signing session.
	replacement, _ := launch()
	if bytes.Equal(replacement.Key, ready.Key) {
		t.Fatal("unexpected reused test responder identity")
	}
	if _, err := newClient(replacement, ready.Key).Load(ctx, g.pin, key.PublicKey().Bytes()); err == nil {
		t.Fatal("replacement responder accepted under old pin")
	}
	readOnly := newClient(replacement, replacement.Key)
	if verifyAnchoredFloor(ctx, readOnly, current) != nil {
		t.Fatal("replacement lost durable record")
	}
	if _, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, snapshot, readOnly); err == nil {
		t.Fatal("old acknowledged snapshot reopened after service death")
	}
	t.Log("ZSA3_HYBRID_FLOOR_SIGKILL_LOST_ACK_PASS")
}
