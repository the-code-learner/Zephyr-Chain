//go:build linux

package pqwire

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"
)

func TestV3HybridFloorVerifiedVote(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
	clientKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cert, roots := v3HybridTLSLabCert(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", v3HybridTLSServerConfig(cert, tls.X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	local := NewExperimentalLocalAnchoredFloorStore(floorDir)
	journal := NewExperimentalPeerResponderMemoryJournal()
	go func() {
		defer close(finished)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			_ = ServeExperimentalAnchoredFloorTLSConn(ctx, c.(*tls.Conn), local, g.pin, key.PublicKey().Bytes(), clientKey.PublicKey().Bytes(), serverKey, journal)
		}
	}()
	defer func() {
		cancel()
		listener.Close()
		<-finished
	}()
	newClient := func(k *mldsa.PrivateKey, server []byte) *ExperimentalHybridAnchoredFloorStore {
		t.Helper()
		s, err := NewExperimentalHybridAnchoredFloorStore(listener.Addr().String(), "localhost", roots, g.pin, key.PublicKey().Bytes(), k, server)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := newClient(wrongKey, serverKey.PublicKey().Bytes()).Load(ctx, g.pin, key.PublicKey().Bytes()); err == nil {
		t.Fatal("wrong client identity accepted")
	}
	if _, err := newClient(clientKey, wrongKey.PublicKey().Bytes()).Load(ctx, g.pin, key.PublicKey().Bytes()); err == nil {
		t.Fatal("wrong server identity accepted")
	}
	cfg, err := NewExperimentalV3HybridTLSClientConfig("localhost", roots)
	if err != nil {
		t.Fatal(err)
	}
	bare, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = bare.SetDeadline(time.Now().Add(5 * time.Second))
	if floorTLSWrite(bare, []byte("ZSF3\x01")) != nil || bare.CloseWrite() != nil {
		bare.Close()
		t.Fatal("bare TLS test")
	}
	var response [1]byte
	if n, _ := bare.Read(response[:]); n != 0 {
		bare.Close()
		t.Fatal("bare TLS authorized floor read")
	}
	bare.Close()
	store := newClient(clientKey, serverKey.PublicKey().Bytes())
	v, err := OpenExperimentalStrictValidatorRuntime(ctx, dir, key, r, store)
	if err != nil {
		t.Fatal(err)
	}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal}
	next, e, err := v.VoteAdmitted(ctx, h, c, PurposePrevote, nil, ExperimentalAnchoredHandover)
	if err != nil || next.Journal.Revision != 2 || e.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrevote) != nil ||
		verifyAnchoredFloor(ctx, local, next) != nil {
		t.Fatal("verified vote failed over mutually authenticated hybrid floor", err)
	}
	oldRaw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	newRaw, err := next.MarshalBinary()
	if err != nil || store.CompareAndSwap(ctx, g.pin, key.PublicKey().Bytes(), oldRaw, newRaw) == nil {
		t.Fatal("stale CAS accepted")
	}
	t.Log("ZSA3_MUTUAL_MLDSA_HYBRID_FLOOR_VOTE_PASS")
}
