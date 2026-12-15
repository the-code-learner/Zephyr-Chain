//go:build linux

package pqwire

import (
	"crypto/mldsa"
	"os"
	"testing"
)

func TestV3LocalFloorResponderReservationReopen(t *testing.T) {
	f := testV3OnlyChain(t)
	pin := f.genesis.pin
	validator := f.validatorA[0].PublicKey().Bytes()
	client, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	server, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	c, s := client.PublicKey().Bytes(), server.PublicKey().Bytes()
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil {
		t.Fatal("private reservation directory")
	}
	if _, err := OpenExperimentalLocalFloorResponderJournal(dir, pin, validator, c, s); err == nil {
		t.Fatal("implicit enrollment")
	}
	if ProvisionExperimentalLocalFloorResponderJournal(dir, pin, validator, c, s) != nil {
		t.Fatal("explicit fresh enrollment")
	}
	j, err := OpenExperimentalLocalFloorResponderJournal(dir, pin, validator, c, s)
	if err != nil {
		t.Fatal(err)
	}
	digest := [32]byte{1}
	if ok, err := j.ReserveExperimentalPeerRequest(digest); err != nil || !ok {
		t.Fatal("first reservation", err)
	}
	reopened, err := OpenExperimentalLocalFloorResponderJournal(dir, pin, validator, c, s)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := reopened.ReserveExperimentalPeerRequest(digest); err == nil || ok {
		t.Fatal("replay after reopen accepted")
	}
	if ok, err := reopened.ReserveExperimentalPeerRequest([32]byte{2}); err != nil || !ok {
		t.Fatal("fresh reservation after reopen", err)
	}
	if ProvisionExperimentalLocalFloorResponderJournal(dir, pin, validator, c, s) == nil {
		t.Fatal("reprovision accepted")
	}
	if _, err := OpenExperimentalLocalFloorResponderJournal(dir, pin, validator, s, c); err == nil {
		t.Fatal("wrong namespace accepted")
	}
	t.Log("ZFR3_LOCAL_RESPONDER_RESERVATION_REOPEN_PASS")
}
