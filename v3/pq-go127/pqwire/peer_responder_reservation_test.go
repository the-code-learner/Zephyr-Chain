package pqwire

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func testSignOnce(p testPeerPair, store ExperimentalPeerResponderReservation, request ExperimentalPeerRequest) (ExperimentalPeerAnswer, error) {
	return SignExperimentalPeerAnswerReserved(
		store, p.keys[1], request, p.network, p.epoch, p.root, p.roster,
	)
}

func TestV3PeerResponderOnceGenuineSignAndReplayRefusal(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	store := NewExperimentalPeerResponderMemoryJournal()
	answer, err := testSignOnce(p, store, p.request)
	if err != nil {
		t.Fatalf("genuine pinned ML-DSA request rejected: %v", err)
	}
	if err := VerifyPinnedExperimentalPeerAnswer(
		answer, p.request, p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(),
	); err != nil {
		t.Fatalf("reserved answer did not verify both real ML-DSA signatures: %v", err)
	}
	if _, err := testSignOnce(p, store, p.request); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("signed requester challenge used twice: %v", err)
	}
	fresh, err := NewExperimentalPeerRequest(
		p.keys[0], p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(),
	)
	if err != nil || fresh.Nonce == p.request.Nonce {
		t.Fatalf("fresh signed request generation failed: %v", err)
	}
	if _, err := testSignOnce(p, store, fresh); err != nil {
		t.Fatalf("second distinct signed request was lost: %v", err)
	}
	if len(store.seen) != 2 {
		t.Fatal("responder did not reserve exactly two independent signed requests")
	}
}

// Even another legitimate committee member cannot substitute its private
// key for the specific responder identity named in the signed request.
func TestV3PeerResponderOnceOtherAuthorizedKeyCannotImpersonate(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	if len(p.keys) < 3 {
		t.Fatal("test requires a separate authorized but unexpected peer key")
	}
	store := NewExperimentalPeerResponderMemoryJournal()
	if _, err := SignExperimentalPeerAnswerReserved(
		store, p.keys[2], p.request, p.network, p.epoch, p.root, p.roster,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("unexpected authorized member impersonated named peer: %v", err)
	}
	if len(store.seen) != 0 {
		t.Fatal("impostor incorrectly burned genuine request before identity verification")
	}
	if _, err := testSignOnce(p, store, p.request); err != nil {
		t.Fatalf("expected genuine responder could not answer after impersonator refusal: %v", err)
	}
}

func TestV3PeerResponderOnceConcurrentSameRequest(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	store := NewExperimentalPeerResponderMemoryJournal()
	const workers = 20
	var won atomic.Int32
	var refused atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := testSignOnce(p, store, p.request); err == nil {
				won.Add(1)
			} else if errors.Is(err, ErrExperimentalPeerAuth) {
				refused.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if won.Load() != 1 || refused.Load() != workers-1 {
		t.Fatalf("same signed request produced %d answers and %d refusals", won.Load(), refused.Load())
	}
	if len(store.seen) != 1 {
		t.Fatal("concurrent caller replay corrupted responder journal")
	}
}

func TestV3PeerResponderOnceInvalidTrustNeverReserves(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	store := NewExperimentalPeerResponderMemoryJournal()
	forged := p.request
	forged.Signature = append([]byte(nil), p.request.Signature...)
	forged.Signature[0] ^= 0x80
	if _, err := testSignOnce(p, store, forged); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("forged signed request accepted: %v", err)
	}
	wrong := p
	wrong.root[0] ^= 0x81
	if _, err := testSignOnce(wrong, store, p.request); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("wrong independent roster trust pin accepted: %v", err)
	}
	if len(store.seen) != 0 {
		t.Fatal("unauthenticated or wrong-root request poisoned valid challenge journal")
	}
	if _, err := testSignOnce(p, store, p.request); err != nil {
		t.Fatalf("valid challenge refused after rejecting forgery: %v", err)
	}
}

type experimentalPeerRefusingJournal struct {
	err error
}

func (j experimentalPeerRefusingJournal) ReserveExperimentalPeerRequest(_ [32]byte) (bool, error) {
	return false, j.err
}

func TestV3PeerResponderOnceAbsentOrFailedReservation(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	var absent *ExperimentalPeerResponderMemoryJournal
	for name, journal := range map[string]ExperimentalPeerResponderReservation{
		"nil interface": nil,
		"typed nil":     absent,
		"explicit deny": experimentalPeerRefusingJournal{},
		"backend error": experimentalPeerRefusingJournal{err: errors.New("unavailable")},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := testSignOnce(p, journal, p.request); !errors.Is(err, ErrExperimentalPeerAuth) {
				t.Fatalf("unreserved responder signed despite missing/failed journal: %v", err)
			}
		})
	}
	if _, err := SignExperimentalPeerAnswerReserved(
		NewExperimentalPeerResponderMemoryJournal(), nil,
		p.request, p.network, p.epoch, p.root, p.roster,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("nil responder private key accepted: %v", err)
	}
}

func TestV3PeerResponderOnceBoundedJournalFailsClosed(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	store := NewExperimentalPeerResponderMemoryJournal()
	for i := 0; i < MaxExperimentalPeerResponderSeen; i++ {
		var d [32]byte
		d[0] = byte(i + 1)
		if ok, err := store.ReserveExperimentalPeerRequest(d); err != nil || !ok {
			t.Fatalf("valid bounded journal reserve %d refused: %v", i, err)
		}
	}
	var extra [32]byte
	extra[1] = 1
	if ok, err := store.ReserveExperimentalPeerRequest(extra); ok || !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatal("bounded test journal silently evicted a used signed request")
	}
	if _, err := testSignOnce(p, store, p.request); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("capacity exhaustion signed a request without reservation: %v", err)
	}
	if len(store.seen) != MaxExperimentalPeerResponderSeen {
		t.Fatal("overflow changed protected replay state")
	}
}

func TestV3PeerResponderExplicitBoundedJournal(t *testing.T) {
	if newExperimentalPeerResponderMemoryJournal(0) != nil ||
		newExperimentalPeerResponderMemoryJournal(4097) != nil {
		t.Fatal("invalid replay journal capacity accepted")
	}
	store := newExperimentalPeerResponderMemoryJournal(128)
	var first [32]byte
	first[0] = 1
	for i := 0; i < 128; i++ {
		var d [32]byte
		d[0] = byte(i + 1)
		if ok, err := store.ReserveExperimentalPeerRequest(d); !ok || err != nil {
			t.Fatal("bounded reservation", i, err)
		}
	}
	var extra [32]byte
	extra[1] = 1
	for _, d := range [][32]byte{first, extra} {
		if ok, err := store.ReserveExperimentalPeerRequest(d); ok || !errors.Is(err, ErrExperimentalPeerAuth) {
			t.Fatal("replay or exhaustion incorrectly accepted", err)
		}
	}
	if len(store.seen) != 128 {
		t.Fatal("journal silently evicted a reservation")
	}
}
