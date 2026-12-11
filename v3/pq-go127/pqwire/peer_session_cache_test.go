package pqwire

import (
	"crypto/mldsa"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testIssuePeerSession(
	t *testing.T, p testPeerPair, cache *ExperimentalPeerSessionCache,
	ttl time.Duration,
) (ExperimentalPeerRequest, ExperimentalPeerAnswer) {
	t.Helper()
	req, err := cache.IssueExperimentalPeerChallenge(
		p.keys[0], p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), ttl,
	)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := SignExperimentalPeerAnswer(
		p.keys[1], req, p.network, p.epoch, p.root, p.roster,
	)
	if err != nil {
		t.Fatal(err)
	}
	return req, answer
}

func testConsumePeerSession(
	p testPeerPair, cache *ExperimentalPeerSessionCache,
	answer ExperimentalPeerAnswer,
) error {
	return cache.VerifyAndConsumeExperimentalPeerAnswer(
		answer, p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(),
	)
}

func TestV3PeerSessionSingleUseWithTwoRealMLDSASignatures(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	cache := NewExperimentalPeerSessionCache()
	issued, answer := testIssuePeerSession(t, p, cache, time.Minute)
	if issued.Nonce == p.request.Nonce {
		t.Fatal("fresh local session incorrectly recycled a prior challenge")
	}
	if err := testConsumePeerSession(p, cache, answer); err != nil {
		t.Fatalf("genuine locally issued ML-DSA peer answer failed use-once verification: %v", err)
	}
	if err := testConsumePeerSession(p, cache, answer); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("peer answer used twice on the same challenge: %v", err)
	}
	// A second independent challenge remains valid. Consuming the
	// first answer never invalidates an unrelated fresh nonce.
	_, next := testIssuePeerSession(t, p, cache, time.Minute)
	if err := testConsumePeerSession(p, cache, next); err != nil {
		t.Fatalf("a separate newly issued ML-DSA peer session was lost: %v", err)
	}
	if cache.pending == nil || len(cache.pending) != 0 {
		t.Fatal("consumed requests were not erased from bounded table")
	}
}

func TestV3PeerSessionConcurrentReplayAllowsExactlyOneAcceptance(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	cache := NewExperimentalPeerSessionCache()
	_, answer := testIssuePeerSession(t, p, cache, time.Minute)
	const goroutines = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var rejected atomic.Int32
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := testConsumePeerSession(p, cache, answer); err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrExperimentalPeerAuth) {
				rejected.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if succeeded.Load() != 1 || rejected.Load() != goroutines-1 {
		t.Fatalf("parallel same-session signed replay accepted %d times, rejected %d", succeeded.Load(), rejected.Load())
	}
}

func TestV3PeerSessionBadAnswerConsumesNonceBeforeCrypto(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	cache := NewExperimentalPeerSessionCache()
	_, answer := testIssuePeerSession(t, p, cache, time.Minute)
	bad := answer
	bad.ResponderSignature = append([]byte(nil), answer.ResponderSignature...)
	bad.ResponderSignature[3] ^= 0xa5
	if err := testConsumePeerSession(p, cache, bad); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("forged answer accepted: %v", err)
	}
	if err := testConsumePeerSession(p, cache, answer); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("real answer accepted after nonce burned by a forged answer: %v", err)
	}
	// Caller must restart with a genuinely fresh request, not retry an
	// already used or disputed FIPS204 challenge nonce.
	_, renewed := testIssuePeerSession(t, p, cache, time.Minute)
	if err := testConsumePeerSession(p, cache, renewed); err != nil {
		t.Fatal(err)
	}
}

func TestV3PeerSessionBoundedAndExpiryFailClosed(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	for _, ttl := range []time.Duration{0, -time.Nanosecond, maxExperimentalPeerTTL + time.Nanosecond} {
		c := NewExperimentalPeerSessionCache()
		if _, err := c.IssueExperimentalPeerChallenge(
			p.keys[0], p.network, p.epoch, p.root, p.roster,
			p.keys[1].PublicKey().Bytes(), ttl,
		); !errors.Is(err, ErrExperimentalPeerAuth) {
			t.Fatalf("unbounded/invalid session TTL accepted: %v", ttl)
		}
	}
	cache := NewExperimentalPeerSessionCache()
	for i := 0; i < MaxExperimentalPeerPending; i++ {
		if _, err := cache.IssueExperimentalPeerChallenge(
			p.keys[0], p.network, p.epoch, p.root, p.roster,
			p.keys[1].PublicKey().Bytes(), time.Minute,
		); err != nil {
			t.Fatalf("bounded challenge table rejected valid %d/32: %v", i+1, err)
		}
	}
	if _, err := cache.IssueExperimentalPeerChallenge(
		p.keys[0], p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), time.Minute,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatal("challenge issuance bypassed bounded 32-session memory limit")
	}
	expiredCache := NewExperimentalPeerSessionCache()
	_, answer := testIssuePeerSession(t, p, expiredCache, time.Nanosecond)
	time.Sleep(time.Millisecond)
	if err := testConsumePeerSession(p, expiredCache, answer); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("expired authenticated peer session replay accepted: %v", err)
	}
	if _, err := expiredCache.IssueExperimentalPeerChallenge(
		p.keys[0], p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), time.Minute,
	); err != nil {
		t.Fatalf("expired entry could not be replaced by a fresh random nonce: %v", err)
	}
}

func TestV3PeerSessionRejectsWrongExpectedRosterAndNilCache(t *testing.T) {
	p := testMakeExperimentalPeerPair(t)
	var nilCache *ExperimentalPeerSessionCache
	if _, err := nilCache.IssueExperimentalPeerChallenge(
		p.keys[0], p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(), time.Second,
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("nil challenge cache accepted issuance: %v", err)
	}
	if err := nilCache.VerifyAndConsumeExperimentalPeerAnswer(
		p.answer, p.network, p.epoch, p.root, p.roster,
		p.keys[1].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("nil challenge cache accepted peer answer: %v", err)
	}
	cache := NewExperimentalPeerSessionCache()
	_, answer := testIssuePeerSession(t, p, cache, time.Minute)
	wrongRoot := p.root
	wrongRoot[0] ^= 0x80
	if err := cache.VerifyAndConsumeExperimentalPeerAnswer(
		answer, p.network, p.epoch, wrongRoot, p.roster,
		p.keys[1].PublicKey().Bytes(),
	); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("attacker-substituted roster trust pin accepted: %v", err)
	}
	if err := testConsumePeerSession(p, cache, answer); !errors.Is(err, ErrExperimentalPeerAuth) {
		t.Fatalf("failed session was not burned: %v", err)
	}
}

// Compile-time check that callers only need the FIPS204 Go standard library;
// no V2 ECDSA private key, classical libp2p Noise signature, or fallbacks.
var _ *mldsa.PrivateKey
