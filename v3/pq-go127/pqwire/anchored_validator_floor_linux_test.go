//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"os"
	"testing"
)

// In-process test double ONLY: not an independently durable store.
type testAnchoredFloorStore struct {
	dir    string
	pin    ExperimentalGenesisPin
	key    []byte
	raw    []byte
	mode   string
	writes int
}

func newTestAnchoredFloorStore(t *testing.T, dir string, r ExperimentalAnchoredValidatorRecord) *testAnchoredFloorStore {
	t.Helper()
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return &testAnchoredFloorStore{dir: dir, pin: r.GenesisPin, key: append([]byte(nil), r.Journal.ValidatorPublicKey...), raw: raw}
}

func (s *testAnchoredFloorStore) Load(ctx context.Context, pin ExperimentalGenesisPin, key []byte) ([]byte, error) {
	if ctx.Err() != nil || pin != s.pin || !bytes.Equal(key, s.key) {
		return nil, ErrExperimentalFencing
	}
	if s.mode == "stale-read" && s.writes != 0 {
		return nil, ErrExperimentalFencing
	}
	return append([]byte(nil), s.raw...), nil
}

func (s *testAnchoredFloorStore) CompareAndSwap(ctx context.Context, pin ExperimentalGenesisPin, key, expected, next []byte) error {
	if ctx.Err() != nil || pin != s.pin || !bytes.Equal(key, s.key) || !bytes.Equal(expected, s.raw) || s.mode == "reject" {
		return ErrExperimentalFencing
	}
	// The actual local record must already have been committed.
	current, err := readAnchoredValidator(s.dir)
	if err != nil {
		return err
	}
	raw, err := current.MarshalBinary()
	if err != nil || !bytes.Equal(raw, next) {
		return ErrExperimentalFencing
	}
	s.raw = append([]byte(nil), next...)
	s.writes++
	if s.mode == "lost-ack" {
		return ErrExperimentalFencing
	}
	return nil
}

func TestV3AnchoredIndependentFloorRefusesUnconfirmedVotes(t *testing.T) {
	f := testV3OnlyChain(t)
	g := f.genesis
	ctx := context.Background()
	start, root, err := VerifyPinnedExperimentalGenesis(g.cert, g.pin, g.council, f.rosterA, f.accounts)
	if err != nil {
		t.Fatal(err)
	}
	h := ExperimentalValidatorHistory{Genesis: g.cert, Council: g.council, Validators: f.rosterA, Accounts: f.accounts}
	block := f.proposed[0]
	c := ExperimentalUncommittedV3Proposal{
		Header: block.Executed.Header, Transfers: block.Executed.Transfers,
		Transition: block.Executed.Transition, Proposal: block.Proposal,
	}
	key := f.validatorA[0]
	initial, err := NewExperimentalAnchoredValidatorRecord(key.PublicKey().Bytes(), g.pin, start, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"reject", "lost-ack", "stale-read", "ok"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if os.Chmod(dir, 0o700) != nil || ProvisionExperimentalAnchoredValidator(dir, initial, h) != nil {
				t.Fatal("genesis provisioning")
			}
			store := newTestAnchoredFloorStore(t, dir, initial)
			store.mode = mode
			if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dir, initial, nil); err == nil {
				t.Fatal("missing floor accepted")
			}
			v, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dir, initial, store)
			if err != nil {
				t.Fatal(err)
			}
			r, e, err := v.SignHandoverPrevote(ctx, key, h, c)
			if mode == "ok" {
				if err != nil || r.Journal.Revision != 2 || store.writes != 1 ||
					verifyAnchoredFloor(ctx, store, r) != nil ||
					e.VerifyCryptographic(start.Network, start.ActiveEpoch, PurposePrevote) != nil {
					t.Fatal("confirmed floor did not release a valid vote", err)
				}
			} else if err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
				t.Fatal("unconfirmed floor released evidence")
			}
			if _, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, dir, initial, store); err == nil {
				t.Fatal("stale opening record accepted after attempted write")
			}
			if r, e, err := v.SignHandoverPrevote(ctx, key, h, c); err == nil || r.Journal.Revision != 0 || len(e.Signature) != 0 {
				t.Fatal("consumed handle released a second vote")
			}
			current, err := readAnchoredValidator(dir)
			if err != nil || current.Journal.Revision != 2 || current.PreviousDigest != initial.Digest {
				t.Fatal("local reservation rolled back", err)
			}
		})
	}
}
