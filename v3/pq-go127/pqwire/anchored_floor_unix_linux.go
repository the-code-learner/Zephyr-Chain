//go:build linux

package pqwire

import (
	"bytes"
	"context"
	"io"
	"net"
	"syscall"
	"time"
)

const anchoredFloorUnixDeadline = 5 * time.Second

// ExperimentalUnixAnchoredFloorStore is a bounded local IPC adapter for
// one independently installed genesis/key namespace. It authenticates
// the peer's Linux UID via SO_PEERCRED, NOT a remote or PQ identity.
// Both processes and the private socket directory must be trusted.
// It never enrolls keys or repairs journals, and never retries CAS.
type ExperimentalUnixAnchoredFloorStore struct {
	path string
	pin  ExperimentalGenesisPin
	key  []byte
	uid  uint32
}

func NewExperimentalUnixAnchoredFloorStore(path string, pin ExperimentalGenesisPin, key []byte, serverUID uint32) *ExperimentalUnixAnchoredFloorStore {
	return &ExperimentalUnixAnchoredFloorStore{path: path, pin: pin, key: append([]byte(nil), key...), uid: serverUID}
}

func anchoredFloorPeerUID(c *net.UnixConn, uid uint32) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	var sockErr error
	if raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}) != nil || sockErr != nil || cred == nil {
		return false
	}
	return cred.Uid == uid
}

func anchoredFloorUnixBound(ctx context.Context, c *net.UnixConn) (func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrExperimentalFencing
	}
	deadline := time.Now().Add(anchoredFloorUnixDeadline)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if c.SetDeadline(deadline) != nil {
		return nil, ErrExperimentalFencing
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	return func() { stop() }, nil
}

func anchoredFloorWrite(c *net.UnixConn, raw []byte) error {
	n, err := c.Write(raw)
	if err != nil || n != len(raw) {
		return ErrExperimentalFencing
	}
	return nil
}

// One request per connection. The installed namespace is never taken
// from the wire. Exact request length and EOF must be verified before
// any CAS. The operator owns the listener, admission and concurrency
// policy; this function never opens a public or TCP listener.
func ServeExperimentalAnchoredFloorUnixConn(ctx context.Context, c *net.UnixConn, store *ExperimentalLocalAnchoredFloorStore, pin ExperimentalGenesisPin, key []byte, clientUID uint32) error {
	if c == nil {
		return ErrExperimentalFencing
	}
	defer c.Close()
	if store == nil || len(key) != PublicKeySize || !anchoredFloorPeerUID(c, clientUID) {
		return ErrExperimentalFencing
	}
	done, err := anchoredFloorUnixBound(ctx, c)
	if err != nil {
		return err
	}
	defer done()
	raw, err := io.ReadAll(io.LimitReader(c, 5+2*anchoredValidatorWireSize+1))
	if err != nil || ctx.Err() != nil || len(raw) < 5 || !bytes.Equal(raw[:4], []byte("ZSF3")) {
		return ErrExperimentalFencing
	}
	reply, err := applyAnchoredFloorRequest(ctx, store, pin, key, raw)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || anchoredFloorWrite(c, reply) != nil {
		return ErrExperimentalFencing
	}
	return nil
}

// Shared fixed-frame application boundary. Transport authentication and
// complete bounded framing must have succeeded before this function.
func applyAnchoredFloorRequest(ctx context.Context, store *ExperimentalLocalAnchoredFloorStore, pin ExperimentalGenesisPin, key, raw []byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || len(raw) < 5 || !bytes.Equal(raw[:4], []byte("ZSF3")) {
		return nil, ErrExperimentalFencing
	}
	var reply []byte
	switch raw[4] {
	case 1:
		if len(raw) != 5 {
			return nil, ErrExperimentalFencing
		}
		record, err := store.Load(ctx, pin, key)
		if err != nil || len(record) != anchoredValidatorWireSize {
			return nil, ErrExperimentalFencing
		}
		reply = append([]byte("ZSR3\x01"), record...)
	case 2:
		if len(raw) != 5+2*anchoredValidatorWireSize ||
			store.CompareAndSwap(ctx, pin, key, raw[5:5+anchoredValidatorWireSize], raw[5+anchoredValidatorWireSize:]) != nil {
			return nil, ErrExperimentalFencing
		}
		reply = []byte("ZSR3\x02")
	default:
		return nil, ErrExperimentalFencing
	}
	return reply, nil
}

func (s *ExperimentalUnixAnchoredFloorStore) exchange(ctx context.Context, pin ExperimentalGenesisPin, key, request []byte, op byte, replySize int) ([]byte, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.path == "" || pin != s.pin ||
		len(key) != PublicKeySize || !bytes.Equal(key, s.key) {
		return nil, ErrExperimentalFencing
	}
	dialer := net.Dialer{Timeout: anchoredFloorUnixDeadline}
	conn, err := dialer.DialContext(ctx, "unix", s.path)
	if err != nil {
		return nil, ErrExperimentalFencing
	}
	defer conn.Close()
	c, ok := conn.(*net.UnixConn)
	if !ok || !anchoredFloorPeerUID(c, s.uid) {
		return nil, ErrExperimentalFencing
	}
	done, err := anchoredFloorUnixBound(ctx, c)
	if err != nil {
		return nil, err
	}
	defer done()
	if anchoredFloorWrite(c, request) != nil || c.CloseWrite() != nil {
		return nil, ErrExperimentalFencing
	}
	reply, err := io.ReadAll(io.LimitReader(c, int64(replySize+1)))
	if err != nil || ctx.Err() != nil || len(reply) != replySize ||
		!bytes.Equal(reply[:4], []byte("ZSR3")) || reply[4] != op {
		return nil, ErrExperimentalFencing
	}
	return reply[5:], nil
}

func (s *ExperimentalUnixAnchoredFloorStore) Load(ctx context.Context, pin ExperimentalGenesisPin, key []byte) ([]byte, error) {
	raw, err := s.exchange(ctx, pin, key, []byte("ZSF3\x01"), 1, 5+anchoredValidatorWireSize)
	if err != nil {
		return nil, err
	}
	r, err := ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil || r.GenesisPin != pin || !bytes.Equal(r.Journal.ValidatorPublicKey, key) {
		return nil, ErrExperimentalFencing
	}
	return raw, nil
}

func (s *ExperimentalUnixAnchoredFloorStore) CompareAndSwap(ctx context.Context, pin ExperimentalGenesisPin, key, expected, next []byte) error {
	if len(expected) != anchoredValidatorWireSize || len(next) != anchoredValidatorWireSize {
		return ErrExperimentalFencing
	}
	raw := append([]byte("ZSF3\x02"), expected...)
	raw = append(raw, next...)
	_, err := s.exchange(ctx, pin, key, raw, 2, 5)
	return err
}
