//go:build linux

// zephyr-v3-floor-research serves one explicitly enrolled remote
// floor. It is not a validator, public production service or HSM.
package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func readFile(path string, limit int64, secret bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit ||
		(secret && st.Mode().Perm() != 0o600) {
		return nil, errors.New("invalid input file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("invalid input size")
	}
	return raw, nil
}

func run() error {
	listen := flag.String("listen", "", "explicit operator-controlled TCP address")
	dir := flag.String("floor-dir", "", "existing enrolled floor directory (0700)")
	expected := flag.String("expected", "", "independently retained exact public ZAR3 record")
	clientPath := flag.String("client-public", "", "raw pinned ML-DSA-65 client public key")
	seedPath := flag.String("responder-seed", "", "raw ML-DSA-65 responder seed (0600)")
	certPath := flag.String("tls-cert", "", "PEM TLS certificate")
	keyPath := flag.String("tls-key", "", "PEM TLS private key (0600)")
	replayDir := flag.String("replay-dir", "", "dedicated responder reservation directory (0700)")
	initReplay := flag.Bool("provision-replay", false, "one-time fresh responder reservation enrollment; do not listen")
	flag.Parse()
	if flag.NArg() != 0 || *dir == "" || *expected == "" || *clientPath == "" || *seedPath == "" || *replayDir == "" {
		return errors.New("explicit enrollment, identity and replay paths required")
	}
	raw, err := readFile(*expected, 64<<10, false)
	if err != nil {
		return errors.New("cannot read expected record")
	}
	record, err := pqwire.ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil {
		return errors.New("invalid expected record")
	}
	client, err := readFile(*clientPath, pqwire.PublicKeySize, false)
	if err != nil || len(client) != pqwire.PublicKeySize {
		return errors.New("invalid client public key")
	}
	seed, err := readFile(*seedPath, mldsa.PrivateKeySize, true)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		clear(seed)
		return errors.New("invalid responder seed")
	}
	server, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	clear(seed)
	if err != nil {
		return errors.New("invalid responder identity")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	store := pqwire.NewExperimentalLocalAnchoredFloorStore(*dir)
	actual, err := store.Load(ctx, record.GenesisPin, record.Journal.ValidatorPublicKey)
	if err != nil || !bytes.Equal(actual, raw) {
		return errors.New("exact independently retained floor required")
	}
	if *initReplay {
		if *listen != "" {
			return errors.New("provisioning must not listen")
		}
		return pqwire.ProvisionExperimentalLocalFloorResponderJournal(*replayDir, record.GenesisPin,
			record.Journal.ValidatorPublicKey, client, server.PublicKey().Bytes())
	}
	journal, err := pqwire.OpenExperimentalLocalFloorResponderJournal(*replayDir, record.GenesisPin,
		record.Journal.ValidatorPublicKey, client, server.PublicKey().Bytes())
	if err != nil {
		return errors.New("existing exact responder reservation namespace required")
	}
	if *listen == "" || *certPath == "" || *keyPath == "" {
		return errors.New("explicit address and TLS files required")
	}
	certPEM, err := readFile(*certPath, 64<<10, false)
	if err != nil {
		return errors.New("invalid TLS certificate file")
	}
	keyPEM, err := readFile(*keyPath, 64<<10, true)
	if err != nil {
		return errors.New("invalid TLS private key file")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil {
		return errors.New("invalid TLS identity")
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{pqwire.ExperimentalV3HybridALPN},
		Certificates:           []tls.Certificate{cert},
		SessionTicketsDisabled: true,
	}
	listener, err := tls.Listen("tcp", *listen, cfg)
	if err != nil {
		return err
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	fmt.Fprintf(os.Stdout, "ZEPHYR_RESEARCH_FLOOR_READY %s\n", listener.Addr())
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		// Bounded sequential service; no unauthenticated control or
		// enrollment route, no automatic retry after uncertain CAS.
		if err := pqwire.ServeExperimentalAnchoredFloorTLSConn(ctx, conn.(*tls.Conn), store, record.GenesisPin,
			record.Journal.ValidatorPublicKey, client, server, journal); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "research floor request refused or transport failed")
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "research floor:", err)
		os.Exit(1)
	}
}
