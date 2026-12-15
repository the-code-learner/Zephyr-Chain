//go:build linux

// zephyr-v3-enroll-research explicitly provisions separate local
// research roles. It never accepts a remote request or opens a listener.
package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func loadSeed(path string) (*mldsa.PrivateKey, error) {
	raw, err := readFile(path, mldsa.PrivateKeySize, true)
	defer clear(raw)
	if err != nil || len(raw) != mldsa.PrivateKeySize {
		return nil, errors.New("invalid local seed")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
}

// Only a public key is emitted, after exclusive seed creation and
// file/directory fsync. No overwrite or automatic deletion on error.
// The operator must independently authorize the generated public key.
func generate(path string) (*mldsa.PrivateKey, error) {
	parent := filepath.Dir(path)
	st, err := os.Lstat(parent)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		return nil, errors.New("private existing seed directory required")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	raw := key.Bytes()
	defer clear(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("exclusive seed creation refused")
	}
	defer f.Close()
	if n, err := f.Write(raw); err != nil || n != len(raw) || f.Sync() != nil || f.Close() != nil {
		return nil, errors.New("seed publication uncertain; inspect locally")
	}
	dir, err := os.Open(parent)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return nil, errors.New("seed directory sync uncertain")
	}
	reopened, err := loadSeed(path)
	if err != nil || !bytes.Equal(reopened.PublicKey().Bytes(), key.PublicKey().Bytes()) {
		return nil, errors.New("seed readback uncertain")
	}
	return key, nil
}

func run() error {
	op := flag.String("operation", "", "generate-key | public-key | enroll-signer | enroll-floor")
	seed := flag.String("seed", "", "local raw ML-DSA-65 seed path (0600)")
	dir := flag.String("directory", "", "dedicated existing empty role directory (0700)")
	expected := flag.String("expected", "", "independently retained exact initial public ZAR3 record")
	historyPath := flag.String("history", "", "public pinned genesis history JSON")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if *op == "generate-key" || *op == "public-key" {
		if *seed == "" || *dir != "" || *expected != "" || *historyPath != "" {
			return errors.New("key operation accepts only seed path")
		}
		var key *mldsa.PrivateKey
		var err error
		if *op == "generate-key" {
			key, err = generate(*seed)
		} else {
			key, err = loadSeed(*seed)
		}
		if err != nil {
			return err
		}
		pub := key.PublicKey().Bytes()
		n, err := os.Stdout.Write(pub)
		if err != nil || n != len(pub) {
			return errors.New("public identity output incomplete")
		}
		return nil
	}
	if (*op != "enroll-signer" && *op != "enroll-floor") || *dir == "" || *expected == "" || *historyPath == "" ||
		(*op == "enroll-signer" && *seed == "") || (*op == "enroll-floor" && *seed != "") {
		return errors.New("explicit role, directory, genesis history and independent record required")
	}
	raw, err := readFile(*expected, 64<<10, false)
	if err != nil {
		return err
	}
	record, err := pqwire.ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil || record.Parent.Height != 0 || record.Journal.Revision != 1 || record.RoundFloor != 0 {
		return errors.New("fresh genesis-only record required")
	}
	raw, err = readFile(*historyPath, 1<<20, false)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var history pqwire.ExperimentalValidatorHistory
	if dec.Decode(&history) != nil || len(history.Blocks) != 0 {
		return errors.New("invalid public genesis history")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing history data")
	}
	// The independently supplied record determines the pins, never
	// a genesis or roster accepted solely from the history file.
	if *op == "enroll-signer" {
		key, err := loadSeed(*seed)
		if err != nil || !bytes.Equal(key.PublicKey().Bytes(), record.Journal.ValidatorPublicKey) {
			return errors.New("local voter identity mismatch")
		}
		return pqwire.ProvisionExperimentalAnchoredValidator(*dir, record, history)
	}
	// Floor enrollment intentionally has no consensus seed input.
	return pqwire.ProvisionLocalExperimentalAnchoredFloor(context.Background(), *dir, record, history, false)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "research enrollment:", err)
		os.Exit(1)
	}
}
