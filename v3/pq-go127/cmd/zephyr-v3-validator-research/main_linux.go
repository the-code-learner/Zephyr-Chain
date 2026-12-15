//go:build linux

// zephyr-v3-validator-research is a one-operation, operator-controlled
// strict signer. It opens no listener and implements no pacemaker.
package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const maxInput = 1 << 20

type request struct {
	Operation string
	Mode      pqwire.ExperimentalAnchoredMode
	History   pqwire.ExperimentalValidatorHistory
	Proposal  pqwire.ExperimentalUncommittedV3Proposal
	Phase     pqwire.Purpose
	QC        *pqwire.ExperimentalPhaseCertificate
	Round     uint64
	Timeouts  []pqwire.ExperimentalRoundTimeoutCertificate
	Tip       pqwire.ExperimentalCheckpoint
	Root      [32]byte
}

type response struct {
	Status string
	Record []byte
	Vote   []byte
}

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
		return nil, errors.New("invalid seed file")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
}

func validRequest(req request) bool {
	if req.Mode < pqwire.ExperimentalAnchoredOrdinary || req.Mode > pqwire.ExperimentalAnchoredActivation {
		return false
	}
	emptyCandidate := req.Proposal.Header == (pqwire.ExperimentalBlockHeader{}) &&
		len(req.Proposal.Transfers) == 0 && len(req.Proposal.Proposal.Signature) == 0 &&
		len(req.Proposal.Proposal.PublicKey) == 0 && req.Proposal.Transition == nil
	emptyTip := req.Tip == (pqwire.ExperimentalCheckpoint{}) && req.Root == ([32]byte{})
	switch req.Operation {
	case "vote":
		return emptyTip && req.Round == 0 &&
			((req.Phase == pqwire.PurposePrevote && req.QC == nil) ||
				(req.Phase == pqwire.PurposePrecommit && req.QC != nil))
	case "propose":
		return emptyTip && req.Phase == 0 && req.QC == nil
	case "timeout":
		return emptyTip && emptyCandidate && req.Phase == 0 && req.QC == nil
	case "advance":
		return emptyCandidate && req.Phase == 0 && req.QC == nil && req.Round == 0 && len(req.Timeouts) == 0
	default:
		return false
	}
}

// Canonical public JSON avoids duplicate fields and conflicting encodings.
// Both independent inputs and the signed packet are local files, never
// obtained from stdin or a remote floor response.
func readCanonicalJSON(path string, dst any) error {
	raw, err := readFile(path, 64<<10, false)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return errors.New("invalid public enrollment JSON")
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return errors.New("noncanonical public enrollment JSON")
	}
	return nil
}

func run() error {
	dir := flag.String("journal-dir", "", "existing enrolled local signer directory (0700)")
	expected := flag.String("expected", "", "independently retained exact public ZAR3 record")
	voterPath := flag.String("voter-seed", "", "local ML-DSA-65 consensus seed (0600)")
	clientPath := flag.String("client-seed", "", "separate ML-DSA-65 floor client seed (0600)")
	serverPath := flag.String("server-public", "", "pinned raw floor responder public key")
	addr := flag.String("floor-address", "", "operator-pinned floor TCP endpoint")
	hostname := flag.String("floor-hostname", "", "verified TLS server hostname")
	rootPath := flag.String("tls-root", "", "independently installed PEM trust roots")
	wanScope := flag.String("wan-scope", "", "independently installed canonical original-run scope JSON")
	wanOperator := flag.String("wan-operator-pin", "", "independently installed raw 32-byte operator fingerprint")
	wanInitial := flag.String("wan-initial", "", "independently retained initial public ZAR3 record")
	wanProof := flag.String("wan-proof", "", "canonical signed WAN floor pin JSON")
	flag.Parse()
	wan := *wanScope != "" || *wanOperator != "" || *wanInitial != "" || *wanProof != ""
	if wan && (*wanScope == "" || *wanOperator == "" || *wanInitial == "" || *wanProof == "" || *hostname != "zephyr-floor.invalid") {
		return errors.New("complete independent WAN enrollment required")
	}
	if flag.NArg() != 0 || *dir == "" || *expected == "" || *voterPath == "" || *clientPath == "" ||
		*serverPath == "" || *addr == "" || *hostname == "" || *rootPath == "" {
		return errors.New("explicit existing identity and floor configuration required")
	}
	// Consume one bounded request to EOF before opening any signing
	// handle. No streaming commands, network ingress or raw target API.
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
	if err != nil || len(raw) > maxInput {
		return errors.New("invalid request size")
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		return errors.New("invalid request")
	}
	if _, err := dec.Token(); err != io.EOF || !validRequest(req) {
		return errors.New("invalid or mixed operation")
	}
	raw, err = readFile(*expected, 64<<10, false)
	if err != nil {
		return errors.New("invalid opening record file")
	}
	record, err := pqwire.ParseExperimentalAnchoredValidatorRecord(raw)
	if err != nil {
		return errors.New("invalid opening record")
	}
	voter, err := loadSeed(*voterPath)
	if err != nil || !bytes.Equal(voter.PublicKey().Bytes(), record.Journal.ValidatorPublicKey) {
		return errors.New("invalid voter identity")
	}
	client, err := loadSeed(*clientPath)
	if err != nil {
		return errors.New("invalid floor client identity")
	}
	server, err := readFile(*serverPath, pqwire.PublicKeySize, false)
	if err != nil || len(server) != pqwire.PublicKeySize {
		return errors.New("invalid pinned responder identity")
	}
	certPEM, err := readFile(*rootPath, 64<<10, false)
	if err != nil {
		return errors.New("invalid trust roots")
	}
	var store *pqwire.ExperimentalHybridAnchoredFloorStore
	var expiry time.Time
	if wan {
		var scope pqwire.ExperimentalWANFloorScope
		var proof pqwire.ExperimentalSignedWANFloorPin
		if readCanonicalJSON(*wanScope, &scope) != nil || readCanonicalJSON(*wanProof, &proof) != nil || scope.Address != *addr {
			return errors.New("invalid WAN scope or proof")
		}
		pin, err := readFile(*wanOperator, 32, false)
		if err != nil || len(pin) != 32 {
			return errors.New("invalid independent operator pin")
		}
		initial, err := readFile(*wanInitial, 64<<10, false)
		if err != nil {
			return errors.New("invalid independent initial record")
		}
		opening, err := pqwire.ParseExperimentalAnchoredValidatorRecord(initial)
		if err != nil || opening.GenesisPin != record.GenesisPin ||
			!bytes.Equal(opening.Journal.ValidatorPublicKey, record.Journal.ValidatorPublicKey) {
			return errors.New("WAN initial and current signer namespace mismatch")
		}
		cert, rest := pem.Decode(certPEM)
		if cert == nil || cert.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return errors.New("exact WAN TLS leaf required")
		}
		store, err = pqwire.NewExperimentalOperatorPinnedWANFloorStore(scope, [32]byte(pin), initial, client, server, cert.Bytes, proof, time.Now())
		if err != nil {
			return errors.New("WAN enrollment refused")
		}
		expiry = time.Unix(proof.Values.NotAfterUnix, 0)
	} else {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(certPEM) {
			return errors.New("invalid trust roots")
		}
		store, err = pqwire.NewExperimentalHybridAnchoredFloorStore(*addr, *hostname, roots, record.GenesisPin,
			record.Journal.ValidatorPublicKey, client, server)
		if err != nil {
			return errors.New("invalid floor configuration")
		}
	}
	sigctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	deadline := time.Now().Add(45 * time.Second)
	if wan && expiry.Before(deadline) {
		deadline = expiry
	}
	ctx, cancel := context.WithDeadline(sigctx, deadline)
	defer cancel()
	// No legacy or local-only constructor. Every invocation requires
	// the exact independently retained record and a certified session.
	v, err := pqwire.OpenExperimentalRoundCertifiedValidatorRuntime(ctx, *dir, voter, record, store)
	if err != nil {
		return errors.New("exact signer and remote floor required")
	}
	var next pqwire.ExperimentalAnchoredValidatorRecord
	var vote pqwire.Evidence
	switch req.Operation {
	case "vote":
		next, vote, err = v.VoteRoundAdmitted(ctx, req.History, req.Proposal, req.Phase, req.QC, req.Mode, req.Timeouts)
	case "propose":
		next, vote, err = v.ProposeRoundAdmitted(ctx, req.History, req.Proposal, req.Round, req.Mode, req.Timeouts)
	case "timeout":
		next, vote, err = v.TimeoutRoundAdmitted(ctx, req.History, req.Round, req.Mode, req.Timeouts)
	case "advance":
		next, err = v.Advance(ctx, req.History, req.Tip, req.Root, req.Mode)
	}
	if err == pqwire.ErrExperimentalVoteAdmission {
		return json.NewEncoder(os.Stdout).Encode(response{Status: "rejected"})
	}
	if err != nil {
		return errors.New("operation fenced; inspect independent state before reopening")
	}
	reply := response{Status: "ok"}
	reply.Record, err = next.MarshalBinary()
	if err != nil {
		return errors.New("confirmed record serialization failed")
	}
	if req.Operation != "advance" {
		reply.Vote, err = vote.MarshalBinary()
		if err != nil {
			return errors.New("confirmed evidence serialization failed")
		}
	}
	// A lost stdout response is ambiguous. Never retry automatically.
	return json.NewEncoder(os.Stdout).Encode(reply)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "research validator:", err)
		os.Exit(1)
	}
}
