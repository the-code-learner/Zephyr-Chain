// zephyr-v3-lab-signer runs ONE disposable V3 FIPS204 validator process.
// It is ONLY for local loopback devnets: it is not a trusted BFT node,
// durable signer, authenticated TLS service, production key store or mainnet.
package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const maxLabRequestBytes = 1 << 20

var errLabRefusal = errors.New("V3 disposable laboratory signer refused unsafe signing intent")

type signerIdentity struct {
	Addr       string `json:"addr"`
	PublicKey  []byte `json:"public_key_b64"`
	PID        int    `json:"pid"`
	Production bool   `json:"production"`
}

type signerConfig struct {
	Network [32]byte           `json:"network"`
	Epoch   uint64             `json:"epoch"`
	Height  uint64             `json:"height"`
	Roster  []pqwire.Validator `json:"roster"`
}

type phaseRequest struct {
	Round     uint64   `json:"round"`
	Target    [32]byte `json:"target"`
	PrevoteQC []byte   `json:"prevote_qc,omitempty"`
}

type signedReply struct {
	Evidence []byte `json:"evidence"`
}

type signer struct {
	mu         sync.Mutex
	key        *mldsa.PrivateKey
	configured bool
	state      pqwire.ExperimentalConservativeLock
	root       [32]byte
	roster     []pqwire.Validator
}

func newLabSigner() (*signer, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, errLabRefusal
	}
	return &signer{key: key}, nil
}

// decodeLabRequest bounds all read work, rejects additional JSON values and
// unknown fields. No external network or persistence is accepted.
func decodeLabRequest(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Method != http.MethodPost || r.Body == nil {
		return errLabRefusal
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLabRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errLabRefusal
	}
	if _, err := dec.Token(); err != io.EOF {
		return errLabRefusal
	}
	return nil
}

func labJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		// Network failure is never interpreted as a signed success.
		return
	}
}

func labFail(w http.ResponseWriter) {
	http.Error(w, "V3 disposable lab signing refused; not a production protocol", http.StatusConflict)
}

func (s *signer) handlers() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			labFail(w)
			return
		}
		labJSON(w, signerIdentity{
			PublicKey: s.key.PublicKey().Bytes(), PID: os.Getpid(), Production: false,
		})
	})
	mux.HandleFunc("/configure", func(w http.ResponseWriter, r *http.Request) {
		var c signerConfig
		if decodeLabRequest(w, r, &c) != nil {
			labFail(w)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.configured || c.Height == 0 || c.Network == ([32]byte{}) {
			labFail(w)
			return
		}
		root, err := pqwire.RosterCommitment(c.Network, c.Epoch, c.Roster)
		if err != nil {
			labFail(w)
			return
		}
		member := false
		for _, v := range c.Roster {
			if bytes.Equal(v.PublicKey, s.key.PublicKey().Bytes()) {
				member = true
			}
		}
		if !member {
			labFail(w)
			return
		}
		state, err := pqwire.NewExperimentalConservativeLock(c.Network, c.Epoch, c.Height)
		if err != nil {
			labFail(w)
			return
		}
		s.state, s.root = state, root
		s.roster = append([]pqwire.Validator(nil), c.Roster...)
		s.configured = true // ONE TIME ONLY: no reconfig/rollback within PID.
		labJSON(w, struct {
			RosterRoot [32]byte `json:"roster_root"`
			Production bool     `json:"production"`
		}{root, false})
	})
	for _, purpose := range []pqwire.Purpose{pqwire.PurposePrevote, pqwire.PurposePrecommit} {
		purpose := purpose
		endpoint := "/prevote"
		if purpose == pqwire.PurposePrecommit {
			endpoint = "/precommit"
		}
		mux.HandleFunc(endpoint, func(w http.ResponseWriter, r *http.Request) {
			var request phaseRequest
			if decodeLabRequest(w, r, &request) != nil || request.Target == ([32]byte{}) {
				labFail(w)
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if !s.configured {
				labFail(w)
				return
			}
			var next pqwire.ExperimentalConservativeLock
			var err error
			if purpose == pqwire.PurposePrevote {
				if len(request.PrevoteQC) != 0 {
					labFail(w)
					return
				}
				next, err = pqwire.AuthorizeExperimentalPrevoteIntent(s.state, request.Round, request.Target)
			} else {
				cert, parseErr := pqwire.ParseExperimentalPhaseCertificate(request.PrevoteQC)
				if parseErr != nil || cert.Round != request.Round || cert.Target != request.Target {
					labFail(w)
					return
				}
				next, err = pqwire.AuthorizeExperimentalPrecommitIntent(s.state, cert, s.root, s.roster)
			}
			if err != nil {
				labFail(w)
				return
			}
			// Reserve local in-process state BEFORE creating any signature.
			// This is ephemeral! Restart destroys it: NEVER use real funds,
			// reusable production keys or an open network with this signer.
			s.state = next
			e, err := pqwire.SignExperimental(
				s.key, purpose, s.state.Network, s.state.Epoch,
				s.state.Height, request.Round, request.Target,
			)
			if err != nil {
				labFail(w)
				return
			}
			raw, err := e.MarshalBinary()
			if err != nil {
				labFail(w)
				return
			}
			labJSON(w, signedReply{Evidence: raw})
		})
	}
	return mux
}

// serveLabSigner refuses every public/WAN binding. Four separate OS
// processes on 127.0.0.1 are a real multi-process TCP test, NOT independently
// owned machines or authenticated TLS/Noise transport.
func serveLabSigner(listener net.Listener, ready io.Writer) error {
	tcp, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return errLabRefusal
	}
	s, err := newLabSigner()
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler: s.handlers(), ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 7 * time.Second, WriteTimeout: 7 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	if err := json.NewEncoder(ready).Encode(signerIdentity{
		Addr: listener.Addr().String(), PublicKey: s.key.PublicKey().Bytes(),
		PID: os.Getpid(), Production: false,
	}); err != nil {
		return err
	}
	return server.Serve(listener)
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "-ephemeral-loopback-only" {
		fmt.Fprintln(os.Stderr, "V3 experimental disposable loopback signer only; no mainnet/production mode")
		os.Exit(2)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot create V3-only local lab TCP listener")
		os.Exit(2)
	}
	defer listener.Close()
	if err := serveLabSigner(listener, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "V3 lab-only signer closed")
		os.Exit(2)
	}
}
