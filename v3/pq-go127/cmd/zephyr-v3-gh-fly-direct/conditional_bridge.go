package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// This is a research-only GH/Fly source-run proof: the self-assembled GH
// roster is NOT trusted genesis, the CI challenge is NOT an executed block,
// and the short-lived sender key is NOT a durable validator custody key.
//
// A separate OIDC-enrolled GH transport signer endorses the ENTIRE public
// proof via a signed PREVOTE bound to the exact inner hybrid TLS exporter
// and per-connection nonce. Never trust a roster supplied only by the peer.
// The original source exporter emits at most 100,000 public JSON bytes;
// transport adds a separately signed FIPS204 requester vote and metadata.
const maxOriginalTransportProofBytes = 100000

type originalBridgeProof struct {
	prevoteSHA     [32]byte
	precommitSHA   [32]byte
	rosterRoot     [32]byte
	binding        [32]byte
	conditional    bool
	executed       bool
	executedHash   [32]byte
	executedRoot   [32]byte
	executedH2     bool
	h2Hash         [32]byte
	h2Root         [32]byte
	h2PrevoteSHA   [32]byte
	h2PrecommitSHA [32]byte
}

func (p originalBridgeProof) bindingBytes() []byte {
	if p.binding == ([32]byte{}) {
		return nil
	}
	return p.binding[:]
}

// verifyOriginalBridgeProof rejects mixing the legacy PREVOTE-only packet
// with the new same-original-key conditional PRECOMMIT packet. The complete
// independently verified packet is hashed for the inner TLS signed transcript;
// replacing any witness or vote invalidates the transport endorsement.
func verifyOriginalBridgeProof(
	s scope, legacy *pqwire.GHRunnerPolkaBundle,
	conditional *pqwire.GHRunnerConditionalPhaseBundle,
) (originalBridgeProof, error) {
	var out originalBridgeProof
	if !s.ok() || (legacy == nil) == (conditional == nil) {
		return out, rejected
	}
	var value any
	if conditional != nil {
		prevote, precommit, root, err := pqwire.VerifyOriginalGHRunnerConditionalPhases(
			*conditional, s.SHA, s.Run, s.Attempt,
		)
		if err != nil {
			return out, rejected
		}
		out.prevoteSHA, out.precommitSHA, out.rosterRoot = prevote, precommit, root
		out.conditional = true
		value = conditional
	} else {
		prevote, root, err := pqwire.VerifyOriginalGHRunnerPolka(
			*legacy, s.SHA, s.Run, s.Attempt,
		)
		if err != nil {
			return out, rejected
		}
		out.prevoteSHA, out.rosterRoot = prevote, root
		value = legacy
	}
	canonical, err := json.Marshal(value)
	if err != nil || len(canonical) == 0 || len(canonical) > maxOriginalTransportProofBytes {
		return originalBridgeProof{}, rejected
	}
	out.binding = sha256.Sum256(canonical)
	return out, nil
}

// The public file is bounded and strictly decoded. No private seed is ever
// accepted from a GH artifact, and no caller-provided path is trusted.
func readOriginalConditionalFile(
	s scope, filename string,
) (*pqwire.GHRunnerConditionalPhaseBundle, error) {
	st, err := os.Lstat(filename)
	if err != nil || !st.Mode().IsRegular() ||
		st.Size() <= 0 || st.Size() > maxOriginalTransportProofBytes {
		return nil, rejected
	}
	raw, err := os.ReadFile(filename)
	if err != nil || len(raw) == 0 || len(raw) > maxOriginalTransportProofBytes {
		return nil, rejected
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var bundle pqwire.GHRunnerConditionalPhaseBundle
	if decoder.Decode(&bundle) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, rejected
	}
	if _, err := verifyOriginalBridgeProof(s, nil, &bundle); err != nil {
		return nil, rejected
	}
	return &bundle, nil
}
