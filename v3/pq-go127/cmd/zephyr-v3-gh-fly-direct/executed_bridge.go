package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"unicode/utf8"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// This limit bounds a PUBLIC full executed H1 signed transfer, proposer,
// original four signed boot IDs, eight full original vote wires, two 3/4
// indexed phase QCs and four complete original-key polka witnesses. It is
// independent of the historical 100 KB source-challenge proof budget.
const maxExecutedTransportProofBytes = 256 << 10

const executedPacketBindingDomain = "zephyr/v3/gh-fly-direct/verified-executed-H1-packet/1"

// verifyOriginalExecutedBridgeProof is a fail-closed, source-only bridge
// between the executed H1 public bundle and original Fly Go inner hybrid TLS.
// The *received* candidate does not grant itself trusted genesis, account
// state or tip authority. A separately authenticated control-plane must
// have provisioned all FOUR exact pins (parent checkpoint/state, tip state/hash)
// before this method may succeed.
//
// Crucially, current physical Fly runServer sets RequireExecutedProof=false:
// NO real Fly deployment can activate this pathway until a separate reviewed
// authenticated pin distribution design is implemented and explicitly enabled.
func verifyOriginalExecutedBridgeProof(
	s scope, b *pqwire.GHRunnerExecutedPhaseBundle,
) (originalBridgeProof, error) {
	if !s.ok() || !s.RequireGHRunnerPolka || !s.RequireExecutedProof ||
		b == nil || s.ExecutedParentPin.Network == ([32]byte{}) ||
		s.ExecutedParentPin.BlockHash == ([32]byte{}) ||
		s.ExecutedParentPin.ActiveRosterRoot == ([32]byte{}) ||
		s.ExecutedParentStateRoot == ([32]byte{}) ||
		s.ExecutedTipStateRoot == ([32]byte{}) ||
		s.ExecutedTipBlockHash == ([32]byte{}) {
		return originalBridgeProof{}, rejected
	}
	// Bound the canonical public serialization BEFORE paying for FIPS204
	// signature verification or state replay.
	canonical, err := json.Marshal(b)
	if err != nil || len(canonical) == 0 ||
		len(canonical) > maxExecutedTransportProofBytes {
		return originalBridgeProof{}, rejected
	}
	executed, err := pqwire.VerifyOriginalGHRunnerExecutedPhases(
		*b, s.ExecutedParentPin, s.ExecutedParentStateRoot,
		s.ExecutedTipStateRoot, s.SHA, s.Run, s.Attempt,
	)
	if err != nil || executed.ExecutedBlockHash == ([32]byte{}) ||
		executed.ExecutedStateRoot == ([32]byte{}) ||
		executed.ExecutedBlockHash != s.ExecutedTipBlockHash ||
		executed.OriginalRosterRoot != s.ExecutedParentPin.ActiveRosterRoot {
		return originalBridgeProof{}, rejected
	}
	h := sha256.New()
	h.Write([]byte(executedPacketBindingDomain))
	h.Write([]byte{0})
	h.Write(canonical)
	var binding [32]byte
	copy(binding[:], h.Sum(nil))
	return originalBridgeProof{
		prevoteSHA:   executed.PrevoteQCSHA256,
		precommitSHA: executed.PrecommitQCSHA256,
		rosterRoot:   executed.OriginalRosterRoot,
		binding:      binding,
		conditional:  true,
		executed:     true,
		executedHash: executed.ExecutedBlockHash,
		executedRoot: executed.ExecutedStateRoot,
	}, nil
}

// readOriginalExecutedFile is the preflight reader for a subsequent,
// separately reviewed explicit GH-to-Fly executed-block workflow. It
// never provisions a Fly app or Machine and cannot infer trusted pins
// from this file. Strictly refuse nonregular, aliased or growing inputs.
func readOriginalExecutedFile(s scope, filename string) (*pqwire.GHRunnerExecutedPhaseBundle, error) {
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() < 1 || info.Size() > maxExecutedTransportProofBytes {
		return nil, rejected
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, rejected
	}
	defer f.Close()
	openInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openInfo) {
		return nil, rejected
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxExecutedTransportProofBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxExecutedTransportProofBytes {
		return nil, rejected
	}
	after, err := os.Lstat(filename)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(after, info) {
		return nil, rejected
	}
	if rejectAmbiguousBridgeJSON(raw) != nil {
		return nil, rejected
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var bundle pqwire.GHRunnerExecutedPhaseBundle
	if d.Decode(&bundle) != nil || d.Decode(new(any)) != io.EOF {
		return nil, rejected
	}
	if _, err := verifyOriginalExecutedBridgeProof(s, &bundle); err != nil {
		return nil, rejected
	}
	return &bundle, nil
}

// Reject duplicate object keys even at nested signed evidence levels, UTF8
// ambiguity, out-of-budget nesting, trailing JSON and unknown object values.
// The authenticated channel signs canonical RE-ENCODED packets, not attacker
// selected byte spellings, to avoid interpretative differences.
func rejectAmbiguousBridgeJSON(raw []byte) error {
	if len(raw) == 0 || !utf8.Valid(raw) || !json.Valid(raw) {
		return rejected
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 32 {
			return rejected
		}
		token, err := decoder.Token()
		if err != nil {
			return rejected
		}
		d, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			keys := make(map[string]bool)
			for decoder.More() {
				k, err := decoder.Token()
				name, ok := k.(string)
				if err != nil || !ok || keys[name] {
					return rejected
				}
				keys[name] = true
				if walk(depth+1) != nil {
					return rejected
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return rejected
			}
		case '[':
			for decoder.More() {
				if walk(depth+1) != nil {
					return rejected
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return rejected
			}
		default:
			return rejected
		}
		return nil
	}
	if walk(0) != nil {
		return rejected
	}
	if _, err := decoder.Token(); err != io.EOF {
		return rejected
	}
	return nil
}
