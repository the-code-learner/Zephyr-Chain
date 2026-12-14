package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Public canonical H1+H2 original-key packet only; this deliberately excludes
// original GH private seeds, Fly access credentials and independent operator
// H0/H1/H2 trust pins. Strict TLS frame cap is separately enforced by read().
const maxOriginalExecutedTwoHeightTransportBytes = 512 << 10
const executedTwoHeightBindingDomain = "zephyr/v3/gh-fly-direct/verified-executed-H1-H2-packet/1"

// verifyOriginalExecutedTwoHeightBridgeProof is the source-only preflight and
// remote Fly Go reader. It is not callable through production Fly's serve CLI.
// All SIX external trust pins must be provisioned from a different authenticated
// authority BEFORE admission; receiving the values inside b is not enough.
func verifyOriginalExecutedTwoHeightBridgeProof(
	s scope, b *pqwire.GHRunnerExecutedTwoHeightBundle,
) (originalBridgeProof, error) {
	fail := func() (originalBridgeProof, error) { return originalBridgeProof{}, rejected }
	if !s.ok() || b == nil || !s.RequireGHRunnerPolka ||
		!s.RequireExecutedProof || !s.RequireExecutedH2 ||
		!s.OperatorPinEnrollmentVerified ||
		s.OperatorPinAuthoritySHA256 == ([32]byte{}) ||
		s.OperatorPinAuthoritySHA256 == s.PinnedGHKeyHash ||
		s.ExecutedParentPin.Network == ([32]byte{}) ||
		s.ExecutedParentPin.BlockHash == ([32]byte{}) ||
		s.ExecutedParentPin.ActiveRosterRoot == ([32]byte{}) ||
		s.ExecutedParentStateRoot == ([32]byte{}) ||
		s.ExecutedTipStateRoot == ([32]byte{}) ||
		s.ExecutedTipBlockHash == ([32]byte{}) ||
		s.ExecutedH2BlockHash == ([32]byte{}) ||
		s.ExecutedH2StateRoot == ([32]byte{}) {
		return fail()
	}
	// Enrolling a current validator's private key as the "independent"
	// operator authority does not prove separation. Reject it, even when
	// the signed off-path enrollment itself was cryptographically valid.
	for _, original := range b.H1.Boots {
		if sha256.Sum256(original.PublicKey) == s.OperatorPinAuthoritySHA256 {
			return fail()
		}
	}
	canonical, err := json.Marshal(b)
	if err != nil || len(canonical) == 0 ||
		len(canonical) > maxOriginalExecutedTwoHeightTransportBytes {
		return fail()
	}
	result, err := pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight(
		*b, s.ExecutedParentPin, s.ExecutedParentStateRoot,
		s.ExecutedTipBlockHash, s.ExecutedTipStateRoot,
		s.ExecutedH2BlockHash, s.ExecutedH2StateRoot,
		s.SHA, s.Run, s.Attempt,
	)
	if err != nil || result.H1.ExecutedBlockHash != s.ExecutedTipBlockHash ||
		result.H1.ExecutedStateRoot != s.ExecutedTipStateRoot ||
		result.H1.OriginalRosterRoot != s.ExecutedParentPin.ActiveRosterRoot ||
		result.H2BlockHash != s.ExecutedH2BlockHash ||
		result.H2StateRoot != s.ExecutedH2StateRoot {
		return fail()
	}
	h := sha256.New()
	h.Write([]byte(executedTwoHeightBindingDomain))
	h.Write([]byte{0})
	h.Write(canonical)
	var binding [32]byte
	copy(binding[:], h.Sum(nil))
	return originalBridgeProof{
		prevoteSHA:   result.H1.PrevoteQCSHA256,
		precommitSHA: result.H1.PrecommitQCSHA256,
		rosterRoot:   result.H1.OriginalRosterRoot,
		binding:      binding,
		conditional:  true, executed: true, executedH2: true,
		executedHash:   result.H1.ExecutedBlockHash,
		executedRoot:   result.H1.ExecutedStateRoot,
		h2Hash:         result.H2BlockHash,
		h2Root:         result.H2StateRoot,
		h2PrevoteSHA:   result.H2PrevoteQCSHA256,
		h2PrecommitSHA: result.H2PrecommitQCSHA256,
	}, nil
}

// Research-only strict public preflight: read a canonical bundle only after
// independent pins are installed. Never auto-populate trust from this file.
func readOriginalExecutedTwoHeightFile(
	s scope, filename string,
) (*pqwire.GHRunnerExecutedTwoHeightBundle, error) {
	st, err := os.Lstat(filename)
	if err != nil || !st.Mode().IsRegular() ||
		st.Size() <= 0 || st.Size() > maxOriginalExecutedTwoHeightTransportBytes {
		return nil, rejected
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, rejected
	}
	defer f.Close()
	openSt, err := f.Stat()
	if err != nil || !os.SameFile(st, openSt) {
		return nil, rejected
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxOriginalExecutedTwoHeightTransportBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxOriginalExecutedTwoHeightTransportBytes {
		return nil, rejected
	}
	after, err := os.Lstat(filename)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(st, after) ||
		rejectAmbiguousBridgeJSON(raw) != nil {
		return nil, rejected
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var b pqwire.GHRunnerExecutedTwoHeightBundle
	if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF {
		return nil, rejected
	}
	if _, err := verifyOriginalExecutedTwoHeightBridgeProof(s, &b); err != nil {
		return nil, rejected
	}
	return &b, nil
}
