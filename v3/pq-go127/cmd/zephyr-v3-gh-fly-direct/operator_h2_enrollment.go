package main

// Off-path signed H0/H1/H2 trust enrollment is an *admission prerequisite*,
// NOT a substitute for independent genesis, remote custody or a production
// operator registry. No user/peer supplied evidence can enroll itself.
import (
	"bytes"
	"crypto/sha256"
	"encoding/json"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const twoHeightPinEnrollmentProtocol = "zephyr/v3/gh-fly/independent-operator-H0-H1-H2-pins/1"
const twoHeightPinEnrollmentDomain = "zephyr/v3/gh-fly/independent-operator-H0-H1-H2-pins-commitment/1"

// Values are source/run/attempt, original GH request key, H0 AND both heights
// bound by an operator's FIPS 204 signature; the operator signing key's
// fingerprint MUST be pinned out of band by the receiving Fly provider.
// No portion of this structure may be copied into an *expected* fingerprint.
type operatorTwoHeightPinValues struct {
	Protocol          string
	SourceSHA         string
	RunID             string
	Attempt           string
	GHRequesterSHA256 [32]byte
	H0                pqwire.ExperimentalCheckpoint
	H0StateRoot       [32]byte
	H1BlockHash       [32]byte
	H1StateRoot       [32]byte
	H2BlockHash       [32]byte
	H2StateRoot       [32]byte
}

type signedOperatorTwoHeightPins struct {
	Values        operatorTwoHeightPinValues
	OperatorKey   []byte
	SignedWitness []byte
}

// The signed TARGET is not a self-reported block tip: it commits to the full
// immutable enrollment context, not a purported independent trust authority.
func operatorTwoHeightPinTarget(v operatorTwoHeightPinValues) ([32]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return [32]byte{}, rejected
	}
	h := sha256.New()
	h.Write([]byte(twoHeightPinEnrollmentDomain))
	h.Write([]byte{0})
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// enrollOriginalTwoHeightOperatorPins rejects an enrollment unless caller
// provided the expected operator public-key fingerprint OUTSIDE the received
// packet. For future Fly startup, this MUST come from a separately trusted
// provider-side configuration, never GH artifacts, peer JSON, or TLS claims.
// The production-shaped Fly serve CLI currently cannot call this function.
func enrollOriginalTwoHeightOperatorPins(
	s scope, expectedOperatorKeySHA256 [32]byte, in signedOperatorTwoHeightPins,
) (scope, error) {
	refuse := func() (scope, error) { return scope{}, rejected }
	v := in.Values
	// The GH validator's source-run consensus network has a DIFFERENT
	// domain from the GH/Fly transport witness network (s.network()).
	// Never mistake transport identity for a genesis/validator network.
	expectedConsensusNetwork, networkErr := pqwire.OriginalGHRunnerSourceNetwork(s.SHA, s.Run, s.Attempt)
	if networkErr != nil {
		return refuse()
	}
	if !s.ok() || expectedOperatorKeySHA256 == ([32]byte{}) ||
		s.PinnedGHKeyHash == ([32]byte{}) ||
		expectedOperatorKeySHA256 == s.PinnedGHKeyHash ||
		// A partially pre-enrolled scope can carry conflicting trust pins.
		// Never let an operator packet silently overwrite prior authority.
		s.RequireExecutedProof || s.RequireExecutedH2 ||
		s.OperatorPinEnrollmentVerified ||
		s.OperatorPinAuthoritySHA256 != ([32]byte{}) ||
		s.ExecutedParentPin != (pqwire.ExperimentalCheckpoint{}) ||
		s.ExecutedParentStateRoot != ([32]byte{}) ||
		s.ExecutedTipBlockHash != ([32]byte{}) ||
		s.ExecutedTipStateRoot != ([32]byte{}) ||
		s.ExecutedH2BlockHash != ([32]byte{}) ||
		s.ExecutedH2StateRoot != ([32]byte{}) ||
		!s.RequireGHRunnerPolka ||
		len(in.OperatorKey) != pqwire.PublicKeySize ||
		len(in.SignedWitness) != pqwire.WireSize ||
		sha256.Sum256(in.OperatorKey) != expectedOperatorKeySHA256 ||
		v.Protocol != twoHeightPinEnrollmentProtocol ||
		v.SourceSHA != s.SHA || v.RunID != s.Run || v.Attempt != s.Attempt ||
		v.GHRequesterSHA256 != s.PinnedGHKeyHash ||
		// A genuine operator signature must not authorize a foreign
		// ORIGINAL-validator network, even if its transport witness is valid.
		v.H0.Network != expectedConsensusNetwork || v.H0.Height != 0 ||
		v.H0.ActiveEpoch != 0 || v.H0.BlockHash == ([32]byte{}) ||
		v.H0.ActiveRosterRoot == ([32]byte{}) ||
		v.H0StateRoot == ([32]byte{}) ||
		v.H1BlockHash == ([32]byte{}) || v.H1StateRoot == ([32]byte{}) ||
		v.H2BlockHash == ([32]byte{}) || v.H2StateRoot == ([32]byte{}) ||
		v.H1BlockHash == v.H2BlockHash ||
		v.H1StateRoot != v.H2StateRoot {
		return refuse()
	}
	target, err := operatorTwoHeightPinTarget(v)
	if err != nil {
		return refuse()
	}
	w, err := pqwire.ParseBinary(in.SignedWitness)
	if err != nil || w.Purpose != pqwire.PurposeWitness ||
		w.Network != s.network() || w.Epoch != 0 ||
		w.Height != 2 || w.Round != 0 || w.Target != target ||
		!bytes.Equal(w.PublicKey, in.OperatorKey) ||
		w.VerifyCryptographic(s.network(), 0, pqwire.PurposeWitness) != nil {
		return refuse()
	}
	// All off-path authenticated values are installed *atomically* on a
	// fresh, source/run-scoped scope only after the entire proof succeeds.
	s.ExecutedParentPin = v.H0
	s.ExecutedParentStateRoot = v.H0StateRoot
	s.ExecutedTipBlockHash = v.H1BlockHash
	s.ExecutedTipStateRoot = v.H1StateRoot
	s.ExecutedH2BlockHash = v.H2BlockHash
	s.ExecutedH2StateRoot = v.H2StateRoot
	s.RequireExecutedProof = true
	s.RequireExecutedH2 = true
	s.OperatorPinEnrollmentVerified = true
	s.OperatorPinAuthoritySHA256 = expectedOperatorKeySHA256
	return s, nil
}
