package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// ZRG3 is a separate operator approval of the responder for ONE exact
// already verified A/B permit. It grants no provider or mainnet access.
// Fixed-width wire: magic, valid-from, valid-until, ML-DSA witness.
// The witness binds all fields below; the exact wire hash is also pinned
// out of band by BOTH transport endpoints. No self-enrollment fallback.
const twoScopeResponderGrantDomain = "zephyr/v3/gh-fly/operator-responder-grant/1"
const twoScopeResponderGrantSize = 4 + 8 + 8 + pqwire.WireSize

func twoScopeResponderGrantTarget(g verifiedTwoScopeH2Research, responder [32]byte, from, until int64) [32]byte {
	h := sha256.New()
	h.Write([]byte(twoScopeResponderGrantDomain))
	h.Write([]byte{0})
	for _, x := range [][32]byte{
		g.Source.network(), g.Deployment.network(),
		g.Source.PinnedGHKeyHash, g.Deployment.PinnedGHKeyHash,
		g.Source.OperatorPinAuthoritySHA256, g.PermitHash,
		g.Original.binding, responder,
	} {
		h.Write(x[:])
	}
	var frame [16]byte
	binary.BigEndian.PutUint64(frame[:8], uint64(from))
	binary.BigEndian.PutUint64(frame[8:], uint64(until))
	h.Write(frame[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func twoScopeResponderGrantTimeOK(g verifiedTwoScopeH2Research, from, until int64, now time.Time) bool {
	return !now.IsZero() && from > 0 && from >= g.ValidFromUnix &&
		until > from && until <= g.ValidUntilUnix &&
		now.Unix() >= from && now.Unix() < until
}

// signTwoScopeResponderGrant is an offline research primitive for the
// independently pinned operator that authorized A and B. The caller
// must independently review the responder fingerprint and exact permit
// before invoking it. It reexecutes all A evidence and authenticates
// the signed B permit BEFORE signing; never signs an arbitrary target.
// It does not generate keys, prove independent custody or provision
// an operator trust pin. No durable permit consumption is performed.
func signTwoScopeResponderGrant(
	trust twoScopeTransportTrust, req twoScopeTransportRequest,
	operator *mldsa.PrivateKey, from, until int64, now time.Time,
) ([]byte, error) {
	if operator == nil || trust.ResponderGrantSHA256 != ([32]byte{}) ||
		len(req.ResponderGrant) != 0 || req.Nonce != ([32]byte{}) || len(req.Signature) != 0 ||
		sha256.Sum256(operator.PublicKey().Bytes()) != trust.OperatorSHA256 {
		return nil, rejected
	}
	g, err := verifyTwoScopeTransportPermit(trust, req, now)
	if err != nil || !twoScopeResponderGrantTimeOK(g, from, until, now) {
		return nil, rejected
	}
	target := twoScopeResponderGrantTarget(g, trust.ResponderSHA256, from, until)
	e, err := pqwire.SignExperimental(operator, pqwire.PurposeWitness, g.Deployment.network(), 0, 2, 0, target)
	if err != nil {
		return nil, rejected
	}
	sig, err := e.MarshalBinary()
	if err != nil || len(sig) != pqwire.WireSize {
		return nil, rejected
	}
	out := make([]byte, 20, twoScopeResponderGrantSize)
	copy(out[:4], "ZRG3")
	binary.BigEndian.PutUint64(out[4:12], uint64(from))
	binary.BigEndian.PutUint64(out[12:20], uint64(until))
	return append(out, sig...), nil
}

func verifyTwoScopeResponderGrant(g verifiedTwoScopeH2Research, trust twoScopeTransportTrust, raw []byte, now time.Time) (verifiedTwoScopeH2Research, error) {
	fail := func() (verifiedTwoScopeH2Research, error) { return verifiedTwoScopeH2Research{}, rejected }
	if len(raw) != twoScopeResponderGrantSize || !bytes.Equal(raw[:4], []byte("ZRG3")) ||
		trust.ResponderGrantSHA256 == ([32]byte{}) || sha256.Sum256(raw) != trust.ResponderGrantSHA256 ||
		g.ResponderGrantHash != ([32]byte{}) || g.PermitHash != trust.PermitSHA256 ||
		g.Source.OperatorPinAuthoritySHA256 != trust.OperatorSHA256 {
		return fail()
	}
	from := int64(binary.BigEndian.Uint64(raw[4:12]))
	until := int64(binary.BigEndian.Uint64(raw[12:20]))
	if !twoScopeResponderGrantTimeOK(g, from, until, now) {
		return fail()
	}
	target := twoScopeResponderGrantTarget(g, trust.ResponderSHA256, from, until)
	if verifyTwoScopeTransportSignature(raw[20:], g, trust.OperatorSHA256, target) != nil {
		return fail()
	}
	g.ResponderGrantHash = trust.ResponderGrantSHA256
	// Transport time checks now enforce the shorter grant window.
	g.ValidFromUnix, g.ValidUntilUnix = from, until
	return g, nil
}
