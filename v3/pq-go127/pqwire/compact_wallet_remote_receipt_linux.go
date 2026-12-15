//go:build linux

package pqwire

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
)

const compactWalletCASDomain = "zephyr/v3/research/compact-wallet-remote-cas/1"

// ExperimentalCompactWalletCASReceipt is a short-lived offline verifier
// attestation. It authorizes exactly one record transition, not spending,
// provisioning, a provider token, or any production policy change.
type ExperimentalCompactWalletCASReceipt struct {
	Protocol             string `json:"protocol"`
	OldHex               string `json:"oldHex"`
	NextHex              string `json:"nextHex"`
	ExpiresUnix          uint64 `json:"expiresUnix"`
	VerifierPublicKeyB64 string `json:"verifierPublicKeyB64"`
	SignatureB64         string `json:"signatureB64"`
}

func compactWalletRecordBytes(r ExperimentalCompactWalletRecord) []byte {
	return append(r.payload(), r.Digest[:]...)
}

func compactWalletCASMessage(old, next ExperimentalCompactWalletRecord, expires uint64) []byte {
	out := append([]byte(compactWalletCASDomain), 0)
	out = append(out, compactWalletRecordBytes(old)...)
	out = append(out, compactWalletRecordBytes(next)...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], expires)
	return append(out, n[:]...)
}

// SignPinnedExperimentalCompactWalletCASReceipt first checks the entire
// certified compact transition and intended account path, and the exact
// independently supplied old record. The pinned verifier key is distinct
// from the queried wallet and every council member. This does not prove
// independent custody, nor identify every validator key. No secret is
// sent to the remote store; the caller must authorize the verifier role
// independently, and supply independently authenticated time and pins.
func SignPinnedExperimentalCompactWalletCASReceipt(
	verifier *mldsa.PrivateKey, verifierPin [32]byte,
	now, expires uint64,
	current ExperimentalCompactWalletRecord, expectedNext [32]byte,
	pin ExperimentalGenesisPin, council [][]byte, key []byte,
	previous, next ExperimentalCompactCheckpoint,
	previousCert, nextCert ExperimentalCompactCheckpointCertificate,
	continuity ExperimentalCompactContinuityCertificate, path ExperimentalCompactAccountProof,
) (ExperimentalCompactWalletCASReceipt, error) {
	fail := func() (ExperimentalCompactWalletCASReceipt, error) {
		return ExperimentalCompactWalletCASReceipt{}, ErrExperimentalCompactWalletStore
	}
	if verifier == nil || verifierPin == ([32]byte{}) || now == 0 ||
		expires <= now || expires-now > 300 || expires > (1<<53)-1 ||
		!current.valid() || previous.Tip.Height != current.Height ||
		len(council) < MinExperimentalGenesisAuthorities || len(council) > MaxExperimentalGenesisAuthorities {
		return fail()
	}
	pub := verifier.PublicKey().Bytes()
	if sha256.Sum256(pub) != verifierPin || sha256.Sum256(key) == verifierPin {
		return fail()
	}
	for _, member := range council {
		if sha256.Sum256(member) == verifierPin {
			return fail()
		}
	}
	identity, err := compactWalletIdentity(pin, key)
	if err != nil || identity != current.Identity {
		return fail()
	}
	d, _, err := AdvancePinnedExperimentalCompactAccount(
		pin, council, previous, next, current.DescriptorCommitment, expectedNext,
		previousCert, nextCert, continuity, key, path,
	)
	if err != nil {
		return fail()
	}
	r, err := nextCompactWalletRecord(current, d, expectedNext)
	if err != nil || r.Revision > (1<<53)-1 {
		return fail()
	}
	// Empty FIPS204 context for native WebCrypto interoperability. The
	// message itself contains a unique versioned domain and fixed widths.
	sig, err := verifier.Sign(nil, compactWalletCASMessage(current, r, expires), nil)
	if err != nil || len(sig) != SignatureSize {
		return fail()
	}
	return ExperimentalCompactWalletCASReceipt{
		Protocol:             compactWalletCASDomain,
		OldHex:               hex.EncodeToString(compactWalletRecordBytes(current)),
		NextHex:              hex.EncodeToString(compactWalletRecordBytes(r)),
		ExpiresUnix:          expires,
		VerifierPublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		SignatureB64:         base64.StdEncoding.EncodeToString(sig),
	}, nil
}
