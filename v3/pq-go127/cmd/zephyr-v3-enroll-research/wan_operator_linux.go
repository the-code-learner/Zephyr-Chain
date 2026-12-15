//go:build linux

package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// No network, stdin or caller-provided digest signing. The operator must
// independently authenticate the public input files before invoking this
// offline command. Local files alone do not prove physical VM provenance.
func signWANFloor(seedPath, initialPath, scopePath, operatorPath, clientPath, responderPath, certPath string, expiry int64) error {
	refused := errors.New("WAN operator enrollment refused")
	now := time.Now()
	if expiry <= now.Unix() || expiry-now.Unix() > 720 {
		return refused
	}
	raw, err := readFile(scopePath, 2048, false)
	if err != nil {
		return refused
	}
	var scope pqwire.ExperimentalWANFloorScope
	if json.Unmarshal(raw, &scope) != nil {
		return refused
	}
	canonical, err := json.Marshal(scope)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return refused
	}
	initial, err := readFile(initialPath, 64<<10, false)
	if err != nil {
		return refused
	}
	record, err := pqwire.ParseExperimentalAnchoredValidatorRecord(initial)
	if err != nil || record.Parent.Height != 0 || record.Journal.Revision != 1 || record.RoundFloor != 0 {
		return refused
	}
	readPublic := func(path string) ([]byte, error) {
		raw, err := readFile(path, pqwire.PublicKeySize, false)
		if err != nil || len(raw) != pqwire.PublicKeySize {
			return nil, refused
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
			return nil, refused
		}
		return raw, nil
	}
	client, err := readPublic(clientPath)
	if err != nil {
		return refused
	}
	responder, err := readPublic(responderPath)
	if err != nil || bytes.Equal(client, responder) || bytes.Equal(client, record.Journal.ValidatorPublicKey) ||
		bytes.Equal(responder, record.Journal.ValidatorPublicKey) {
		return refused
	}
	certPEM, err := readFile(certPath, 64<<10, false)
	if err != nil {
		return refused
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) > 4096 ||
		len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(certPEM), []byte("-----BEGIN CERTIFICATE-----")) {
		return refused
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.PublicKeyAlgorithm != x509.Ed25519 ||
		cert.VerifyHostname("zephyr-floor.invalid") != nil || now.Before(cert.NotBefore) ||
		!time.Unix(expiry, 0).Before(cert.NotAfter) ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
		return refused
	}
	key, err := loadSeed(seedPath)
	if err != nil {
		return refused
	}
	pin, err := readFile(operatorPath, 32, false)
	digest := sha256.Sum256(key.PublicKey().Bytes())
	if err != nil || len(pin) != 32 || !bytes.Equal(pin, digest[:]) ||
		bytes.Equal(key.PublicKey().Bytes(), record.Journal.ValidatorPublicKey) {
		return refused
	}
	v := pqwire.ExperimentalWANFloorPin{
		Scope: scope, RecordSHA256: sha256.Sum256(initial),
		ClientSHA256: sha256.Sum256(client), ResponderSHA256: sha256.Sum256(responder),
		CertificateSHA256: sha256.Sum256(block.Bytes),
		NotBeforeUnix:     now.Unix(), NotAfterUnix: expiry,
	}
	signed, err := pqwire.SignExperimentalWANFloorPin(key, v)
	if err != nil || time.Now().Unix() >= expiry {
		return refused
	}
	// Only the public proof leaves this process. No seed, network call,
	// automatic registration or claim that the input provenance was proven.
	return json.NewEncoder(os.Stdout).Encode(signed)
}

// Public-only verification for the original runner before route setup.
// Output the independently supplied canonical scope only after the actual
// ML-DSA signature, roles, record, certificate and time window verify.
func verifyWANFloor(initialPath, scopePath, operatorPath, clientPath, responderPath, certPath, proofPath string) error {
	refused := errors.New("WAN public enrollment verification refused")
	readCanonical := func(path string, limit int64, dst any) bool {
		raw, err := readFile(path, limit, false)
		if err != nil || json.Unmarshal(raw, dst) != nil {
			return false
		}
		canonical, err := json.Marshal(dst)
		return err == nil && bytes.Equal(bytes.TrimSpace(raw), canonical)
	}
	var scope pqwire.ExperimentalWANFloorScope
	var proof pqwire.ExperimentalSignedWANFloorPin
	if !readCanonical(scopePath, 2048, &scope) || !readCanonical(proofPath, 64<<10, &proof) {
		return refused
	}
	initial, err := readFile(initialPath, 64<<10, false)
	if err != nil {
		return refused
	}
	pinBytes, err := readFile(operatorPath, 32, false)
	if err != nil || len(pinBytes) != 32 {
		return refused
	}
	var pin [32]byte
	copy(pin[:], pinBytes)
	client, err := readFile(clientPath, pqwire.PublicKeySize, false)
	if err != nil {
		return refused
	}
	responder, err := readFile(responderPath, pqwire.PublicKeySize, false)
	if err != nil {
		return refused
	}
	certPEM, err := readFile(certPath, 64<<10, false)
	if err != nil {
		return refused
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(bytes.TrimSpace(certPEM), []byte("-----BEGIN CERTIFICATE-----")) {
		return refused
	}
	if pqwire.VerifyExperimentalWANFloorPin(scope, pin, initial, client, responder, block.Bytes, proof, time.Now()) != nil {
		return refused
	}
	return json.NewEncoder(os.Stdout).Encode(scope)
}
