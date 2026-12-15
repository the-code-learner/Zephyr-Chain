//go:build linux

package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Public-only candidate material, NOT an independent launch authorization.
// Re-encode the typed verified history rather than copying caller JSON.
func prepareWANMaterial(pinPath, historyPath, voterPath, clientPath string) error {
	refused := errors.New("WAN public material preparation refused")
	var pin pqwire.ExperimentalGenesisPin
	var history pqwire.ExperimentalValidatorHistory
	if decodePublicFile(pinPath, &pin) != nil || decodePublicFile(historyPath, &history) != nil || len(history.Blocks) != 0 {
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
	voter, err := readPublic(voterPath)
	if err != nil {
		return refused
	}
	client, err := readPublic(clientPath)
	if err != nil || bytes.Equal(voter, client) {
		return refused
	}
	member := false
	for _, v := range history.Validators {
		if bytes.Equal(v.PublicKey, client) {
			return refused
		}
		if bytes.Equal(v.PublicKey, voter) {
			member = true
		}
	}
	for _, authority := range history.Council {
		if bytes.Equal(authority, client) {
			return refused
		}
	}
	for _, account := range history.Accounts {
		if bytes.Equal(account.PublicKey, client) {
			return refused
		}
	}
	parent, root, err := pqwire.VerifyPinnedExperimentalGenesis(history.Genesis, pin, history.Council, history.Validators, history.Accounts)
	if err != nil || !member {
		return refused
	}
	record, err := pqwire.NewExperimentalAnchoredValidatorRecord(voter, pin, parent, root)
	if err != nil {
		return refused
	}
	wire, err := record.MarshalBinary()
	if err != nil {
		return refused
	}
	hw, err := json.Marshal(history)
	if err != nil {
		return refused
	}
	b64 := base64.StdEncoding
	if b64.EncodedLen(len(wire)) > 24000 || b64.EncodedLen(len(hw)) > 120000 || b64.EncodedLen(len(client)) != 2604 {
		return refused
	}
	material := struct {
		InitialB64      string `json:"initialB64"`
		HistoryB64      string `json:"historyB64"`
		ClientPublicB64 string `json:"clientPublicB64"`
	}{b64.EncodeToString(wire), b64.EncodeToString(hw), b64.EncodeToString(client)}
	return json.NewEncoder(os.Stdout).Encode(material)
}
