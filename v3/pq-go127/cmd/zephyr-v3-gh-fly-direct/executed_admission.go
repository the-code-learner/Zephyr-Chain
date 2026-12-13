package main

import (
	"bytes"
	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// admitSignedExecutedH1Anchors is source-only; the deployed Fly 'serve' CLI
// intentionally does not call it. Pin keys and exact signed commitments MUST
// originate out of band from trusted operators, not from the GH proof body.
// Distinct software keys do not demonstrate independent human/HSM operators.
func admitSignedExecutedH1Anchors(
	s scope,
	parentAnchor, tipAnchor pqwire.ExperimentalCheckpointAnchor,
	parentPin, tipPin pqwire.ExperimentalAnchorPin,
) (scope, error) {
	fail := func() (scope, error) { return scope{}, rejected }
	if !s.ok() || s.RequireExecutedProof ||
		s.ExecutedParentPin != (pqwire.ExperimentalCheckpoint{}) ||
		s.ExecutedParentStateRoot != ([32]byte{}) ||
		s.ExecutedTipStateRoot != ([32]byte{}) ||
		s.ExecutedTipBlockHash != ([32]byte{}) ||
		parentPin.Role != pqwire.ExperimentalAnchorParent ||
		tipPin.Role != pqwire.ExperimentalAnchorTip ||
		parentPin.Height != 0 || tipPin.Height != 1 ||
		bytes.Equal(parentPin.AuthorityPublicKey, tipPin.AuthorityPublicKey) {
		return fail()
	}
	parent, parentRoot, err := pqwire.VerifyPinnedExperimentalCheckpointAnchor(parentAnchor, parentPin)
	if err != nil {
		return fail()
	}
	tip, tipRoot, err := pqwire.VerifyPinnedExperimentalCheckpointAnchor(tipAnchor, tipPin)
	if err != nil {
		return fail()
	}
	// H1 only. A QC-bound roster handover is outside this research bridge.
	if parent.Network == ([32]byte{}) || parent.Height != 0 ||
		parent.ActiveEpoch != 0 || parent.BlockHash == ([32]byte{}) ||
		parent.ActiveRosterRoot == ([32]byte{}) ||
		tip.Network != parent.Network || tip.Height != 1 ||
		tip.ActiveEpoch != parent.ActiveEpoch ||
		tip.ActiveRosterRoot != parent.ActiveRosterRoot ||
		tip.BlockHash == ([32]byte{}) || tip.BlockHash == parent.BlockHash ||
		parentRoot == ([32]byte{}) || tipRoot == ([32]byte{}) {
		return fail()
	}
	s.RequireGHRunnerPolka = true
	s.RequireExecutedProof = true
	s.ExecutedParentPin = parent
	s.ExecutedParentStateRoot = parentRoot
	s.ExecutedTipStateRoot = tipRoot
	s.ExecutedTipBlockHash = tip.BlockHash
	return s, nil
}
