package pqwire

import "math"

// ExperimentalPendingRosterActivation describes an OLD-roster certified
// handover block and the authorized roster for its next height. It is
// NOT a finality receipt, wallet account proof or evidence that the new
// roster has voted. There is deliberately no account snapshot or
// permission to sign in this public return type.
type ExperimentalPendingRosterActivation struct {
	Parent             ExperimentalCheckpoint
	ParentStateRoot    [32]byte
	PreviousEpoch      uint64
	PreviousRosterRoot [32]byte
	ActivationHeight   uint64
	TransitionDigest   [32]byte
}

// VerifyPinnedExperimentalPendingRosterActivation verifies independently
// pinned genesis/policy, complete executed ancestry, scheduled proposers,
// both phase certificates, OLD-roster transition approvals, next roster
// root and authority role separation. Only the very last transition is
// allowed to lack its H+1 certificate. Earlier handovers must have the
// following block in the proof. The result is provisional authorization
// information, NOT acceptance of the completed handover by the existing
// historical verifier. The expected parent contains the AUTHORIZED next
// epoch/root, not a claim that the next committee is already finalized.
//
// Expected pins must be independently authenticated, never copied from
// candidate proof data. Live BFT safety, local key custody and durable
// signer admission remain separate requirements.
func VerifyPinnedExperimentalPendingRosterActivation(
	genesis ExperimentalGenesisCertificate,
	pin ExperimentalGenesisPin,
	council [][]byte,
	genesisValidators []Validator,
	genesisAccounts []ExperimentalAccount,
	blocks []ExperimentalV3OnlyProposedBlock,
	expectedParent ExperimentalCheckpoint,
	expectedStateRoot [32]byte,
) (ExperimentalPendingRosterActivation, error) {
	fail := func() (ExperimentalPendingRosterActivation, error) {
		return ExperimentalPendingRosterActivation{}, ErrExperimentalV3Only
	}
	if len(blocks) == 0 || len(blocks) >= MaxExperimentalChainBlocks ||
		expectedParent.Height != uint64(len(blocks)) {
		return fail()
	}
	last := blocks[len(blocks)-1].Executed
	tr := last.Transition
	if tr == nil || last.Header.Height == math.MaxUint64 ||
		tr.ActivationHeight != last.Header.Height+1 ||
		tr.ToEpoch != expectedParent.ActiveEpoch || tr.ToRoot != expectedParent.ActiveRosterRoot ||
		last.Header.TransitionDigest == ([32]byte{}) {
		return fail()
	}
	if _, err := verifiedExperimentalV3OnlyAccountsWithTerminalMode(
		genesis, pin, council, genesisValidators, genesisAccounts,
		blocks, expectedParent, expectedStateRoot, true,
	); err != nil {
		return fail()
	}
	return ExperimentalPendingRosterActivation{
		Parent: expectedParent, ParentStateRoot: expectedStateRoot,
		PreviousEpoch: tr.FromEpoch, PreviousRosterRoot: tr.FromRoot,
		ActivationHeight: tr.ActivationHeight, TransitionDigest: last.Header.TransitionDigest,
	}, nil
}
