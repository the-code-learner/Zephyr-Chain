//go:build linux

package pqwire

import "context"

// CatchUpOrdinaryFromArchive is an explicit operator recovery operation
// with an independently supplied destination checkpoint and state root.
// It reads and verifies the bounded public archive, then advances the
// existing pristine signing identity exactly one height per CAS. It
// never signs, skips a height, clears a lock, or crosses an epoch.
// Each acknowledged successor is returned, even if a later step fails.
// The session stops on any error; the returned prefix is NOT authority
// to restore a possibly newer durable floor after an ambiguous failure.
func (v *ExperimentalStrictValidatorRuntime) CatchUpOrdinaryFromArchive(ctx context.Context, dir string, tip ExperimentalCheckpoint, root [32]byte) ([]ExperimentalAnchoredValidatorRecord, error) {
	if v == nil {
		return nil, ErrExperimentalFencing
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	var confirmed []ExperimentalAnchoredValidatorRecord
	fail := func() ([]ExperimentalAnchoredValidatorRecord, error) {
		v.stopped = true
		return confirmed, ErrExperimentalFencing
	}
	if v.stopped || ctx == nil || ctx.Err() != nil || tip.Height <= v.current.Parent.Height ||
		tip.Height >= MaxExperimentalChainBlocks || tip.ActiveEpoch != v.current.Parent.ActiveEpoch ||
		tip.ActiveRosterRoot != v.current.Parent.ActiveRosterRoot {
		return fail()
	}
	proof, err := ReadExperimentalLocalFinalityProof(dir, v.current.GenesisPin, tip)
	if err != nil || proof.Root != root {
		return fail()
	}
	history := proof.History
	// Refuse any handover in the requested suffix before writing.
	for _, block := range history.Blocks[v.current.Parent.Height:] {
		if block.Executed.Transition != nil || block.Executed.Header.Epoch != v.current.Parent.ActiveEpoch ||
			block.Executed.Header.RosterRoot != v.current.Parent.ActiveRosterRoot {
			return fail()
		}
	}
	for height := v.current.Parent.Height + 1; height <= tip.Height; height++ {
		block := history.Blocks[height-1]
		target, err := block.Executed.Header.Commitment()
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		nextTip := v.current.Parent
		nextTip.Height, nextTip.BlockHash = height, target
		prefix := history
		prefix.Blocks = history.Blocks[:height]
		handle, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, v.dir, v.current, v.store)
		if err != nil {
			return fail()
		}
		next, err := handle.advance(ctx, prefix, nextTip, block.Executed.Header.StateRoot, false, true)
		if err != nil {
			return fail()
		}
		v.current = copyStrictValidatorRecord(next)
		confirmed = append(confirmed, copyStrictValidatorRecord(next))
	}
	if v.current.Parent != tip || v.current.ParentRoot != root {
		return fail()
	}
	return confirmed, nil
}
