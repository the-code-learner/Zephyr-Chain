//go:build linux

package pqwire

import "context"

// CatchUpOrdinary learns exactly one fully verified ordinary block for
// which this key has never reserved a proposal, prevote or precommit.
// This is an explicit operator-facing recovery step, not a way to
// erase a lock, skip an epoch, provision a historical key, or adopt an
// uncertain floor. Both current records must agree before the step;
// successor is confirmed through the same CAS as a signing operation.
// No vote or proposal signature is produced. Any error stops this
// session; the operator must investigate before reopening.
func (v *ExperimentalStrictValidatorRuntime) CatchUpOrdinary(ctx context.Context, h ExperimentalValidatorHistory, tip ExperimentalCheckpoint, root [32]byte) (ExperimentalAnchoredValidatorRecord, error) {
	fail := func() (ExperimentalAnchoredValidatorRecord, error) {
		return ExperimentalAnchoredValidatorRecord{}, ErrExperimentalFencing
	}
	if v == nil {
		return fail()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.stopped {
		return fail()
	}
	handle, err := OpenExperimentalAnchoredValidatorWithFloor(ctx, v.dir, v.current, v.store)
	if err != nil {
		v.stopped = true
		return fail()
	}
	next, err := handle.advance(ctx, h, tip, root, false, true)
	if err != nil {
		v.stopped = true
		return fail()
	}
	v.current = copyStrictValidatorRecord(next)
	return copyStrictValidatorRecord(next), nil
}
