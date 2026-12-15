# Research: classified pre-reservation vote admission

P0 #290/#327. Adds verifier-facing VoteAdmitted. With the session serialized and exact opening/floor checked, only deterministic proposal/phase/QC/lock-evidence refusal before any reservation is a nonfatal admission error. Old operator-facing Vote and direct signer methods retain existing error/fail-stop semantics. All floor, cancellation, signing, revision construction or post-reservation failures fence the session; no retry or repair. Tests corrupt state root, wrong mode, premature precommit, mismatched QC, then real vote; exact unchanged local and external record after refusals and lost-ack permanent stop after an actual precommit reservation.

Not a public network handler, remote custody or BFT scheduler. Callers must authenticate peers, bound input sizes and verification work, and use an operator-controlled context. No claim of availability under arbitrary load, independent operator custody or WAN finality. No D1/Fly changes.
