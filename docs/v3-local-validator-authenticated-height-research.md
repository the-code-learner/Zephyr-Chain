# Research: authenticated height advance for the local validator journal

Stacked on #460, P0 #290/#327. Local ZSJ3 no longer has to stop at one
height when the same authenticated roster continues. A new conservative
advance operation holds the stable file lock, verifies the exact
independently retained local record, requires an actual local PRECOMMIT
lock on the exact expected terminal block, then verifies complete bounded
V3-only genesis-to-tip history with real proposer, both QCs, execution,
committee transitions and exact independently pinned tip/state root.
The terminal height and epoch must match the journal, the terminal
precommit QC round cannot precede the local precommit, and the same key
must remain a member of the verified terminal roster. It advances exactly
one height, preserving the same public key, network, epoch, monotonic
revision and previous record digest. Only the per-height vote/lock state
is cleared. It consumes the handle before writing, fsyncs and rereads the
successor; no signature or private key is involved in advancement.

A real fixture traverses a prior H1->H2 roster handover, durably signs H2,
advances to H3, constructs a genuine H3 transfer/proposal/two-phase
certificate, durably votes and advances to H4. Negative tests reject
unlocked/prevote-only state, forged proposer or QC, wrong tip/root,
skipped height/epoch, consumed handle, restored H2 against H4 floor.
No provider dependency.

**Boundary:** this does not implement a live BFT finality or unlock
protocol. Terminal roster handover is deliberately refused because the
existing verifier requires the next-height proof. It does not bind
arbitrary subsequent SignPrevote targets to the parent by itself.
The authenticated external genesis/tip and exact floor must be retained
before further signing; raw key duplication, whole-host rollback,
independent protected custody and global monotonic fencing are unsolved.
No D1, mandatory remote service, Fly deployment, V2 or mainnet.
