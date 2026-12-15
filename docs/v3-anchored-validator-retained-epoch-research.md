# Research: retained validator epoch continuity

Explicit old-roster handover votes authenticate the transition approvals,
activation height, exact old/new roots, council separation and executed
candidate before signing with the existing ZSA3 journal. Ordinary votes
refuse transition candidates. AdvanceRetainedEpoch requires a local
precommit lock and genuine old-roster two-phase proof of that exact
handover, verifies the provisional next roster and retained membership,
and atomically advances epoch/height with both digest chains intact.
Removed keys cannot advance; no reset or automatic provisioning. The
first next-roster block still requires explicit activation votes and
strict completed history. Consecutive terminal transitions without an
intervening ordinary block are intentionally not supported.

Regression builds both old/new 3-of-4 phase certificates from durable
journal votes (not fixture QCs), retains one key across the epoch, uses
two fresh keys at H2, rejects removed keys and insufficient approvals,
and completes H3 with revision seven on the same retained identity.
Single host, disposable keys; transition approvals and proposal signatures
are fixture-generated, not yet protected signing intents. No live BFT,
independent custody, whole-host rollback defense or cloud dependency.
