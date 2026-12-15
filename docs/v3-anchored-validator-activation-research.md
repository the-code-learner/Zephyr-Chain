# Research: first new-roster votes from anchored local journals

Stacked on #463 and incorporates #464's pending authorization verifier.
Only explicit fresh-key pending provisioning and activation vote APIs
may accept a terminal authorized roster parent. The exact ZSA3 parent,
genesis policy and new roster are persisted; both phases independently
verify that parent and candidate, and precommit checks the real quorum.
No automatic fallback from ordinary vote or advance methods.
CompleteActivation requires the unchanged strict full history including
the new roster's first two-phase quorum, then advances the atomic parent
and journal. No independent wallet/historical verification relaxation.

The test uses three distinct new-roster keys and local directories, with
genuine old-roster H1 evidence. It discards the fixture H2 QCs and builds
both H2 certificates exclusively from new ZSA3 durable votes. Refuses
old key, duplicate provisioning, wrong parent, forged or insufficient
QC and implicit fallback. All three journals advance H2 to H3 only
after strict verification. Same host, disposable keys; not three physical
validators or a live BFT network. Pending provisioning rejects any key appearing in the authenticated genesis or any prior active roster, even when genuine old-quorum authorization retains it in the new roster. A dedicated real overlapping-roster test checks refusal without a state write. This restriction does not prove a key was never used outside that history. Overlapping existing validator keys
MUST NOT be reprovisioned; old-roster transition candidate voting and
same-key epoch transition remain unresolved. No protection from whole
host/key rollback, no mandatory D1 or remote service.
