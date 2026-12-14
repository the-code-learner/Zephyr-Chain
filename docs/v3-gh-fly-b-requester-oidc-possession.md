# Zephyr V3 — B requester key possession bound to GitHub OIDC

**2026-12-14 — research only, no Fly launch, MAINNET NO-GO**

A valid GitHub OIDC JWT proves an execution identity, not possession of
the separately pinned ML-DSA requester key. The source-only enrollment
verifier requires the provider's expected exact source SHA, B run/attempt
and a fresh 32-byte challenge. The expected scope must not be copied from
the request. Its custom audience is
`zephyr-v3-h2-b-key-v1:<SHA256(raw public key)>:<challenge>`.
The requester signs a fixed-order JSON array using pure ML-DSA-65:
protocol, SHA, run, attempt, challenge, public key SHA256 and SHA256 of
the exact compact JWT. The token digest binds the proof to that specific
JWT, not merely an equivalent set of claims. Only the public key and
signature are carried in the proof. The provider checks exact GitHub
issuer, audience, repository/owner IDs, workflow ref/SHA, main dispatch,
hosted-runner identity, subject, run/attempt and time, authenticates the
RSA JWT against GitHub JWKS, and verifies the native ML-DSA-65 signature.
It rechecks expiry and clock rollback after each asynchronous stage.

A valid result is a **candidate public fingerprint**, not an enrollment,
one-use reservation or authorization. The provider must issue and
atomically consume a fresh challenge and independently approve the pin
before accepting an operator permit. The existing Fly controller audience
is not accepted; this module is not imported by the live Worker.

The separate same-repository PR lab uses a distinct audience
`zephyr-v3-h2-b-key-lab-v1:`, dedicated workflow, PR merge ref, and
PR subject. The lab tests actual GitHub-issued OIDC and native ML-DSA-65
using a disposable in-memory key, with no external provider or token
artifact. The protected-main verifier rejects all lab identities. Tests
also use synthetic RS256 JWTs and genuine ML-DSA signatures to reject
foreign runs, key/challenge substitutions, signature tampering, clock
rollback and expiry. No permanent verifier, D1 mutation, Fly credential
or independent operator custody is asserted. The Go runner-local key
issuance and live B ceremony still need to consume this proof contract.


## Follow-up — use the actual Go requester key

The new Go proof modes sign the same domain-separated seven-field JSON
array with the existing exclusive runner-local ML-DSA-65 requester key.
The protected-main mode requires the exact direct workflow; the separate
PR-lab mode requires the dedicated PR workflow. The command accepts only
public challenge, public fingerprint and compact-JWT SHA256, not a JWT,
key seed or arbitrary message. It checks the public fingerprint against
the actual key before signing. The seed reader checks the opened file
identity and mode, bounds the read, and clears the seed buffer.

The real PR lab now builds the actual Go binary, issues a local key,
obtains the real GitHub OIDC token for its fingerprint and challenge,
passes only the token digest to Go, and verifies the returned public
proof with the existing Web Crypto verifier. The bearer is kept in JS
memory and the child environment excludes bearer minting credentials.
The private seed is removed after the test. This is still a non-authorizing
lab, not provider-side enrollment. The production mode is a prerequisite
for the later protected-main ceremony; no live route or Fly launch is enabled.


## Provider-owned atomic challenge (source only)

The new ledger factory accepts a trusted preselected B SHA/run/attempt, never a request-selected scope. An administrator-only issuance function creates a random 256-bit challenge with a five-minute database-clock window. UNIQUE(run,attempt) and collision guards mean no second challenge can be issued in the same attempt, even after expiry; rerun with a separately approved attempt if needed. The candidate consumption path reads the recorded challenge, verifies the real production-only GitHub OIDC/ML-DSA proof, samples a bounded non-decreasing trusted clock, and executes a single conditional INSERT SELECT. The database clock is checked at the write boundary for challenge and OIDC expiry. The candidate record contains only public fingerprint, challenge and times, not bearer or seed. Separate append-only tables and BEFORE INSERT collision guards prohibit REPLACE/UPSERT from resetting issuance or consumption; fingerprint uniqueness refuses reuse across runs. Unknown DB results and late acknowledgements fail closed. Candidate recorded does not mean independently approved trust pin or Fly authorization. No live route or migration is enabled. Node tests use genuine crypto and actual SQLite statements; account-level backup/restore and privileged schema mutation remain outside this contract.
