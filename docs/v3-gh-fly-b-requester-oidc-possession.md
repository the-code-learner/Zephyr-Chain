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

### Real D1 SQL validation (disposable databases)

Applied the exact nine-statement schema and issuance/consumption SQL to disposable Cloudflare D1 databases. The first experiment exposed REST parameter typing: a text-bound expired OIDC timestamp could reach the expiry trigger, which refused the write with an error instead of the intended zero-change result. Commit `c3a665b3dd177aab6b6e80e62de9a151cc22af3f` explicitly compares the expiry as an integer, with a matching SQLite regression. The corrected real D1 probe returned:

| Check | Result |
| --- | --- |
| Eight concurrent challenge issuances for one run/attempt | one change=1, seven change=0 |
| Eight concurrent candidate consumptions | one change=1, seven change=0 |
| REPLACE issuance or consumption | change=0 |
| Previously recorded requester key reused in another run | change=0 |
| Expired OIDC timestamp (REST string parameter) | change=0 |
| Expired database challenge | change=0 |
| Separate fresh scope and distinct key | issued and consumed once |
| UPDATE/DELETE | rejected |
| Read back candidate records | exactly two expected unchanged winners |

Both temporary D1 databases were deleted and their absence verified via inventory. No production migration or operational Worker was modified. These were synthetic public SQL records through D1's administrative API, not a live B JWT processed in Cloudflare: actual cryptographic verification plus database integration is covered separately by Node tests using SQLite. The real provider-backed combined OIDC/Go proof/one-use challenge route, independent approval of the recorded key, rollback protection against privileged restore, and physical H1→H2 remain unproved. No Fly resource or credential transfer. MAINNET NO-GO.


## 2026-12-15 — real Go/GitHub/Cloudflare/D1 interoperability (PR #440)

**Non-authorizing PR laboratory — no operational enrollment or Fly launch.**

The initial remote test [49425788747](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49425788747/job/152137675686) matched all five externally pinned run/ref/SHA fields and passed local verification, but the live Worker refused every valid proof. The stage-only diagnostic retest [49426897681](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49426897681/job/152141506889) localized failure to JWKS fetch, and D1 independently reported zero consumptions. The verifier used `redirect:'error'`, which workerd does not enable by default until the 2026-12-22 compatibility date ([Cloudflare compatibility flags](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#fetch-redirect-error)). Change to `redirect:'manual'` with explicit direct HTTP 200 and non-redirected response checks, as in the existing controller. Regression tests refuse all redirect statuses, non-200, already-followed responses and fetch errors without a second request.

The corrected exact PR head [15ec50fd8c7289fccaf77b2a4f5e74c1366e83b4](https://github.com/the-code-learner/Zephyr-Chain/commit/15ec50fd8c7289fccaf77b2a4f5e74c1366e83b4), PR merge/workflow SHA `5a88991d394685680a72e52d9f6a411cd8ce7388`, run `49427239387`, attempt 1, passed the [actual remote lab job](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49427239387/job/152142714976) at 00:15:36 UTC. Both adversarial and live jobs succeeded. A provider-admin-issued fresh challenge was independently scoped to the exact PR merge ref, merge SHA, workflow SHA, run and attempt. The original Go transport key signed the digest of the genuine GitHub lab-audience OIDC JWT. A disposable Cloudflare Worker using native ML-DSA-65 verified GitHub RSA JWKS and the proof; tampered signature failed specifically at ML-DSA verify; eight concurrent valid requests produced exactly one HTTP 200 candidate and seven HTTP 409 duplicate refusals; subsequent replay also returned HTTP 409. Every response asserted no trust pin approval, no Fly launch and no mainnet authorization. D1 readback separately showed zero consumption for the failed diagnostic run and exactly one for the successful run. No token, private key or bearer minting credential was logged or stored. The public fingerprint is in the successful job log.

The disposable Worker and D1 database were deleted successfully after evidence capture. The temporary HTTP adapter, endpoint literal, remote client and stage diagnostics are removed from the final PR tree; immutable test-run source remains available at the exact tested commit above. The separate lab-only ledger entry point and SQLite regression remain and never produce a production candidate; the ordinary PR workflow remains local and non-authorizing. No live controller or shared broker mutation, no permanent route, no Fly VM or credential transfer. This proves provider-side real proof interoperability and one-use CAS for a lab run, **not** protected-main B approval, independently governed operator pin, privileged database restore protection, physical H1→H2, WAN consensus, or mainnet readiness. MAINNET NO-GO.


## Protected-main candidate → independent approval → one-use permit (PR #441)

The temporary PR laboratory and the protected-main candidate verifier previously shared table names. Although the lab result explicitly denied trust approval, a future reader of the persisted rows could not distinguish their provenance. The two factories now use different immutable SQL tables and triggers, with the exact same schema structure. The lab SQL is separate and must never be treated as operational enrollment. The production candidate SQL is unchanged; neither schema is deployed operationally by this PR.

The explicit source-only `createResearchOnlyH2EnrolledAttestedClaimGate` requires an externally authenticated exact B SHA/run/attempt, the independently approved B requester fingerprint, the separately pinned source A and operator, and the independently pinned Go attestation verifier. A candidate is not an approval and cannot populate those independent pins automatically. The live B OIDC signature/claims and native ML-DSA attestation are checked before an atomic `INSERT SELECT` of the permit claim. The same SQL statement must find a matching consumed protected-main candidate in the dedicated Zephyr database, not just an issued challenge or a lab row. It checks the original consumption timestamps, a 20-minute maximum candidate age, current B OIDC and permit expiry against the database clock, and a 90-second total admission deadline. The 20-minute bound is a conservative research policy choice to allow independent review; a new independently reviewed B attempt is required when the bound expires. No claim may be acknowledged on D1 failure, an ambiguous count or a late/rollback clock acknowledgment. A recorded claim stays consumed even if the acknowledgement is rejected. No automatic retry or fallback to a weaker gate is permitted. The preexisting non-enrolled source-only gates remain for isolated interoperability tests only; they must never be used for operational deployment.

The adversarial test suite uses real RSA JWTs and ML-DSA-65 signatures with synthetic test-owned keys and actual SQLite schemas. It checks that a lab-only candidate and an unconsumed protected-main challenge cannot unlock a permit, rejects the wrong B attempt, substituted B key and forged attestation, and tests eight overlapping calls for exactly one recorded permit. An independent database clock refuses a signed permit that expired while the trusted process clock lagged. These tests are not proof of actual independent operator custody or privileged D1 restoration resistance. Independent approval still has to occur outside GitHub; no production routing, credential transfer, Fly launch or mainnet authorization is introduced.
