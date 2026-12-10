# P0: mixed GitHub Actions + Fly.io V2 four-signer public genesis (preflight only)

**Status:** source-level authenticated-context and consistency contract, NOT a
live mixed-provider consensus run. This work reuses the already merged real
4-VM GitHub V2 SIGKILL/recovery proof (PR #277) and the independently archived
real GitHub↔Fly 2/2 signed V2 QC proof (run #48416791470). It **cannot** join
those historical, differently rooted validator networks into a new 3/4
certificate.

## Target topology

Four **separately created P-256 signer keys** on four VMs: `a`, `b`, `c`
must each be a distinct GitHub Actions runner VM, and `d` must be one actual
Zephyr-only Fly Machine. Each signer uses its *own* owner-only state dir and
persistent protected journal, one key per VM. All four must share exactly one
pinned V2 genesis, network ID and validator root, computed by the original Go
consensus implementation (`cmd/v2-lab-anchors`). Then the real V2 validator
processes must authenticate one another over Noise WSS, generate 3/4+ genuinely
signed QCs at ≥2 linked heights and independently verify the observer's
certified result. **A public roster alone does not demonstrate this.**

The new `scripts/v2-mixed-provider-bootstrap.py`:

1. Exports **only** the public key for an ephemeral, separately generated
   owner-private fixture signer; never exports the other private fixture keys.
   GitHub and Fly each run the export phase on their own VM. All four
   public shares are exact Git commit SHA, GitHub run ID, attempt and nonce
   bound. Do not mix the GitHub synthetic PR merge SHA with the exact branch
   source SHA that Fly clones.
2. Assembles a deterministic four-validator genesis with exactly three
   `provider=github-actions` public shares and one `provider=fly.io` share,
   unique kernel fingerprints and four unique uncompressed P-256 public keys.
   An extra GitHub runner can **never** count as Fly.
3. Requires a separate Cloudflare Fly Machine control-plane receipt that
   matches the same run/source/nonce, Fly app, machine ID, region and Worker
   version, and that reports the exact Zephyr-only app creation HTTP 201 and
   Machine creation HTTP 200/201.
4. Computes actual Go V2 canonical network/roster anchors and emits only a
   public genesis, pin file and explicit limitations summary. Every output
   expressly says `crossProviderSignedQCVerified=false`,
   `operatorIndependenceProven=false`,
   `providerMachineOriginCryptographicallyAttested=false` and
   `mainnetGO=false`. A self-reported receipt is NOT authenticated
   independently merely because the offline CLI accepted its format.

The separate CI workflow
`.github/workflows/v2-mixed-provider-public-genesis.yml` builds the real Go
fixture/anchors, executes 28 Python adversarial tests and 19 mock Worker/Fly API tests and rejects the authentic
**2-of-2** historic GH-Fly signed QC if anyone attempts to describe it as a
new **3-of-4** proof. The valid test vector is deliberately **synthetic in a
single VM**, so it only verifies schema, provenance consistency and Go hash
encoding; it does not prove a running Fly signer. This boundary is mandatory.

## Independent Fly control-plane read-only check — source available, not deployed

`ci/cloudflare/zephyr-fly-mixed-machine-receipt.mjs` is a new **standalone**
Cloudflare Worker module source, with 19 isolated Node tests. It can read one
strictly Zephyr-prefixed D1 job and use the original Worker-bound,
non-exportable Fly API token for **GET-only** exact app and Machine
confirmation. It rejects missing/invalid leases, wrong source/nonce/Worker
version, unintended CORTEX app names, absent/stopped Machine IDs and API
errors. It also **re-reads D1 after both Fly GETs**, rejecting concurrent
cleanup, replacement or revoked leases. It makes no Fly, D1, CORTEX or
Cloudflare configuration writes.

Its tests use fake D1 and fake Fly HTTP responses, not a physical Fly Machine
and not the active Worker runtime. It is intentionally **not imported,
uploaded, deployed, routed or invoked** by the shared Worker at this point.
It will only become independent live provider state evidence after the exact
latest Cloudflare Worker modules, entrypoint, bindings and version are
preserved, the Zephyr-only D1 lease path is installed, and a real Worker
execution performs those GETs against an actual Fly Machine. A JSON receipt
passed into the Python offline verifier is not itself a cryptographically
signed Cloudflare provider attestation.

## Isolated D1 lease schema — source only

`ci/cloudflare/zephyr-fly-mixed-d1.sql` defines a NEW
`compute_zephyr_fly_mixed_v1` table with a unique Zephyr-only Fly app,
one trial at most, one GitHub run/attempt binding, required exact source and
nonce lengths, bounded Worker version and explicit state transitions.
`scripts/test_v2_mixed_provider_d1.py` executes **12 tests in an entirely
in-memory SQLite database**, including rejected CORTEX app names, duplicated
run attempts, app collisions and invalid expiry/trial counts. It creates
**no rows** and changes **no existing tables**.

GitHub Actions only validates the SQL source. The schema must be separately
applied using the authenticated `@cloudflare API` connector, after
checking the current D1 database and Worker bindings, before the live
Zephyr-only Worker module can consume it. Schema installation alone is not
a Fly deployment and not a validator proof.

## Next live acceptance gate

The Cloudflare Worker `postmaster-v10-kaggle-autolaunch` has the already
authorized Zephyr-only Fly Machine control path and non-exportable token.
Its original Zephyr Fly two-height job is `CLEANED` with Fly app HTTP 404;
its **shared** CORTEX code/configuration must remain intact. Use the
`@cloudflare API` connector, not Fly.io Ops, and preserve the exact current
Worker deployment and original CORTEX modules. Introduce an additive,
run-scoped Zephyr-only scheduling path with cleanup and D1 claims **only
after** checking the latest Worker source, script bindings and deploy
version. Fly must generate its own signer key on the Fly VM, and its public
share must flow through an authenticated, source/run-pinned rendezvous to
the three separate GH runner VMs. The Worker must confirm actual Machine
identity independently via the Fly API before any provider-origin claim.

Only a live four-machine network, verified actual 3/4 signed QCs,
two-provider network loss/rejoin and signing-journal restart test with an
independent fifth verifier can promote the mixed-provider gate. Four VMs on
one GitHub provider, two GH/Fly 2/2 votes, or a successful bootstrap fixture
**must not** be promoted to production readiness. Independently managed
operator keys, external monotonic signing witness and security audit remain
separate mainnet NO-GO blockers (#42, #211, #252).

## Security and cost boundaries

No Cloudflare Worker has been deployed/updated for this code. No Fly app is
started or billed by this CI workflow. No Fly or Cloudflare token is written to
GitHub; private keys remain within temporary owner-only VM directories.
No CORTEX, Kaggle or Modal resource is touched. Any future live Fly app must
be named under the isolated `zephyr-v2-mixed-` prefix and its cleanup
must be independently confirmed by the Fly API.
