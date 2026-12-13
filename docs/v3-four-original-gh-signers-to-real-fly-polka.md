# Zephyr V3 — real GitHub VM 3/4 PREVOTE QC delivered to original Fly Go peer

**13 December 2026 | PR #395 | P0 #327/#290 | MAINNET NO-GO**

## Measurable cross-provider objective

Move beyond the authentic earlier two-provider PREVOTE/WITNESS exchange,
[original run #49132307106](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49132307106):
an **actual source-run-specific canonical 3/4 ZPC3 PREVOTE quorum signed by original
distinct GH-hosted Linux runner processes** must travel to a **physically
separate original Fly Machine Go process**, which itself independently
verifies the ML-DSA65 signatures, four source/run-scoped boot witnesses,
roster commitment and GH OIDC-enrolled transport sender key.

This is *not* synthetic or coordinator-signed votes. Each of four separate
GitHub Actions matrix VM jobs generates its own 0600 local disposable ML-DSA
key, signs the exact same source SHA/run/attempt/phase candidate and its
original Linux boot UUID. Only public signatures are uploaded as same-run
GitHub Actions artifacts. Seeds are removed on every exit. A fifth actual
GH VM independently parses all four public receipts, authenticates the
four signatures and reported different boot IDs, proves two votes are
insufficient, and publishes **three genuine original votes in a canonical
ZPC3 certificate**. It exports a public bundle holding four authenticated
witnesses, four ML-DSA public keys and the exact binary QC. No private key,
Cloudflare credential, GitHub OIDC token or production secret enters any
artifact.

Only after all these non-Fly steps PASS does the existing exact-main,
explicitly authorized `v3-gh-fly-direct.yml` workflow obtain an original
GH OIDC token, create ONE isolated original Fly app/Machine through
existing Zephyr-only Cloudflare *administrative* controller and
**unchanged** Postmaster private Fly credential broker, using the existing
free shared IPv4 Fly Proxy TLS handler and separate original-PID INNER
TLS1.3/X25519MLKEM768 channel.

The GH transport sender is an additional disposable key, enrolled BEFORE
the Fly machine starts by the source/run-scoped TLS test certificate URI
SAN. Its authenticated `PurposePrevote` commits to SHA256 of the entire
canonical four-runner bundle AND the fresh original TLS exporter/nonce.
The original Fly process **rejects missing QC, two-of-four, noncanonical
or altered certificate, missing/duplicate/foreign boot witness, wrong
source/run/attempt and any unpinned GH transport key**. On success it
sends an independently generated ML-DSA `PurposeWitness` bound to the
signed GH request and exact bundle commitment over the same INNER hybrid
TLS exporter. The original GH client verifies that response and the
exact QC/root digests returned by Fly. All new report flags must be
verified, without falsely claiming direct raw Internet P2P (Fly Proxy
terminates the OUTER TLS) or Cloudflare data relaying.

## One-shot protected main dispatch / cost and resource controls

The connected GitHub integration cannot itself issue a native Actions
`workflow_dispatch` mutation. The **PR #395-only** protected-main push
guard provides a ONE-SHOT audited dispatch, and ONLY after source-only
security preflight. It independently checks the exact squash-merged
PR #395 commit, current protected main, source and event metadata.
It atomically creates the single public tag
`zephyr-v3-four-gh-polka-real-fly-once-pr395` BEFORE issuing the
pre-existing `workflow_dispatch launch_fly:true`, using GitHub's
scoped Actions token. A rerun or duplicate cannot issue a second
billable dispatch. If the tag reservation or dispatch is denied by
GitHub permissions, it **fails closed with ZERO Fly resources** and
the user must invoke the original workflow manually if desired.

Fly's existing one-active D1 fenced lease, exact source SHA and
run/nonce-owned app, broker capability check before provisioning,
fixed image/VM config and shared IPv4 remain in force. The workflow
ALWAYS attempts exact owned-app cleanup after start, and success
requires independent provider **HTTP 404** for the exact app; an
uncertain cleanup is a P0 incident and must not be reported as
success. No Fly VMs are launched by PR test runs. A physical launch
can consume a small amount of the user-authorized approximately
USD $5/month Fly allowance. No Cloudflare Worker, private broker,
token, CORTEX, DNS, production wallet or V2 protocol mutations are
authorized or necessary.

## What this does NOT prove

The four original signatures and Linux boot claims verify distinct
*reported* identities but are not an HSM-backed provider attestation;
the roster is **self-assembled from original GitHub artifacts** and
endorsed by the authorized GH transport key, NOT independently
authenticated genesis / production roster governance. The candidate
hash is an original-run test challenge, NOT an independently executed
transfer block. The test does not send an actual 3/4 PRECOMMIT QC from
physically independent validators nor demonstrate a protected,
globally nonrollbackable journal, multi-operator custody, lock/unlock
recovery or independent H1/H2 finality. Classical test x509 is
NOT post-quantum public HTTPS identity. The physical GH↔Fly data
plane IS genuine, but mainnet stays strictly **NO-GO**.

After the physical transfer is proved, the next engineering milestone
is independent full-candidate execution and protected-precommit
journal on the original hosts, not more synthetic signatures.
