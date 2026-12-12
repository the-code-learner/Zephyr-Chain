# Zephyr V3 live WAN conditional polka via *isolated* Cloudflare D1 public relay

**12 December 2026 | P0 #327 / #290 / #292 | research-only V3 | MAINNET NO-GO**

This experimental workflow replaces GitHub artifact polling with **real, ordered
HTTPS WAN requests between concurrent original GitHub-hosted Linux VMs and
a NEW isolated Cloudflare Worker**, backed by a dedicated **new D1 database**.
It does **not** make a decentralized peer-to-peer or independently operated
mainnet. No V2 consensus, CORTEX, Postmaster, Fly machine, existing Zephyr
Worker, genesis or production secret is changed.

## Strict isolation and deployment

Dedicated Worker name:
`zephyr-v3-live-polka-relay`.

Public address:
`https://zephyr-v3-live-polka-relay.partnerships-536.workers.dev`

Dedicated database name:
`zephyr-v3-live-polka-relay-ci` — NEVER reuse
`zephyr-v3-fly-devnet-lab`, CORTEX, Postmaster or any existing database.

One-time source-specified D1 schema:

```sql
CREATE TABLE IF NOT EXISTS live_public_messages (
    commit_sha TEXT NOT NULL,
    run_id TEXT NOT NULL,
    attempt TEXT NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('prevote','polka','precommit','witness')),
    slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 4),
    payload_b64 TEXT NOT NULL,
    digest_hex TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (commit_sha,run_id,attempt,phase,slot),
    CHECK ((phase='polka' AND slot=4) OR
           (phase!='polka' AND slot BETWEEN 0 AND 3))
);
CREATE INDEX IF NOT EXISTS idx_live_public_expiry ON live_public_messages(expires_at);
```

The relay validates **live signed GitHub OIDC JWTs** (JWKS signature,
repo/owner immutable numeric IDs, GH-hosted, exact workflow/ref,
source SHA, run/attempt, short lifetime and exact audience). This is
currently **classical RS256 identity** — NOT PQ authentication. GET and
POST require it. All input is size-bounded, canonical base64-framed,
source/run/attempt-scoped, purpose/slot-bounded and **public-only**.

D1 uses `INSERT OR IGNORE` plus saved SHA256 digest comparison to
prevent overwriting a previously published phase/slot:
identical retries succeed, changed bytes return HTTP 409, missing
messages return HTTP 404. Distinct GitHub run attempts cannot read
or overwrite each other's data. Messages expire for readers after
12 hours and expired data is pruned at subsequent writes. The relay
does **not** verify the ML-DSA signature or act as a validator,
pacemaker, genesis authority, producer or witness.

## Actual conditional WAN proof

Workflow:
[.github/workflows/v3-cloudflare-live-polka.yml](../.github/workflows/v3-cloudflare-live-polka.yml)

1. Four GH VM jobs concurrently create four independent disposable
   **FIPS 204 ML-DSA-65** original private keys, each held only in its
   own VM's exclusive `0600 RUNNER_TEMP` file. Each generates signed
   host identity and source-bound PREVOTE receipt and immediately
   sends it over **actual HTTPS to the Cloudflare Worker**.
2. Every WAN read/write uses the **Go 1.27** client, enforcing actual
   `tls.ConnectionState` negotiated **TLS 1.3/X25519MLKEM768-only**
   key exchange, verified default WebPKI x509 hostname/chain,
   HTTP/1.1 ALPN, no HTTP proxy, redirects, session resumption,
   HTTP/2 or classical fallback.
3. A fifth simultaneous GH VM polls the Worker over real HTTPS for
   all four original public PREVOTE receipts, verifies each genuine
   original FIPS204 signature and signed boot witness,
   refuses 2/4, builds an authentic **canonical 3/4 ZPC3 PREVOTE QC**,
   and publishes it to a dedicated D1 immutable slot.
4. The **same still-running original four VM jobs** read the other
   original receipts plus the new polka **over real WAN** and
   independently cryptographically verify the exact source/run/attempt,
   original key, four-identity roster, 3/4 PREVOTE QC and prior signed
   PREVOTE. Only then can they use each original local private key
   to sign **PRECOMMIT plus a separate ML-DSA witness of SHA256 of
   the accepted polka**. Both public signatures are posted to D1
   through verified hybrid TLS. The original seed is deleted locally
   before job completion.
5. A sixth GH VM separately reads the public replies over WAN and
   reconstructs/validates both authentic 3/4 PREVOTE and PRECOMMIT
   certificates, four unchanged original signer identities, and
   four same-key signed polka-digest witnesses. No private seeds,
   GitHub bearer tokens, Cloudflare admin token or wallets are
   published to artifacts. The only GitHub artifact is a **public
   source-only verification report** whose mainnet/finality flags
   are explicitly false.

The auditor also performs a **REAL live negative test against the deployed
Cloudflare D1 Worker**, under its own correctly scoped GitHub OIDC JWT:
after verifying both phase QCs it deliberately changes the public boot ID
of a previously accepted PREVOTE receipt for the exact existing
source/run/attempt/phase/slot. The Go courier accepts success **only if**
it receives an authenticated verified-hybrid-TLS response with the
specific immutable-slot **HTTP 409**, never a generic 401, 404, or
transport error. The auditor then GETs the source slot afresh and
byte-compares it to its original independently verified signed
PREVOTE; any overwrite is a red CI failure.

Unit tests exercise JWT signature and time/ref/repo rejection, cross-run
replay, forged message, missing 404, D1 immutable conflicts 409,
unauthorized paths, malformed/oversize public evidence, classical
TLS downgrade, missing WebPKI, wrong ALPN, synthetic failed source and
counterfeit relay response. The actual CI six-job run is required
before claiming this works across real WAN.

## Non-GO boundary

**GH VM ↔ Cloudflare** negotiated TLS KEM is hybrid, but workers.dev
WebPKI certificates and GitHub OIDC RS256 token signatures remain
classical. **The VMs do NOT establish direct peer-to-peer mutually
authenticated ML-DSA over TLS.** The single Cloudflare mailbox is a
**centralized availability and censorship dependency**, deliberately
untrusted for **integrity** because honest verifier nodes check every
original ML-DSA signature and committee QC themselves. Four GH
runners are four ephemeral hosts **of a single provider**, not four
independent operator organizations. D1 immutable source-phase slots
are **not** durable globally nonrollbackable private-key custody.
The signed challenge is static and self-rostered per GitHub run; no
authenticated production genesis, executed block/transfer,
real gossip mempool, safe BFT lock/unlock/pacemaker,
multi-height persisted state, byzantine partition recovery, independent
witness network or mainnet deployment is proven.

**MAINNET NO-GO.** V2 remains devnet-only; future production chain
will be **only V3**, not two active protocols.
