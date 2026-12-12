# V3 GitHub → Cloudflare HTTPS: negotiated hybrid KEM on actual OIDC receipt request

**12 December 2026 · P0 #292 / #284 / #327 · MAINNET NO-GO**

The existing V3 isolated `zephyr-v3-oidc-edge` Worker accepts GitHub
OIDC-authenticated, public-only signed ML-DSA-65 source receipts from
four independent GitHub hosted runner jobs. Previously, the CI shell
uploader used an ordinary `curl` HTTPS POST without a strict check of the
**actually negotiated key-exchange group on that request**.

The new single-purpose Go 1.27.4 client
[`cmd/zephyr-v3-edge-https`](../v3/pq-go127/cmd/zephyr-v3-edge-https/)
sends the existing exact JSON receipt and short-lived GitHub OIDC JWT
directly to the single pinned Cloudflare V3 edge hostname. It pins:

- TLS **1.3 only**, with sole allowable key agreement
  **`X25519MLKEM768`** (hybrid X25519 + NIST ML-KEM-768).
- Normal verified system x509 PKI, exact expected server name and
  `http/1.1` ALPN. No `InsecureSkipVerify`, redirects, proxy,
  0-RTT/resumption or downgrade to classical-only X25519/P-256.
- Go's TLS `VerifyConnection` must observe the actually negotiated
  cipher group and verified x509 chain; **the response's completed
  TLS connection state is checked again after the real POST**.
- A bounded, regular-file, public receipt only. GitHub OIDC JWT is
  supplied through ephemeral standard input, not CLI arguments or
  published files; no JWT, key, claims, or sensitive bytes are logged.
- The existing fifth independent GitHub verifier must still check
  each public Cloudflare ACK SHA-256 against the EXACT signed source
  receipt from each separate runner, then check genuine ML-DSA-65
  evidence. The Worker itself **does not verify ML-DSA signatures**.

On a Cloudflare endpoint that does not negotiate **this exact hybrid
TLS group** with the Go client, the run **MUST FAIL** rather than
reverting to classical-only HTTPS. Source configuration checks do NOT
substitute for a real GitHub Actions successful WAN run. The workflow
shall prove negotiated transport only **after** it passes end to end.

## Non-negotiable remaining risk boundaries

**The public workers.dev TLS certificate and CA signatures are
classical**, despite hybrid KEM. This step does NOT establish
post-quantum WebPKI, a PQ server CA/leaf certificate, or PQ identity
for arbitrary HTTPS clients. The GitHub OIDC JWT itself is RS256,
a classical JWT trust anchor for this nonproduction admission service.
These remain explicit P0 gates (#292, #284).

These are **public, disposable experiment receipts**, not live
BFT proposal, PREVOTE→QC→PRECOMMIT exchange between independent
validators. Four GitHub runners still share the GitHub operator/control
plane, there is no nonrollbackable global signing custody, separately
authenticated mainnet genesis, cross-provider Byzantine recovery,
public PQ wallet, or independently audited mainnet.

Only the isolated V3 GitHub receipt **client** and its source tests
are modified. The shared Postmaster/CORTEX Worker, the separate
Fly.io controller/D1, all existing Cloudflare Workers, DNS, production
resources and historical V2 devnet are untouched.

The intended future production protocol is **V3 only**, replacing V2.
**Mainnet remains NO-GO.**

Verification on exact code commit with Go 1.27.4:

```sh
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-edge-https -timeout=4m
bash -n ../../scripts/v3-gh-cloudflare-edge-receipt.sh
```

Actual GitHub→Cloudflare negotiation and receipt SHA verification are
exercised by `.github/workflows/v3-cloudflare-edge-wan.yml`; accept
network results only from its exact-head completed runs, not from
synthetic TLS `ConnectionState` fixtures.
