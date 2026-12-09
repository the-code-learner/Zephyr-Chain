# Zephyr Fly.io isolated WSS lab — guarded first stage

**Status: source/preflight only until independently proven live. NOT mainnet.** This
directory is intentionally independent of CORTEX and other shared compute projects.
It adds an explicit, source-pinned, single Fly VM **transport probe**, not a validator,
mint, benchmark, BFT certificate, independently administered operator or production key store.

## Hard admission boundaries

- Fly app name MUST match `zephyr-v2-lab-[a-z0-9][a-z0-9-]{0,40}`. Never
  deploy to CORTEX apps, reuse CORTEX's Fly image or touch their credentials.
- `FLY_APP_NAME` is validated both by the wrapper and Go binary; external
  `/ip4/0.0.0.0/tcp/18891/ws` binding additionally requires
  `ZEPHYR_FLY_LAB_ENABLE=1`. Default listener stays localhost-only.
- Published libp2p dial address must be exactly
  `/dns4/<zephyr-v2-lab-app>.fly.dev/tcp/443/wss/p2p/<exact-PeerID>`.
  Clients still accept the original `trycloudflare.com` path. Arbitrary host,
  wrong peer, wrong port and path suffix all fail closed.
- The server's `ZEPHYR_RUN_SHA` is the exact reviewed immutable GitHub
  commit; `ZEPHYR_RUN_ID` and 128-bit `ZEPHYR_NONCE` identify the live
  GitHub run and must be injected into **this** machine only.
- Private signing keys are **never** present: this program cannot produce a
  finality QC. Its evidence is a one-time exclusive 0600 local JSON receipt,
  with libp2p peer identities and SHA256 hashes only. Runtime stops within
  ten minutes. Configure machine restart policy `no` and `auto_destroy=true`
  through the Fly Machines API and verify cleanup, not only process exit.
- Budget guards were removed from the shared Cloudflare CORTEX Worker. Those
  settings DO NOT grant bounded spend here. Avoid automatic deployments.
  Account-level access to Fly must be authorized and cost/lifecycle monitored.

## Actual execution checklist (not yet executed)

1. Have an authenticated, authorized Fly control-plane client capable of
   creating exactly one dedicated, uniquely named `zephyr-v2-lab-*` app,
   uploading a pinned image and operating **only its own** Machines.
   The existing Cloudflare binding `FLY_READONLY_TOKEN` is not proof of
   create/delete rights, and the secret is not readable via repository tools.
   No Fly or Modal token belongs in Git or GitHub Actions logs.
2. Build the image from the reviewed exact commit with `ci/fly/Dockerfile`
   and publish to a registry with an immutable digest. Pin the **digest** in
   Fly's Machines API. Use `ci/fly/fly.toml` as a service/VM template, not
   as an identity: app name must be explicitly supplied outside Git.
3. Inject exact `ZEPHYR_RUN_SHA`, `ZEPHYR_RUN_ID`,
   `ZEPHYR_NONCE`, and `ZEPHYR_FLY_LAB_ENABLE=1` at deploy time.
   Allocate exactly one shared-CPU Fly Machine (template: 1 CPU, 1024 MB);
   avoid volumes and production signing keys for the transport-only probe.
   Keep the management credential secret in Cloudflare (or an authorized
   native Fly connector), not in this repo.
4. Authenticate the Fly Machine start and read its real, provider-side
   `ZEPHYR_LAB_WS_SERVER_READY_JSON` log to pin its live libp2p PeerID.
   On an overlapping, independently hosted GitHub runner build
   `cmd/v2-ws-probe` from the exact source SHA and run:
   ```sh
   ./v2-ws-probe -acknowledge-lab-only -role client \
     -run-sha "$ZEPHYR_RUN_SHA" -run-id "$ZEPHYR_RUN_ID" \
     -nonce "$ZEPHYR_NONCE" \
     -dial "/dns4/$FLY_APP_NAME.fly.dev/tcp/443/wss/p2p/$PINNED_FLY_PEER_ID" \
     -expected-peer-id "$PINNED_FLY_PEER_ID"
   ```
   Require an independently authenticated Fly provider log **and** GitHub
   client receipt matching source/run/nonce/PeerIDs/proof hash. A forged
   public HTTP response or self-declared provider value is not sufficient.
5. Verify the app/Machine is deleted, and the independent billing/lifecycle
   result, even if network tests fail or timeout. If provisioning returns an
   ambiguous network failure, inspect existing Fly app/Machines before retry:
   do not duplicate billable resources.

## Next stage (not covered by this probe)

Use the existing V2 lab validator with separate private signer keys/journals
kept on each provider, a persistent Fly volume, pinned public genesis/root,
a real network transport, >2/3 finality QC with a nonvoting observer and
independent verifier; inject complete VM outage/partition and recovery.
This experiment alone cannot close P0 #211 or release gate #42.
