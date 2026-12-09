# Zephyr Fly operator source mirror

This directory mirrors the **Zephyr-only** module deployed inside the existing
Cloudflare Worker `postmaster-v10-kaggle-autolaunch`, not a separate Worker or a
different Fly plugin. The actual deployment and secrets belong to the authenticated
Cloudflare account, and the module is **not deployed from GitHub Actions**.

Worker v149 (deployed 2026-12-09 UTC) preserved all 23 existing bindings and
SQLite `KaggleAlarmClock` Durable Object. Its two Zephyr modules (Go source validation and two-provider signed V2 finality) are imported into
the existing worker and called by the existing Durable Object alarm. Zephyr job
state lives in separate D1 tables `compute_zephyr_fly_lab_v1` and
`compute_zephyr_fly_finality_v1`. The finality queue is not automatically launched:
source, GitHub run ID, public WSS nonce, peer ID and rendezvous must first be pinned.

## Safety and evidence

- The app name is fixed, Zephyr-prefixed and never CORTEX-owned.
- D1 exactly-one attempt claims before Fly API mutations; no retry on ambiguous
  POST outcomes or an existing-app collision.
- The second Durable Object can observe `APP_CREATED` while the first is still
  posting the Machine. **Do not delete an app in that state immediately.**
  v149 retains the 90-second in-flight grace period to prevent this race.
- Require explicit HTTP 201 app creation evidence before the Worker is ever
  allowed to DELETE **that exact application**. Cleanup is complete only after
  independent GET returns HTTP 404. A 404 is not proof Go tests passed.
- A VM exit code of 0 from authenticated Machine events, with source-SHA
  admission checks, is needed before claiming source Go test success.
- One shared CPU, 2048 MB, no public IP, no services, no volume or signing
  keys; 300-second process timeout and no restart. This is **not**
  independently administered BFT, TPS, mainnet, or third-party audit.

The first live Fly attempt on 2026-12-09 received create-app **201** and
create-Machine **200**, but was cleaned after **6.22 seconds** due to the
concurrent alarm race. It was **not a test PASS**; DELETE **202** and GET **404**
confirmed cleanup. The second app/VM was created (HTTP 201/200) and reached
`stopped` with exit code **127**; its app was also independently verified absent
(GET 404), but the Go source test **FAILED**. A GitHub Docker preflight reproduced
the root cause: Docker Go PATH was lost in `sh -lc`; v149 retains `sh -c` with
`/usr/local/go/bin` explicitly on PATH. The third independent source test uses
its own dedicated app and remains a separate D1 record. Do not claim a source
test PASS unless a real Fly Machine event records exit code 0.

The GH↔Fly real V2 two-height signed quorum module remains dormant until an
actual authenticated GitHub Actions runner publishes a fresh exact-SHA/run/nonce/
libp2p-PeerID rendezvous and the operator queue explicitly admits it. This
experimental 2/2 lab will NOT be evidence of 3 operator-independent hosts.

For source/CI evidence see draft PR #270, and for P0 readiness see #211, #252,
and #42. Only `@cloudflare API` is used for Fly control-plane operations.
No API tokens, provider credentials or source of CORTEX are included.


### Bounded multi-provider V2 lab and Cloudflare Free account limitation

Cloudflare account had no Cron schedules for this Worker, but was already at its
**five account-wide free Cron triggers**. Attempting to add a separate 1-minute
Zephyr-only trigger returned Cloudflare error `10072`; **no schedule was
created, replaced, or borrowed from another app**. Version 149 restores the
original scheduled CORTEX handler and continues using only the pre-existing
Durable Object alarm for Fly job polling. Fly lab jobs must be time-aligned
with that alarm and independently verified; stale WSS rendezvous windows are
refused without provider mutation.

The real two-provider V2 finality VM is intentionally stronger than the cheap
source probe: **4 shared CPUs, 4096 MB**, no public services or signing-key
transfer, process timeout 360s, force destroy exact Zephyr-owned app after
terminal state and GET 404 verification. This avoids wasting the brief GitHub
WSS rendezvous compiling libp2p on a constrained single core. It can incur
bounded Fly compute charges and does **not** act as a hard billing cap.
