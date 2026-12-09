# Zephyr Fly operator source mirror

This directory mirrors the **Zephyr-only** module deployed inside the existing
Cloudflare Worker `postmaster-v10-kaggle-autolaunch`, not a separate Worker or a
different Fly plugin. The actual deployment and secrets belong to the authenticated
Cloudflare account, and the module is **not deployed from GitHub Actions**.

Worker v145 (deployed 2026-12-09 UTC) preserved all 23 existing bindings and
SQLite `KaggleAlarmClock` Durable Object. Its Zephyr module is imported into
the existing worker and called by the existing Durable Object alarm. Zephyr job
state lives in the separate D1 table `compute_zephyr_fly_lab_v1`.

## Safety and evidence

- The app name is fixed, Zephyr-prefixed and never CORTEX-owned.
- D1 exactly-one attempt claims before Fly API mutations; no retry on ambiguous
  POST outcomes or an existing-app collision.
- The second Durable Object can observe `APP_CREATED` while the first is still
  posting the Machine. **Do not delete an app in that state immediately.**
  v145 includes a 90-second in-flight grace period to prevent this race.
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
confirmed cleanup. The corrected second app/job is deliberately distinct and
preserves the first audit history.

For source/CI evidence see draft PR #270, and for P0 readiness see #211, #252,
and #42. Only `@cloudflare API` is used for Fly control-plane operations.
No API tokens, provider credentials or source of CORTEX are included.
