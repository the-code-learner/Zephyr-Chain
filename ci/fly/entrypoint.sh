#!/bin/sh
# Fly-only ephemeral WSS probe. This contains no ledger, signer, wallet or private keys.
set -eu
umask 077

refuse() { echo "refused Fly lab boot: $1" >&2; exit 64; }

[ "${ZEPHYR_FLY_LAB_ENABLE:-}" = "1" ] || refuse "lab opt-in missing"
printf '%s' "${FLY_APP_NAME:-}" | grep -Eq '^zephyr-v2-lab-[a-z0-9][a-z0-9-]{0,40}$' || refuse "non-Zephyr Fly app"
printf '%s' "${ZEPHYR_RUN_SHA:-}" | grep -Eq '^[a-f0-9]{40}$' || refuse "missing immutable GitHub source SHA"
printf '%s' "${ZEPHYR_RUN_ID:-}" | grep -Eq '^[1-9][0-9]{0,18}$' || refuse "missing GitHub run ID"
printf '%s' "${ZEPHYR_NONCE:-}" | grep -Eq '^[a-f0-9]{32}$' || refuse "missing one-time public nonce"

# Require a writable private temporary directory; no key material or wallet state.
[ -d /tmp ] && [ -w /tmp ] || refuse "private temporary directory unavailable"
exec /usr/local/bin/zephyr-v2-ws-probe \
  -acknowledge-lab-only -role server \
  -run-sha "$ZEPHYR_RUN_SHA" -run-id "$ZEPHYR_RUN_ID" \
  -nonce "$ZEPHYR_NONCE" \
  -listen /ip4/0.0.0.0/tcp/18891/ws \
  -evidence /tmp/zephyr-fly-wss-server-receipt.json
