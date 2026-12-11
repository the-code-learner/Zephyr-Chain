#!/usr/bin/env bash
# OIDC-only GH runner -> isolated Cloudflare V3 receipt, public evidence only.
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: edge-receipt.sh input-public.json output-ack.json' >&2; exit 2; }
input="$1" ack="$2"
[[ -f "$input" && ! -L "$input" && ! -e "$ack" ]] || exit 2
[[ "$GITHUB_REPOSITORY" == 'the-code-learner/Zephyr-Chain' ]] || exit 2
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ && "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]] || exit 2
[[ "$GITHUB_EVENT_NAME" == 'pull_request' || "$GITHUB_EVENT_NAME" == 'push' || "$GITHUB_EVENT_NAME" == 'workflow_dispatch' ]] || exit 2
[[ -n "$ACTIONS_ID_TOKEN_REQUEST_URL" && -n "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" ]] || { echo 'OIDC unavailable' >&2; exit 2; }
[[ "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || exit 2
[[ $(wc -c < "$input") -le 32768 ]] || exit 2
jq -e --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" '
  .commit_sha==$sha and .github_run_id==$run and .github_attempt==$attempt and
  (.slot|type=="number" and .>=0 and .<=3) and .production==false' "$input" >/dev/null
endpoint='https://zephyr-v3-oidc-edge.partnerships-536.workers.dev/_zephyr/v3/edge/v1/receipt'
umask 077
work="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-oidc.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --max-time 20 -fsS \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-cloudflare-edge-receipt-v1" \
  -o "$work/oidc.json"
jwt="$(jq -er '.value | select(type=="string")' "$work/oidc.json")"
[[ $(printf %s "$jwt" | wc -c) -ge 300 && $(printf %s "$jwt" | wc -c) -le 14000 ]] || exit 2
status="$(curl --proto '=https' --max-time 35 -sS -o "$work/ack.json" -w '%{http_code}' \
  -X POST -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' \
  --data-binary "@$input" "$endpoint")"
unset jwt
[[ "$status" == 200 ]] || { echo "Cloudflare V3 OIDC edge refused HTTP $status" >&2; exit 1; }
digest="$(sha256sum "$input" | awk '{print $1}')"
slot="$(jq -er '.slot' "$input")"
jq -e --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
  --arg digest "$digest" --argjson slot "$slot" '
  .state=="ZEPHYR_V3_GITHUB_SIGNED_RECEIPT_TRANSPORTED" and
  .commit_sha==$sha and .github_run_id==$run and .github_attempt==$attempt and
  .slot==$slot and .receipt_sha256_hex==$digest and
  .verified_ml_dsa_by_worker==false and .executed_bft_finality_verified==false and
  .direct_peer_hybrid_tls_verified==false and .independent_provider_operators_verified==false and
  .durable_relay==false and .fly_enabled==false and .mainnet_authorized==false' "$work/ack.json" >/dev/null || {
  echo 'Cloudflare V3 digest/claims/evidence boundary mismatch' >&2; exit 1;
}
cp "$work/ack.json" "$ack"
echo "V3 PUBLIC SIGNED RECEIPT WAN-TRANSPORTED to Cloudflare by GH runner slot $slot; NO BFT FINALITY"
