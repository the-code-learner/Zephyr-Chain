#!/usr/bin/env bash
# Exact original GitHub runner OIDC identity preflight; no provider access.
set -euo pipefail
[[ "$#" == 0 && "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
  "${GITHUB_REPOSITORY:-}" == 'the-code-learner/Zephyr-Chain' &&
  "${GITHUB_REF:-}" == refs/heads/main && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch &&
  "${GITHUB_WORKFLOW_REF:-}" == 'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main' &&
  "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ && "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]{0,17}$ &&
  "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,17}$ &&
  "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]] || exit 1
[[ -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" && "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" == https://* ]] || exit 1
umask 077
dir="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-wan-preflight.XXXXXXXX")"
trap 'rm -rf -- "$dir"' EXIT
nonce="$(openssl rand -hex 16)"
[[ "$nonce" =~ ^[a-f0-9]{32}$ ]] || exit 1
# Keep authorization headers in private files, not command-line arguments.
printf 'Authorization: Bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" > "$dir/request-header"
curl --proto '=https' --max-time 20 --max-filesize 32768 -fsS -H "@$dir/request-header" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-fly-floor-peer-v1" -o "$dir/oidc.json"
jq -er '.value | select(type=="string" and length>=300 and length<=14000 and test("^[A-Za-z0-9._-]+$")) | "Authorization: Bearer "+.' \
  "$dir/oidc.json" > "$dir/oidc-header"
jq -nc --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" --arg nonce "$nonce" \
  '{sourceSHA:$sha,runID:$run,runAttempt:$attempt,nonce:$nonce}' > "$dir/body.json"
status="$(curl --proto '=https' --max-time 30 --max-filesize 16384 -sS -X POST \
  -H "@$dir/oidc-header" -H 'Content-Type: application/json' --data-binary "@$dir/body.json" \
  -o "$dir/response.json" -w '%{http_code}' \
  'https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/wan-preflight')"
[[ "$status" == 200 ]] || { echo "NO-GO: WAN identity preflight HTTP $status" >&2; exit 1; }
jq -e --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" --arg nonce "$nonce" '
  .state=="ZEPHYR_V3_WAN_ORIGINAL_RUN_OIDC_VERIFIED" and .protocol=="zephyr/v3/fly/source-only" and
  .source_only==true and .original_run_oidc_verified==true and .source_sha==$sha and
  .run_id==$run and .run_attempt==$attempt and .nonce==$nonce and
  .fly_resources_created==false and .provider_access_attempted==false and .private_rpc_invoked==false and
  .fly_signer_authenticated==false and .direct_peer_hybrid_tls_verified==false and
  .executed_bft_finality_verified==false and .independent_operators_verified==false and .mainnet_authorized==false
' "$dir/response.json" >/dev/null
echo 'ZEPHYR_V3_WAN_ORIGINAL_RUN_OIDC_PREFLIGHT_PASS; NO FLY PROVIDER ACCESS; NO MAINNET'
