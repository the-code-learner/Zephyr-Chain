#!/usr/bin/env bash
# Dedicated opt-in Zephyr V3 GitHub->Cloudflare->Fly SOURCE LAB only.
# No Fly or Cloudflare token on GitHub, no CORTEX or V2 gateway.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: v3-gh-fly-controller.sh backend-capability|start|status|cleanup nonce.txt response.json' >&2; exit 2; }
action="$1" nonce_file="$2" response_file="$3"
case "$action" in backend-capability|start|status|cleanup);; *) exit 2;; esac
[[ -f "$nonce_file" && ! -L "$nonce_file" && ! -e "$response_file" ]] || exit 2
nonce="$(cat "$nonce_file")"
[[ "$nonce" =~ ^[a-f0-9]{32}$ ]] || exit 2
[[ "$GITHUB_REPOSITORY" == 'the-code-learner/Zephyr-Chain' ]] || exit 2
[[ "$GITHUB_REF" == 'refs/heads/main' ]] || exit 2
[[ "$GITHUB_EVENT_NAME" == 'workflow_dispatch' ]] || exit 2
[[ "$GITHUB_SHA" =~ ^[a-f0-9]{40}$ ]] || exit 2
[[ "$GITHUB_RUN_ID" =~ ^[1-9][0-9]{0,17}$ ]] || exit 2
[[ "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]{0,17}$ ]] || exit 2
[[ -n "$ACTIONS_ID_TOKEN_REQUEST_URL" && -n "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" ]] || exit 2
[[ "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || exit 2
endpoint="https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/$action"
umask 077
tmp="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-fly-oidc.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
curl --proto '=https' --max-time 20 -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-fly-source-smoke-v1" -o "$tmp/oidc.json"
jwt="$(jq -er '.value | select(type=="string")' "$tmp/oidc.json")"
[[ $(printf %s "$jwt" | wc -c) -ge 300 && $(printf %s "$jwt" | wc -c) -le 14000 ]] || exit 2
jq -nc --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
  --arg nonce "$nonce" \
  '{sourceSHA:$sha,runID:$run,runAttempt:$attempt,nonce:$nonce}' > "$tmp/request.json"
status="$(curl --proto '=https' --max-time 42 -sS -X POST \
  -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' \
  --data-binary "@$tmp/request.json" -o "$tmp/response.json" -w '%{http_code}' "$endpoint")"
unset jwt
if [[ "$status" != 200 ]]; then
  reason="$(jq -r '.state // "UNCLASSIFIED"' "$tmp/response.json" 2>/dev/null || echo "UNCLASSIFIED")"
  # Only original-code diagnostic enum and HTTP status: NEVER print raw
  # provider response, network names, Fly app/org names, JWT or any secret.
  safe_get_class="$(jq -r '
    .app_readback_failure_class as $v |
    if ($v|type)=="string" and
       (["GET_HTTP_UNVERIFIED","GET_EXACT_APP_NAME_UNVERIFIED",
         "GET_EXPLICIT_WRONG_6PN","GET_ORGANIZATION_SLUG_UNVERIFIED"]|index($v))!=null
    then $v else "UNCLASSIFIED" end' "$tmp/response.json" 2>/dev/null || echo "UNCLASSIFIED")"
  safe_get_http="$(jq -r '
    if (.app_get_http_status|type)=="number" and
       .app_get_http_status>=200 and .app_get_http_status<=599
    then (.app_get_http_status|tostring) else "null" end'
    "$tmp/response.json" 2>/dev/null || echo "null")"
  echo "Zephyr V3 isolated Fly $action failed closed: HTTP $status; reason $reason; app_get_class=$safe_get_class; app_get_http=$safe_get_http" >&2
  exit 1
fi
jq -e --arg action "$action" '
  .protocol=="zephyr/v3/fly/source-only" and
  .source_only==true and
  .fly_signer_authenticated==false and
  .direct_peer_hybrid_tls_verified==false and
  .independent_operators_verified==false and
  .executed_bft_finality_verified==false and
  .mainnet_authorized==false and
  (if $action=="backend-capability" then
    .state=="ZEPHYR_V3_FLY_SHARED_BROKER_CAPABILITY_VERIFIED" and
    .shared_fly_broker_v3_verified==true and .fly_machine_launched==false and
    .fly_6pn_source_contract_v1_ready==true
   elif $action=="start" then
    .state=="ZEPHYR_V3_FLY_MACHINE_CREATED_API" and .machine_created_verified==true
   elif $action=="status" then
    (.state=="ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED" or
     .state=="ZEPHYR_V3_FLY_MACHINE_OBSERVED") and
    .machine_api_verified==true
   else
    .state=="FLY_V3_APP_ABSENT_404_VERIFIED" and .app_deleted_verified==true
   end)' "$tmp/response.json" >/dev/null || {
  echo "Zephyr V3 Fly response failed release-claim boundary for $action" >&2
  exit 1
}
cp "$tmp/response.json" "$response_file"
echo "ZEPHYR_V3_FLY_SOURCE_CONTROLLER_ACTION_PASS; NOT PQ BFT OR MAINNET"
