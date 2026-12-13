#!/usr/bin/env bash
# Exact protected-main GitHub OIDC -> Zephyr private controller -> fixed Fly
# personal-org GraphQL read. No Fly credential, Machine, peer, IP or mutation.
set -euo pipefail
[[ "$#" == 0 ]] || exit 2
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
  "${GITHUB_REPOSITORY:-}" == 'the-code-learner/Zephyr-Chain' &&
  "${GITHUB_REF:-}" == 'refs/heads/main' && "${GITHUB_EVENT_NAME:-}" == push &&
  "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ &&
  "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]{0,17}$ &&
  "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,17}$ ]] || {
    echo 'NO-GO: requires exact original main-push GH runner identity' >&2
    exit 1
  }
[[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" && -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" &&
  "$ACTIONS_ID_TOKEN_REQUEST_URL" == https://* ]] || {
    echo 'NO-GO: no GitHub OIDC capability' >&2; exit 1;
  }
umask 077
dir="$(mktemp -d "$RUNNER_TEMP/zephyr-v3-6pn-readonly.XXXXXXXX")"
trap 'rm -rf -- "$dir"' EXIT
nonce="$(openssl rand -hex 16)"
[[ "$nonce" =~ ^[0-9a-f]{32}$ ]] || exit 1
curl --proto '=https' --max-time 20 -fsS \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=zephyr-v3-fly-source-smoke-v1" \
  -o "$dir/oidc.json"
jwt="$(jq -er '.value | select(type=="string")' "$dir/oidc.json")"
[[ $(printf %s "$jwt" | wc -c) -ge 300 &&
  $(printf %s "$jwt" | wc -c) -le 14000 ]] || exit 1
jq -nc --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" \
  --arg attempt "$GITHUB_RUN_ATTEMPT" --arg nonce "$nonce" \
  '{sourceSHA:$sha,runID:$run,runAttempt:$attempt,nonce:$nonce,mode:"6pn-readonly"}' \
  > "$dir/body.json"
status="$(curl --proto '=https' --max-time 30 -sS -X POST \
  -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' \
  --data-binary "@$dir/body.json" \
  -o "$dir/response.json" -w '%{http_code}' \
  'https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/network-readonly')"
unset jwt
if [[ "$status" != 200 ]]; then
  echo "NO-GO V3 6PN Fly account read-only probe: controller HTTP $status; no Fly resources created." >&2
  exit 1
fi
jq -e '.state=="ZEPHYR_V3_FLY_6PN_ORG_READ_ONLY_VERIFIED" and
 .protocol=="zephyr/v3/fly/source-only" and
 .source_only==true and
 .mainnet_authorized==false and
 .executed_bft_finality_verified==false and
 .fly_account_is_in_trial_verified==false and
 .fly_dedicated_ipv4_permission_verified==false and
 .custom_6pn_permission_verified==false and
 .fly_resources_created==false and
 .fly_6pn_app_inventory_shape_verified==true and
 .fly_6pn_org_global_id_crosscheck_verified==true and
 .fly_6pn_peer_inventory_shape_verified==true and
 .fly_6pn_original_scope_vacant==true and
 (.fly_paid_plan_flag|type=="boolean")' "$dir/response.json" >/dev/null || {
  echo 'NO-GO: unauthenticated Fly 6PN capability response or unsafe claim' >&2
  exit 1
}
plan="$(jq -r '.fly_paid_plan_flag' "$dir/response.json")"
echo "PASS: signed GH OIDC Fly GraphQL personal-org paidPlan=$plan and fixed Machines REST app + GraphQL WireGuard peer inventory shapes (read-only, private broker)."
echo 'PASS: two fixed independent personal-org Fly GraphQL queries returned the SAME validated non-numeric global organization ID (not disclosed), needed for future peer create/revoke.'
echo 'PASS: exact source/run/attempt/nonce custom 6PN app name, network and WireGuard peer name absent in complete read-only Fly inventories at snapshot time.'
echo 'UNPROVEN: future paid create permission, atomic membership isolation, original peer/VM writes, direct tunnel, PQ TLS identity and BFT.'
echo 'MAINNET: NO-GO'
